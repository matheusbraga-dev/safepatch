"""Analisadores seguros para configurações (key-only + XML expat) e dependências aninhadas."""

import hashlib
import re
import xml.parsers.expat
import zipfile
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple, Union

from safepatch.config.configuracoes import CONFIGURACOES_PADRAO, ConfiguracoesSafePatch
from safepatch.domain.excecoes import LimiteTamanhoExcedidoError
from safepatch.domain.modelos import AchadoRisco, DependenciaAlteradaInfo
from safepatch.infrastructure.sistema_arquivos.seguranca_caminhos import (
    caminho_dentro_da_raiz,
    eh_symlink_zip,
    ler_entrada_zip_para_spool,
    ler_entrada_zip_segura,
    validar_caminho_interno_zip,
)
from safepatch.shared.sanitizacao import mascarar_uri_ssh

CaminhoPath = Union[str, Path]

_MAX_CONFIG_BYTES = 1 * 1024 * 1024
_MAX_CHARS_LINHA = 16384
_MAX_PROFUNDIDADE_YAML = 32
_MAX_JAR_ANINHADO_BYTES = 50 * 1024 * 1024
_MAX_METADADOS_JAR_BYTES = 1 * 1024 * 1024
_MAX_JARS_ANINHADOS = 500
_MAX_ORCAMENTO_TOTAL_JARS = 256 * 1024 * 1024
_MAX_POM_PROPS_POR_JAR = 64

_REGEX_JAR_VERSAO = re.compile(r"^(.+?)-(\d+(?:\.\d+)*(?:[-._][A-Za-z0-9._-]+)?)$")
_REGEX_BLOCO_ESCALAR_YAML = re.compile(r"^[|>][+-]?\d*(?:\s+#.*)?$")
_MAX_NOME_ARTEFATO_JAR = 512
_MAX_DETALHE_CONFIG = 240


class _ConfigInvalidaError(Exception):
    """Erro controlado de parsing com posição sem expor conteúdo da linha."""

    def __init__(self, tipo_erro: str, linha: int = 0, critico: bool = False):
        super().__init__(tipo_erro)
        self.tipo_erro = tipo_erro
        self.linha = linha
        self.critico = critico


def _digest_efemero(valor: str) -> str:
    """Digest efêmero apenas para comparar igualdade de valores em memória sem retê-los."""
    return hashlib.blake2b(valor.encode("utf-8", errors="replace"), digest_size=16).hexdigest()


def _contar_barras_finais(linha: str) -> int:
    qtd = 0
    idx = len(linha) - 1
    while idx >= 0 and linha[idx] == "\\":
        qtd += 1
        idx -= 1
    return qtd


def extrair_chaves_properties(texto: str) -> Dict[str, str]:
    """Extrai somente nomes de chaves de arquivos .properties em O(n), descartando valores."""
    if len(texto) > _MAX_CONFIG_BYTES:
        raise _ConfigInvalidaError("tamanho_excedido")

    chaves: Dict[str, str] = {}
    linhas = texto.splitlines()
    i = 0
    n = len(linhas)

    while i < n:
        linha_bruta = linhas[i][:_MAX_CHARS_LINHA]
        stripped = linha_bruta.lstrip()
        if not stripped or stripped.startswith(("#", "!")):
            i += 1
            continue

        acumulada = [stripped]
        while _contar_barras_finais(acumulada[-1]) % 2 == 1 and (i + 1) < n:
            i += 1
            acumulada.append(linhas[i][:_MAX_CHARS_LINHA].lstrip())

        completa = "".join(acumulada)
        # Localiza o primeiro separador '=' ou ':' não escapado
        pos_sep = -1
        j = 0
        tam = len(completa)
        while j < tam:
            ch = completa[j]
            if ch == "\\" and j + 1 < tam:
                j += 2
                continue
            if ch in ("=", ":"):
                pos_sep = j
                break
            j += 1

        if pos_sep == -1:
            i += 1
            continue

        chave = completa[:pos_sep].strip()
        valor = completa[pos_sep + 1 :].strip()

        if chave:
            chaves[chave] = _digest_efemero(valor)
        i += 1

    return chaves


def extrair_chaves_yaml(texto: str) -> Dict[str, str]:
    """Extrai somente caminhos de chaves YAML line-by-line em O(n), bloqueando âncoras/tags."""
    if len(texto) > _MAX_CONFIG_BYTES:
        raise _ConfigInvalidaError("tamanho_excedido")

    chaves: Dict[str, str] = {}
    pilha: List[Tuple[int, str]] = []
    bloco_chave: Optional[str] = None
    bloco_indent: int = -1
    bloco_cabecalho: str = ""
    bloco_linhas: List[str] = []

    def _fechar_bloco_escalar() -> None:
        nonlocal bloco_chave, bloco_indent, bloco_cabecalho, bloco_linhas
        if bloco_chave is not None:
            chaves[bloco_chave] = _digest_efemero(
                bloco_cabecalho + "\n" + "\n".join(bloco_linhas)
            )
            bloco_chave = None
            bloco_indent = -1
            bloco_cabecalho = ""
            bloco_linhas = []

    for num_linha, linha_raw in enumerate(texto.splitlines(), start=1):
        if len(linha_raw) > _MAX_CHARS_LINHA:
            raise _ConfigInvalidaError("linha_muito_longa", linha=num_linha)

        indent = len(linha_raw) - len(linha_raw.lstrip(" "))
        if bloco_chave is not None:
            if not linha_raw.strip():
                bloco_linhas.append("")
                continue
            if indent > bloco_indent:
                bloco_linhas.append(linha_raw)
                continue
            _fechar_bloco_escalar()

        if not linha_raw.strip() or linha_raw.lstrip().startswith("#"):
            continue
        if linha_raw.strip() in ("---", "..."):
            pilha.clear()
            continue

        if "\t" in linha_raw[:indent]:
            raise _ConfigInvalidaError("tabulacao_invalida_yaml", linha=num_linha)

        conteudo = linha_raw.strip()
        if conteudo.startswith("- "):
            conteudo = conteudo[2:].lstrip()
            if conteudo.startswith(("&", "*", "!")):
                raise _ConfigInvalidaError("constructo_yaml_nao_suportado", linha=num_linha)
        elif conteudo.startswith(("&", "*", "!")):
            raise _ConfigInvalidaError("constructo_yaml_nao_suportado", linha=num_linha)

        # Encontra ':' fora de aspas tratando escapes \" corretamente
        em_aspas: Optional[str] = None
        pos_dois_pontos = -1
        idx = 0
        tam_conteudo = len(conteudo)
        while idx < tam_conteudo:
            ch = conteudo[idx]
            if em_aspas:
                if ch == "\\" and em_aspas == '"':
                    idx += 2
                    continue
                if ch == em_aspas:
                    em_aspas = None
                idx += 1
                continue
            if ch in ('"', "'"):
                em_aspas = ch
            elif ch == "#" and (idx == 0 or conteudo[idx - 1].isspace()):
                conteudo = conteudo[:idx].rstrip()
                break
            elif ch == ":" and (idx + 1 == tam_conteudo or conteudo[idx + 1].isspace()):
                pos_dois_pontos = idx
                break
            idx += 1

        if pos_dois_pontos <= 0:
            continue

        chave_local = conteudo[:pos_dois_pontos].strip().strip("\"'")
        valor_bruto = conteudo[pos_dois_pontos + 1 :].strip()

        if valor_bruto.startswith(("&", "*", "!!")):
            raise _ConfigInvalidaError("constructo_yaml_nao_suportado", linha=num_linha)

        while pilha and pilha[-1][0] >= indent:
            pilha.pop()

        if len(pilha) >= _MAX_PROFUNDIDADE_YAML:
            raise _ConfigInvalidaError("profundidade_yaml_excedida", linha=num_linha)

        pilha.append((indent, chave_local))
        caminho_chave = ".".join(item[1] for item in pilha if item[1])
        if caminho_chave:
            chaves[caminho_chave] = _digest_efemero(valor_bruto)
            if _REGEX_BLOCO_ESCALAR_YAML.match(valor_bruto):
                bloco_chave = caminho_chave
                bloco_indent = indent
                bloco_cabecalho = valor_bruto
                bloco_linhas = []

    _fechar_bloco_escalar()
    return chaves


_MAX_PROFUNDIDADE_XML = 64
_MAX_ELEMENTOS_XML = 20_000


def extrair_chaves_xml(texto: str) -> Dict[str, str]:
    """Extrai apenas caminhos de elementos e nomes de atributos XML com expat seguro anti-XXE."""
    if len(texto.encode("utf-8", errors="replace")) > _MAX_CONFIG_BYTES:
        raise _ConfigInvalidaError("tamanho_excedido")

    parser = xml.parsers.expat.ParserCreate()
    if hasattr(parser, "SetParamEntityParsing"):
        parser.SetParamEntityParsing(xml.parsers.expat.XML_PARAM_ENTITY_PARSING_NEVER)

    def _bloquear(*_args, **_kwargs):
        raise _ConfigInvalidaError("xml_doctype_ou_entidade_bloqueado", critico=True)

    parser.StartDoctypeDeclHandler = _bloquear
    parser.EntityDeclHandler = _bloquear
    parser.UnparsedEntityDeclHandler = _bloquear
    parser.NotationDeclHandler = _bloquear
    parser.ExternalEntityRefHandler = _bloquear

    elementos: Dict[str, List[str]] = {}
    pilha_tags: List[str] = []

    def _start_el(nome: str, attrs: Dict[str, str]):
        if len(pilha_tags) >= _MAX_PROFUNDIDADE_XML:
            raise _ConfigInvalidaError("profundidade_xml_excedida")
        pilha_tags.append(nome)
        caminho_el = "/".join(pilha_tags)
        if caminho_el not in elementos and len(elementos) >= _MAX_ELEMENTOS_XML:
            raise _ConfigInvalidaError("elementos_xml_excedidos")
        elementos.setdefault(caminho_el, [])
        for attr_nome, attr_val in sorted(attrs.items()):
            caminho_attr = f"{caminho_el}/@{attr_nome}"
            if caminho_attr not in elementos and len(elementos) >= _MAX_ELEMENTOS_XML:
                raise _ConfigInvalidaError("elementos_xml_excedidos")
            elementos.setdefault(caminho_attr, []).append(_digest_efemero(attr_val))

    def _end_el(_nome: str):
        if pilha_tags:
            pilha_tags.pop()

    def _char_data(dados: str):
        if pilha_tags and dados.strip():
            caminho_el = "/".join(pilha_tags)
            elementos.setdefault(caminho_el, []).append(_digest_efemero(dados.strip()))

    parser.StartElementHandler = _start_el
    parser.EndElementHandler = _end_el
    parser.CharacterDataHandler = _char_data

    try:
        parser.Parse(texto.encode("utf-8", errors="replace"), True)
    except _ConfigInvalidaError:
        raise
    except xml.parsers.expat.ExpatError as err:
        raise _ConfigInvalidaError("xml_malformado", linha=getattr(err, "lineno", 0)) from err

    return {k: _digest_efemero("|".join(v)) for k, v in elementos.items()}


def comparar_configs_sem_segredos(
    caminho: str, texto_base: str, texto_alvo: str
) -> List[AchadoRisco]:
    """Compara dois arquivos de configuração reportando apenas nomes de chaves/caminhos."""
    lower = caminho.lower()
    try:
        if lower.endswith(".properties"):
            mapa_base = extrair_chaves_properties(texto_base)
            mapa_alvo = extrair_chaves_properties(texto_alvo)
        elif lower.endswith((".yml", ".yaml")):
            mapa_base = extrair_chaves_yaml(texto_base)
            mapa_alvo = extrair_chaves_yaml(texto_alvo)
        elif lower.endswith(".xml"):
            mapa_base = extrair_chaves_xml(texto_base)
            mapa_alvo = extrair_chaves_xml(texto_alvo)
        else:
            return []
    except _ConfigInvalidaError as err:
        nivel = "critico" if err.critico else "medio"
        pos = f" (linha {err.linha})" if err.linha else ""
        return [
            AchadoRisco(
                caminho=caminho,
                nivel=nivel,
                categoria="config",
                titulo=f"Configuração requer revisão manual ({err.tipo_erro}{pos})",
            )
        ]

    chaves_removidas = sorted(set(mapa_base.keys()) - set(mapa_alvo.keys()))
    chaves_adicionadas = sorted(set(mapa_alvo.keys()) - set(mapa_base.keys()))
    chaves_modificadas = sorted(
        k for k in (set(mapa_base.keys()) & set(mapa_alvo.keys())) if mapa_base[k] != mapa_alvo[k]
    )

    def _formatar_resumo_chaves(lista_chaves: Sequence[str]) -> str:
        resumo = ", ".join(lista_chaves[:8]) + (" ..." if len(lista_chaves) > 8 else "")
        mascarado = mascarar_uri_ssh(f"Chaves: {resumo}")
        if len(mascarado) > _MAX_DETALHE_CONFIG:
            return mascarado[: _MAX_DETALHE_CONFIG - 3] + "..."
        return mascarado

    achados: List[AchadoRisco] = []
    if chaves_removidas:
        achados.append(
            AchadoRisco(
                caminho=caminho,
                nivel="alto",
                categoria="config",
                titulo=f"{len(chaves_removidas)} chave(s) de configuração removida(s)",
                detalhe=_formatar_resumo_chaves(chaves_removidas),
            )
        )
    if chaves_modificadas:
        achados.append(
            AchadoRisco(
                caminho=caminho,
                nivel="medio",
                categoria="config",
                titulo=f"{len(chaves_modificadas)} chave(s) de configuração alterada(s)",
                detalhe=_formatar_resumo_chaves(chaves_modificadas),
            )
        )
    if chaves_adicionadas:
        achados.append(
            AchadoRisco(
                caminho=caminho,
                nivel="baixo",
                categoria="config",
                titulo=f"{len(chaves_adicionadas)} chave(s) de configuração adicionada(s)",
                detalhe=_formatar_resumo_chaves(chaves_adicionadas),
            )
        )

    return achados


def eh_caminho_dependencia_jar(caminho: str) -> bool:
    """Identifica se o caminho corresponde a um JAR aninhado em diretório de dependências."""
    norm = caminho.replace("\\", "/").lstrip("/").lower()
    if not norm.endswith(".jar"):
        return False
    return (
        norm.startswith("boot-inf/lib/")
        or norm.startswith("web-inf/lib/")
        or norm.startswith("lib/")
        or "/lib/" in norm
    )


def _parsear_nome_artefato_jar(caminho: str) -> Tuple[str, Optional[str]]:
    """Extrai (nome_artefato, versao) a partir do nome do arquivo JAR."""
    nome_arquivo = caminho.replace("\\", "/").rsplit("/", 1)[-1]
    base = nome_arquivo[:-4] if nome_arquivo.lower().endswith(".jar") else nome_arquivo
    if len(base) > _MAX_NOME_ARTEFATO_JAR:
        return base[:_MAX_NOME_ARTEFATO_JAR], None
    m = _REGEX_JAR_VERSAO.match(base)
    if m:
        return m.group(1), m.group(2)
    return base, None


def _parsear_manifest_mf(texto: str) -> Dict[str, str]:
    """Parser linear RFC-safe para META-INF/MANIFEST.MF."""
    atributos: Dict[str, str] = {}
    chave_atual: Optional[str] = None
    valor_partes: List[str] = []

    for linha in texto.splitlines()[:1000]:
        if linha.startswith(" ") and chave_atual is not None:
            valor_partes.append(linha[1:])
            continue
        if chave_atual is not None:
            atributos[chave_atual] = "".join(valor_partes).strip()
            chave_atual = None
            valor_partes = []
        if ":" in linha:
            k, v = linha.split(":", 1)
            chave_atual = k.strip()
            valor_partes = [v.lstrip()]

    if chave_atual is not None:
        atributos[chave_atual] = "".join(valor_partes).strip()
    return atributos


def _ler_metadados_jar_interno(
    zf_jar: zipfile.ZipFile, tamanho_bloco: int
) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """Extrai (group_id, artifact_id, version) de pom.properties ou MANIFEST.MF em JAR interno."""
    group_id: Optional[str] = None
    artifact_id: Optional[str] = None
    versao: Optional[str] = None

    pom_candidatos = [
        info.filename
        for info in zf_jar.infolist()[:10_000]
        if not info.is_dir()
        and not eh_symlink_zip(info)
        and validar_caminho_interno_zip(info.filename)
        and info.filename.startswith("META-INF/maven/")
        and info.filename.endswith("/pom.properties")
    ][:_MAX_POM_PROPS_POR_JAR]

    for pom_nome in pom_candidatos:
        raw_pom = ler_entrada_zip_segura(
            zf_jar, [pom_nome], pom_nome, _MAX_METADADOS_JAR_BYTES, tamanho_bloco
        )
        if raw_pom:
            texto_pom = raw_pom.decode("utf-8", errors="replace")
            for linha in texto_pom.splitlines():
                stripped = linha.strip()
                if not stripped or stripped.startswith("#") or "=" not in stripped:
                    continue
                k, v = stripped.split("=", 1)
                k = k.strip()
                v = v.strip()
                if k == "groupId" and v:
                    group_id = v
                elif k == "artifactId" and v:
                    artifact_id = v
                elif k == "version" and v:
                    versao = v
            if artifact_id or versao:
                return group_id, artifact_id, versao

    raw_manifest = ler_entrada_zip_segura(
        zf_jar,
        ["META-INF/MANIFEST.MF"],
        "META-INF/MANIFEST.MF",
        _MAX_METADADOS_JAR_BYTES,
        tamanho_bloco,
    )
    if raw_manifest:
        attrs = _parsear_manifest_mf(raw_manifest.decode("utf-8", errors="replace"))
        versao = attrs.get("Implementation-Version") or attrs.get("Bundle-Version") or versao
        artifact_id = attrs.get("Automatic-Module-Name") or attrs.get("Bundle-SymbolicName") or artifact_id
        if artifact_id and ";" in artifact_id:
            artifact_id = artifact_id.split(";", 1)[0].strip()

    return group_id, artifact_id, versao


def _extrair_info_jar_aninhado(
    caminho_pacote: Optional[Path],
    caminho_interno: str,
    configuracoes: ConfiguracoesSafePatch,
    orcamento_restante: int,
) -> Tuple[Tuple[Optional[str], str, Optional[str]], int, Optional[str]]:
    """Extrai ((group_id, nome_artefato, versao), bytes_consumidos, aviso_integridade)."""
    nome_arq, versao_arq = _parsear_nome_artefato_jar(caminho_interno)
    if caminho_pacote is None or not caminho_pacote.exists() or orcamento_restante <= 0:
        return (None, nome_arq, versao_arq), 0, None

    if not validar_caminho_interno_zip(caminho_interno):
        return (None, nome_arq, versao_arq), 0, "Caminho de dependência inválido"

    try:
        if caminho_pacote.is_dir():
            alvo = caminho_pacote / caminho_interno
            if alvo.is_symlink() or not caminho_dentro_da_raiz(caminho_pacote, alvo) or not alvo.is_file():
                return (None, nome_arq, versao_arq), 0, None
            tamanho = alvo.stat().st_size
            if tamanho > _MAX_JAR_ANINHADO_BYTES or tamanho > orcamento_restante:
                return (None, nome_arq, versao_arq), 0, "Dependência excede limite de inspeção"
            with zipfile.ZipFile(alvo, "r") as zf_in:
                gid, aid, ver = _ler_metadados_jar_interno(zf_in, configuracoes.tamanho_bloco)
                return (gid, aid or nome_arq, ver or versao_arq), tamanho, None

        if caminho_pacote.is_file():
            limite_efetivo = min(_MAX_JAR_ANINHADO_BYTES, orcamento_restante)
            with zipfile.ZipFile(caminho_pacote, "r") as zf_outer:
                spool = ler_entrada_zip_para_spool(
                    zf_outer,
                    [caminho_interno],
                    caminho_interno,
                    limite_efetivo,
                    configuracoes.tamanho_bloco,
                )
                if spool is None:
                    return (None, nome_arq, versao_arq), 0, None
                try:
                    spool.seek(0, 2)
                    consumido = spool.tell()
                    spool.seek(0)
                    with zipfile.ZipFile(spool, "r") as zf_in:
                        gid, aid, ver = _ler_metadados_jar_interno(zf_in, configuracoes.tamanho_bloco)
                        return (gid, aid or nome_arq, ver or versao_arq), consumido, None
                finally:
                    spool.close()
    except LimiteTamanhoExcedidoError:
        return (None, nome_arq, versao_arq), 0, "Dependência excede limite de segurança (possível Zip Bomb)"
    except (zipfile.BadZipFile, RuntimeError, EOFError, OSError):
        return (None, nome_arq, versao_arq), 0, "JAR de dependência corrompido ou ilegível"

    return (None, nome_arq, versao_arq), 0, None


def _classificar_bump(versao_base: Optional[str], versao_alvo: Optional[str]) -> Tuple[str, str]:
    """Retorna (tipo_bump, nivel_risco) comparando duas strings de versão."""
    if not versao_base or not versao_alvo:
        return "desconhecido", "medio"
    if versao_base == versao_alvo:
        return "patch", "baixo"

    def _nums(v: str) -> Tuple[int, ...]:
        parte_num = v.split("-", 1)[0]
        itens: List[int] = []
        for p in parte_num.split("."):
            dig = ""
            for ch in p:
                if ch.isdigit():
                    dig += ch
                else:
                    break
            if dig:
                itens.append(int(dig))
            else:
                break
        return tuple(itens)

    nb = _nums(versao_base)
    na = _nums(versao_alvo)
    if not nb or not na:
        return "desconhecido", "medio"

    maj_b, min_b, pat_b = (nb + (0, 0, 0))[:3]
    maj_a, min_a, pat_a = (na + (0, 0, 0))[:3]

    if maj_b != maj_a:
        return "major", "alto"
    if min_b != min_a:
        return "minor", "medio"
    if pat_b != pat_a:
        return "patch", "baixo"
    return "desconhecido", "medio"


def analisar_dependencias_aninhadas(
    caminhos_adicionados: Sequence[str],
    caminhos_removidos: Sequence[str],
    caminhos_modificados: Sequence[str],
    caminho_base: Optional[Path],
    caminho_alvo: Optional[Path],
    configuracoes: ConfiguracoesSafePatch = CONFIGURACOES_PADRAO,
) -> Tuple[List[DependenciaAlteradaInfo], List[AchadoRisco]]:
    """Pareia e analisa bibliotecas JAR aninhadas sem impactar contadores do inventário."""
    deps_add = [c for c in caminhos_adicionados if eh_caminho_dependencia_jar(c)]
    deps_rem = [c for c in caminhos_removidos if eh_caminho_dependencia_jar(c)]
    deps_mod = [c for c in caminhos_modificados if eh_caminho_dependencia_jar(c)]

    if not deps_add and not deps_rem and not deps_mod:
        return [], []

    orcamento = _MAX_ORCAMENTO_TOTAL_JARS
    jars_lidos = 0
    achados: List[AchadoRisco] = []

    def _coletar(
        caminho_pac: Optional[Path], lista_caminhos: Sequence[str]
    ) -> List[Tuple[str, Optional[str], str, Optional[str]]]:
        nonlocal orcamento, jars_lidos
        itens: List[Tuple[str, Optional[str], str, Optional[str]]] = []
        for cam in lista_caminhos:
            if jars_lidos >= _MAX_JARS_ANINHADOS:
                nome_f, ver_f = _parsear_nome_artefato_jar(cam)
                itens.append((cam, None, nome_f, ver_f))
                continue
            jars_lidos += 1
            (gid, aid, ver), gasto, aviso = _extrair_info_jar_aninhado(
                caminho_pac, cam, configuracoes, orcamento
            )
            orcamento = max(0, orcamento - gasto)
            if aviso:
                achados.append(
                    AchadoRisco(
                        caminho=cam,
                        nivel="alto",
                        categoria="dependencia",
                        titulo=aviso,
                    )
                )
            itens.append((cam, gid, aid, ver))
        return itens

    info_rem = _coletar(caminho_base, deps_rem)
    info_add = _coletar(caminho_alvo, deps_add)
    info_mod_base = _coletar(caminho_base, deps_mod)
    info_mod_alvo = _coletar(caminho_alvo, deps_mod)

    dependencias: List[DependenciaAlteradaInfo] = []

    # 1. Dependências no mesmo caminho modificadas
    for (cam, gid_b, aid_b, ver_b), (_, gid_a, aid_a, ver_a) in zip(
        info_mod_base, info_mod_alvo, strict=True
    ):
        nome = aid_a or aid_b
        bump, nivel = _classificar_bump(ver_b, ver_a)
        dep = DependenciaAlteradaInfo(
            nome_artefato=nome,
            status="modificada",
            nivel_risco=nivel,
            caminho_base=cam,
            caminho_alvo=cam,
            versao_base=ver_b,
            versao_alvo=ver_a,
            tipo_bump=bump,
            group_id=gid_a or gid_b,
        )
        dependencias.append(dep)
        detalhe_ver = f"{ver_b or '?'} -> {ver_a or '?'}"
        achados.append(
            AchadoRisco(
                caminho=cam,
                nivel=nivel,
                categoria="dependencia",
                titulo=f"Dependência modificada: {nome} ({bump})",
                detalhe=detalhe_ver,
            )
        )

    # 2. Pareamento removido + adicionado pelo mesmo artefato
    usados_add = set()
    for cam_r, gid_r, aid_r, ver_r in info_rem:
        idx_par: Optional[int] = None
        for idx, (_cam_a, gid_a, aid_a, _ver_a) in enumerate(info_add):
            if idx in usados_add:
                continue
            if aid_a.lower() == aid_r.lower() and (not gid_r or not gid_a or gid_r == gid_a):
                idx_par = idx
                break

        if idx_par is not None:
            usados_add.add(idx_par)
            cam_a, gid_a, aid_a, ver_a = info_add[idx_par]
            bump, nivel = _classificar_bump(ver_r, ver_a)
            dep = DependenciaAlteradaInfo(
                nome_artefato=aid_a,
                status="atualizada",
                nivel_risco=nivel,
                caminho_base=cam_r,
                caminho_alvo=cam_a,
                versao_base=ver_r,
                versao_alvo=ver_a,
                tipo_bump=bump,
                group_id=gid_a or gid_r,
            )
            dependencias.append(dep)
            achados.append(
                AchadoRisco(
                    caminho=cam_a,
                    nivel=nivel,
                    categoria="dependencia",
                    titulo=f"Dependência atualizada ({bump}): {aid_a}",
                    detalhe=f"{ver_r or '?'} -> {ver_a or '?'}",
                )
            )
        else:
            dep = DependenciaAlteradaInfo(
                nome_artefato=aid_r,
                status="removida",
                nivel_risco="alto",
                caminho_base=cam_r,
                versao_base=ver_r,
                group_id=gid_r,
            )
            dependencias.append(dep)
            achados.append(
                AchadoRisco(
                    caminho=cam_r,
                    nivel="alto",
                    categoria="dependencia",
                    titulo=f"Dependência removida: {aid_r}",
                    detalhe=f"Versão removida: {ver_r or 'desconhecida'}",
                )
            )

    for idx, (cam_a, gid_a, aid_a, ver_a) in enumerate(info_add):
        if idx in usados_add:
            continue
        dep = DependenciaAlteradaInfo(
            nome_artefato=aid_a,
            status="adicionada",
            nivel_risco="medio",
            caminho_alvo=cam_a,
            versao_alvo=ver_a,
            group_id=gid_a,
        )
        dependencias.append(dep)
        achados.append(
            AchadoRisco(
                caminho=cam_a,
                nivel="medio",
                categoria="dependencia",
                titulo=f"Dependência adicionada: {aid_a}",
                detalhe=f"Versão: {ver_a or 'desconhecida'}",
            )
        )

    return dependencias, achados
