"""Avaliação de risco para classes Java (CFR-primário com fallback binário puro-Python)."""

import difflib
from pathlib import Path
from typing import Callable, List, Optional, Set, Tuple
import zipfile

from safepatch.config.configuracoes import ConfiguracoesSafePatch
from safepatch.domain.modelos import (
    AchadoRisco,
    ArquivoInfo,
    ArquivoModificadoInfo,
    ContratoJava,
    RelatorioComparacao,
    ResumoBytecodeJava,
)
from safepatch.domain.protocolos import ProtocoloLeitorBytecodeJava
from safepatch.infrastructure.risco.analisador_assinaturas_java import (
    detectar_adicoes_contrato_java,
    detectar_breaking_changes_contratos,
    extrair_anotacoes_java,
    extrair_contrato_java,
    extrair_imports_java,
)
from safepatch.infrastructure.risco.classificadores_arquivo import (
    MAX_ARQUIVO_RISCO_JAVA,
    contar_linhas_adicionadas_diff,
    eh_stdlib_java,
    formatar_lista_resumida,
    import_coberto_na_base,
)
from safepatch.infrastructure.sistema_arquivos.seguranca_caminhos import (
    caminho_dentro_da_raiz,
    ler_arquivo_local_limitado,
    ler_entrada_zip_segura,
)
from safepatch.shared.normalizador_java import (
    candidatos_caminho_interno,
    normalizar_linhas_para_diff_java,
)

LerLinhasFn = Callable[
    [Optional[Path], str, int, Optional[str]],
    Tuple[Optional[List[str]], int, bool],
]


def ler_bytes_classfile_seguro(
    caminho_pacote: Optional[Path],
    caminho_interno: str,
    max_bytes: int,
    configuracoes: ConfiguracoesSafePatch,
    caminho_origem: Optional[str] = None,
) -> Optional[bytes]:
    """Lê bytes brutos de um .class em diretório ou ZIP/JAR sem seguir symlinks."""
    if caminho_pacote is None or not caminho_interno.lower().endswith(".class"):
        return None
    try:
        if caminho_pacote.is_dir():
            rel_alvo = caminho_origem or caminho_interno
            cand = caminho_pacote / rel_alvo.replace("\\", "/")
            if not caminho_dentro_da_raiz(caminho_pacote, cand) or cand.is_symlink() or not cand.is_file():
                return None
            return ler_arquivo_local_limitado(
                cand,
                max_bytes,
                configuracoes.tamanho_bloco,
                caminho_logico=caminho_interno,
            )
        if caminho_pacote.is_file():
            with zipfile.ZipFile(caminho_pacote, "r") as zf:
                return ler_entrada_zip_segura(
                    zf,
                    candidatos_caminho_interno(caminho_interno),
                    caminho_interno,
                    max_bytes,
                    configuracoes.tamanho_bloco,
                )
    except Exception:
        return None
    return None


def _extrair_resumo_lado(
    pacote_path: Optional[Path],
    info: ArquivoInfo,
    ler_linhas_fn: LerLinhasFn,
    leitor_bytecode: Optional[ProtocoloLeitorBytecodeJava],
    configuracoes: ConfiguracoesSafePatch,
    tentar_cfr: bool,
) -> Tuple[Optional[List[str]], Optional[ResumoBytecodeJava], int, bool]:
    """Extrai linhas (CFR/fonte) e/ou resumo binário .class mantendo CFR como primário."""
    if info.eh_fonte_java:
        linhas_src, tam_src, exc_src = ler_linhas_fn(
            pacote_path, info.caminho, MAX_ARQUIVO_RISCO_JAVA, info.caminho_origem
        )
        return linhas_src, None, tam_src, exc_src

    linhas: Optional[List[str]] = None
    tam = 0
    excedeu = False
    if tentar_cfr:
        linhas, tam, excedeu = ler_linhas_fn(
            pacote_path, info.caminho, MAX_ARQUIVO_RISCO_JAVA, info.caminho_origem
        )
        if excedeu or linhas is not None:
            return linhas, None, tam, excedeu

    # Fallback automático binário puro-Python (ou modo --sem-cfr)
    if leitor_bytecode is not None and pacote_path is not None:
        raw = ler_bytes_classfile_seguro(
            pacote_path,
            info.caminho,
            min(MAX_ARQUIVO_RISCO_JAVA, configuracoes.max_bytes_classfile_risco),
            configuracoes,
            caminho_origem=info.caminho_origem,
        )
        if raw is not None:
            resumo = leitor_bytecode.extrair_de_bytes(raw, info.caminho)
            if resumo is not None:
                return None, resumo, len(raw), False

    return None, None, 0, False


def _contrato_e_metadados_lado(
    linhas: Optional[List[str]],
    resumo_bin: Optional[ResumoBytecodeJava],
) -> Tuple[Optional[ContratoJava], Set[str], Set[Tuple[bool, str]]]:
    if linhas is not None:
        contrato = extrair_contrato_java(linhas)
        anots = extrair_anotacoes_java(linhas)
        imps = extrair_imports_java(linhas)
        return contrato, anots, imps
    if resumo_bin is not None:
        imps_bin: Set[Tuple[bool, str]] = {
            (False, ref) for ref in (resumo_bin.referencias_externas + resumo_bin.referencias_stdlib)
        }
        return resumo_bin.contrato, set(resumo_bin.anotacoes), imps_bin
    return None, set(), set()


def analisar_java_modificado(
    m: ArquivoModificadoInfo,
    relatorio: RelatorioComparacao,
    base_path: Optional[Path],
    alvo_path: Optional[Path],
    ler_linhas_fn: LerLinhasFn,
    leitor_bytecode: Optional[ProtocoloLeitorBytecodeJava],
    configuracoes: ConfiguracoesSafePatch,
    tentar_cfr: bool,
) -> Tuple[List[AchadoRisco], int, bool, bool]:
    """Avalia risco de arquivo Java modificado (.class/.java) via CFR-primário com fallback binário."""
    linhas_b, res_b, bytes_b, exc_b = _extrair_resumo_lado(
        base_path, m.base, ler_linhas_fn, leitor_bytecode, configuracoes, tentar_cfr
    )
    linhas_a, res_a, bytes_a, exc_a = _extrair_resumo_lado(
        alvo_path, m.alvo, ler_linhas_fn, leitor_bytecode, configuracoes, tentar_cfr
    )

    if exc_b or exc_a:
        return (
            [
                AchadoRisco(
                    caminho=m.caminho,
                    nivel="medio",
                    categoria="codigo",
                    titulo="Arquivo Java excede limite de tamanho para inspeção de risco",
                )
            ],
            0,
            False,
            False,
        )

    contrato_b, anots_b, imports_b = _contrato_e_metadados_lado(linhas_b, res_b)
    contrato_a, anots_a, imports_a = _contrato_e_metadados_lado(linhas_a, res_a)

    if (linhas_b is None and res_b is None) or (linhas_a is None and res_a is None):
        return [], 0, False, False

    achados_java: List[AchadoRisco] = []
    quebras = detectar_breaking_changes_contratos(m.caminho, contrato_b, contrato_a)
    achados_java.extend(quebras)

    novos_imports = sorted(
        (s, t)
        for (s, t) in imports_a
        if not _coberto(s, t, imports_b)
    )
    novos_ext = [f"{'static ' if s else ''}{t}" for s, t in novos_imports if not eh_stdlib_java(t)]
    novos_stdlib = [f"{'static ' if s else ''}{t}" for s, t in novos_imports if eh_stdlib_java(t)]
    if novos_ext:
        achados_java.append(
            AchadoRisco(
                caminho=m.caminho,
                nivel="critico",
                categoria="dependencia_codigo",
                titulo="Novo módulo ou dependência importada",
                detalhe="Imports: " + formatar_lista_resumida(novos_ext),
            )
        )
    if novos_stdlib:
        achados_java.append(
            AchadoRisco(
                caminho=m.caminho,
                nivel="medio",
                categoria="dependencia_codigo",
                titulo="Novo import da biblioteca padrão Java (java.*)",
                detalhe="Imports: " + formatar_lista_resumida(novos_stdlib),
            )
        )

    novas_anots = sorted(anots_a - anots_b)
    if novas_anots:
        achados_java.append(
            AchadoRisco(
                caminho=m.caminho,
                nivel="alto",
                categoria="codigo",
                titulo="Nova anotação DI/runtime adicionada",
                detalhe="Anotações: " + formatar_lista_resumida(novas_anots),
            )
        )

    novos_membros, qtd_novos_membros, qtd_constrs = detectar_adicoes_contrato_java(
        contrato_b, contrato_a
    )
    if qtd_novos_membros > 0:
        nivel_novos = "alto" if (qtd_novos_membros >= 3 or qtd_constrs > 0) else "medio"
        achados_java.append(
            AchadoRisco(
                caminho=m.caminho,
                nivel=nivel_novos,
                categoria="codigo",
                titulo=f"{qtd_novos_membros} novo(s) membro(s) público/protegido adicionado(s)",
                detalhe="Membros: " + formatar_lista_resumida(novos_membros),
            )
        )

    if linhas_b is not None and linhas_a is not None:
        diff_cached = relatorio.diffs_precomputados.get(m.caminho)
        if diff_cached is not None:
            qtd_add = contar_linhas_adicionadas_diff(diff_cached, ignorar_imports_java=True)
        else:
            diff_mem = list(
                difflib.unified_diff(
                    normalizar_linhas_para_diff_java(linhas_b),
                    normalizar_linhas_para_diff_java(linhas_a),
                    lineterm="",
                    n=0,
                )
            )
            qtd_add = contar_linhas_adicionadas_diff(diff_mem, ignorar_imports_java=True)

        if qtd_add >= 15:
            achados_java.append(
                AchadoRisco(
                    caminho=m.caminho,
                    nivel="alto",
                    categoria="codigo",
                    titulo=f"Alteração extensa de código Java ({qtd_add} linhas adicionadas)",
                    detalhe=f"+{qtd_add} linha(s) útil(is) adicionada(s)",
                )
            )
        elif qtd_add >= 5:
            achados_java.append(
                AchadoRisco(
                    caminho=m.caminho,
                    nivel="medio",
                    categoria="codigo",
                    titulo=f"Alteração moderada de código Java ({qtd_add} linhas adicionadas)",
                    detalhe=f"+{qtd_add} linha(s) útil(is) adicionada(s)",
                )
            )
    elif res_b is not None and res_a is not None:
        delta_code = abs(res_a.tamanho_codigo_bytes - res_b.tamanho_codigo_bytes)
        delta_metodos = abs(res_a.contagem_metodos - res_b.contagem_metodos)
        if delta_metodos >= 2 or delta_code >= 120:
            achados_java.append(
                AchadoRisco(
                    caminho=m.caminho,
                    nivel="alto",
                    categoria="codigo",
                    titulo=f"Alteração extensa de bytecode Java ({delta_code} B em métodos)",
                    detalhe=f"Delta métodos: {delta_metodos}; Delta Code: {delta_code} bytes",
                )
            )
        elif delta_code >= 40 or delta_metodos >= 1:
            achados_java.append(
                AchadoRisco(
                    caminho=m.caminho,
                    nivel="medio",
                    categoria="codigo",
                    titulo=f"Alteração moderada de bytecode Java ({delta_code} B em métodos)",
                    detalhe=f"Delta métodos: {delta_metodos}; Delta Code: {delta_code} bytes",
                )
            )

    return achados_java, bytes_b + bytes_a, True, True


def analisar_java_adicionado(
    a: ArquivoInfo,
    alvo_path: Optional[Path],
    ler_linhas_fn: LerLinhasFn,
    leitor_bytecode: Optional[ProtocoloLeitorBytecodeJava],
    configuracoes: ConfiguracoesSafePatch,
    tentar_cfr: bool,
) -> Tuple[List[AchadoRisco], int, bool]:
    """Avalia risco de arquivo Java adicionado (.class/.java)."""
    linhas_a, res_a, bytes_a, excedeu_a = _extrair_resumo_lado(
        alvo_path, a, ler_linhas_fn, leitor_bytecode, configuracoes, tentar_cfr
    )
    if excedeu_a:
        return (
            [
                AchadoRisco(
                    caminho=a.caminho,
                    nivel="medio",
                    categoria="codigo",
                    titulo="Nova classe/arquivo Java excede limite de inspeção",
                )
            ],
            0,
            False,
        )

    if linhas_a is not None:
        achados: List[AchadoRisco] = []
        imports_adicionados = sorted(extrair_imports_java(linhas_a))
        imports_ext = [
            f"{'static ' if s else ''}{t}"
            for s, t in imports_adicionados
            if not eh_stdlib_java(t)
        ]
        if imports_ext:
            achados.append(
                AchadoRisco(
                    caminho=a.caminho,
                    nivel="critico",
                    categoria="dependencia_codigo",
                    titulo="Novo módulo ou dependência importada",
                    detalhe="Imports: " + formatar_lista_resumida(imports_ext),
                )
            )
        anotacoes_a = sorted(extrair_anotacoes_java(linhas_a))
        linhas_uteis = [
            linha
            for linha in normalizar_linhas_para_diff_java(linhas_a)
            if linha.strip() and not linha.strip().startswith("import ")
        ]
        qtd_uteis = len(linhas_uteis)
        if anotacoes_a or qtd_uteis >= 15:
            partes_det: List[str] = [f"{qtd_uteis} linha(s) útil(is)"]
            if anotacoes_a:
                partes_det.append("Anotações: " + formatar_lista_resumida(anotacoes_a))
            achados.append(
                AchadoRisco(
                    caminho=a.caminho,
                    nivel="alto",
                    categoria="codigo",
                    titulo="Nova classe/arquivo Java adicionada",
                    detalhe="; ".join(partes_det),
                )
            )
        else:
            achados.append(
                AchadoRisco(
                    caminho=a.caminho,
                    nivel="medio",
                    categoria="codigo",
                    titulo="Nova classe/arquivo Java adicionada",
                    detalhe=f"{qtd_uteis} linha(s) útil(is)",
                )
            )
        return achados, bytes_a, True

    if res_a is not None:
        achados_bin: List[AchadoRisco] = []
        if res_a.referencias_externas:
            achados_bin.append(
                AchadoRisco(
                    caminho=a.caminho,
                    nivel="critico",
                    categoria="dependencia_codigo",
                    titulo="Novo módulo ou dependência importada",
                    detalhe="Imports: " + formatar_lista_resumida(res_a.referencias_externas),
                )
            )
        if res_a.anotacoes or res_a.tamanho_codigo_bytes >= 120 or res_a.contagem_metodos >= 3:
            detalhes_bin = [f"{res_a.contagem_metodos} método(s) ({res_a.tamanho_codigo_bytes} B)"]
            if res_a.anotacoes:
                detalhes_bin.append("Anotações: " + formatar_lista_resumida(res_a.anotacoes))
            achados_bin.append(
                AchadoRisco(
                    caminho=a.caminho,
                    nivel="alto",
                    categoria="codigo",
                    titulo="Nova classe/arquivo Java adicionada",
                    detalhe="; ".join(detalhes_bin),
                )
            )
        else:
            achados_bin.append(
                AchadoRisco(
                    caminho=a.caminho,
                    nivel="medio",
                    categoria="codigo",
                    titulo="Nova classe/arquivo Java adicionada",
                    detalhe=f"{res_a.contagem_metodos} método(s)",
                )
            )
        return achados_bin, bytes_a, True

    return (
        [
            AchadoRisco(
                caminho=a.caminho,
                nivel="medio",
                categoria="codigo",
                titulo="Nova classe/arquivo Java adicionada",
            )
        ],
        0,
        False,
    )


def _coberto(eh_static: bool, alvo: str, imports_base: Set[Tuple[bool, str]]) -> bool:
    if import_coberto_na_base((eh_static, alvo), imports_base):
        return True
    # Compatibilidade entre import simples/FQN no modo híbrido bytecode <-> fonte
    simples = alvo.rsplit(".", 1)[-1]
    if not eh_static and simples != alvo:
        for base_static, base_alvo in imports_base:
            if not base_static and (base_alvo == simples or base_alvo.endswith("." + simples)):
                return True
    return False
