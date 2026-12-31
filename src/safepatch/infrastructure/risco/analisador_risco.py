"""Orquestrador concreto de análise de risco e impacto entre pacotes Java/compactados."""

import difflib
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple, Union

from safepatch.config.configuracoes import CONFIGURACOES_PADRAO, ConfiguracoesSafePatch
from safepatch.domain.excecoes import LimiteTamanhoExcedidoError
from safepatch.domain.modelos import (
    NIVEIS_RISCO_ORDEM,
    AchadoRisco,
    RelatorioComparacao,
    ResumoRiscoPacote,
)
from safepatch.domain.protocolos import ProtocoloAnalisadorRisco, ProtocoloDiferenciador
from safepatch.infrastructure.diff.motor_diff import chamar_diferenciador_obter_linhas
from safepatch.infrastructure.risco.analisador_assinaturas_java import (
    detectar_adicoes_contrato_java,
    detectar_breaking_changes_contratos,
    extrair_anotacoes_java,
    extrair_contrato_java,
    extrair_imports_java,
)
from safepatch.infrastructure.risco.analisador_configs_e_deps import (
    analisar_dependencias_aninhadas,
    comparar_configs_sem_segredos,
    eh_caminho_dependencia_jar,
)
from safepatch.shared.normalizador_java import normalizar_linhas_para_diff_java

CaminhoPath = Union[str, Path]

_EXTS_SEGURANCA = (".jks", ".p12", ".pfx", ".pem", ".key", ".crt", ".cer", ".keystore", ".truststore")
_EXTS_SCRIPTS = (".sh", ".bat", ".cmd", ".ps1")
_EXTS_CONFIG = (".properties", ".yml", ".yaml", ".xml")
_EXTS_TEXTO_GERAL = (
    ".kt",
    ".kts",
    ".groovy",
    ".scala",
    ".json",
    ".txt",
    ".csv",
    ".ini",
    ".toml",
    ".conf",
    ".env",
    ".jsp",
    ".html",
    ".htm",
    ".css",
    ".js",
    ".ts",
)

_MAX_CONFIG_RISCO_BYTES = 1 * 1024 * 1024
_MAX_ARQUIVO_RISCO_JAVA = 2 * 1024 * 1024
_MAX_CLASSES_RISCO = 250
_MAX_ORCAMENTO_JAVA = 32 * 1024 * 1024
_MAX_TEXTO_GERAL_RISCO = 1 * 1024 * 1024
_MAX_ORCAMENTO_TEXTO_GERAL = 8 * 1024 * 1024


def _eh_sql(caminho: str) -> bool:
    norm = caminho.replace("\\", "/").lower()
    return norm.endswith(".sql") or "/db/migration/" in f"/{norm}"


def _eh_seguranca(caminho: str) -> bool:
    norm = caminho.replace("\\", "/").lower()
    nome = norm.rsplit("/", 1)[-1]
    if norm.endswith(_EXTS_SEGURANCA):
        return True
    if "security" in nome and norm.endswith(_EXTS_CONFIG):
        return True
    if nome in ("id_rsa", "id_ed25519", "id_ecdsa") or nome.startswith(("secrets.", "credentials.")):
        return True
    return False


def _eh_script(caminho: str) -> bool:
    return caminho.lower().endswith(_EXTS_SCRIPTS)


def _eh_config(caminho: str) -> bool:
    norm = caminho.replace("\\", "/").lower()
    nome = norm.rsplit("/", 1)[-1]
    return norm.endswith(_EXTS_CONFIG) or nome == "manifest.mf"


def _eh_codigo_java(caminho: str) -> bool:
    return caminho.lower().endswith((".class", ".java"))


def _eh_texto_geral(caminho: str) -> bool:
    return caminho.lower().endswith(_EXTS_TEXTO_GERAL)


def _eh_stdlib_java(alvo: str) -> bool:
    return alvo.startswith("java.")


def _import_coberto_na_base(
    imp: Tuple[bool, str],
    imports_base: Set[Tuple[bool, str]],
) -> bool:
    if imp in imports_base:
        return True
    eh_static, alvo = imp
    if not eh_static and "." in alvo:
        pacote = alvo.rsplit(".", 1)[0]
        if (False, f"{pacote}.*") in imports_base:
            return True
    return False


def _formatar_lista_resumida(itens: Sequence[str], limite: int = 6) -> str:
    exibidos = list(itens[:limite])
    sufixo = f" (+{len(itens) - limite})" if len(itens) > limite else ""
    return ", ".join(exibidos) + sufixo


def _contar_linhas_adicionadas_diff(linhas_diff: Sequence[str], ignorar_imports_java: bool = False) -> int:
    total = 0
    for linha in linhas_diff:
        if not linha.startswith("+") or linha.startswith("+++"):
            continue
        conteudo = linha[1:].strip()
        if not conteudo:
            continue
        if ignorar_imports_java and conteudo.startswith("import "):
            continue
        total += 1
    return total


def _medir_bytes_linhas(linhas: Sequence[str], teto_bytes: int) -> Tuple[int, bool]:
    acum = 0
    for linha in linhas:
        acum += len(linha.encode("utf-8", errors="replace"))
        if acum > teto_bytes:
            return acum, True
    return acum, False


class AnalisadorRiscoPacote(ProtocoloAnalisadorRisco):
    """Avalia riscos de breaking changes Java, imports/adições, dependências aninhadas e arquivos sensíveis."""

    def __init__(
        self,
        diferenciador: Optional[ProtocoloDiferenciador] = None,
        configuracoes: ConfiguracoesSafePatch = CONFIGURACOES_PADRAO,
    ):
        self.diferenciador = diferenciador
        self.configuracoes = configuracoes

    @staticmethod
    def _resolver_existente(caminho: Optional[CaminhoPath]) -> Optional[Path]:
        if caminho is None:
            return None
        try:
            p = Path(caminho).expanduser().resolve()
            return p if p.exists() else None
        except OSError:
            return None

    def _ler_linhas_seguras(
        self,
        caminho_pacote: Optional[Path],
        caminho_interno: str,
        max_bytes: int,
        caminho_origem: Optional[str] = None,
    ) -> Tuple[Optional[List[str]], int, bool]:
        """Lê linhas com guarda anti-DoS. Retorna (linhas, bytes_lidos, excedeu_limite)."""
        if caminho_pacote is None or self.diferenciador is None:
            return None, 0, False
        try:
            linhas = chamar_diferenciador_obter_linhas(
                self.diferenciador,
                caminho_pacote,
                caminho_interno,
                caminho_origem=caminho_origem,
            )
        except LimiteTamanhoExcedidoError:
            return None, 0, True
        except Exception:
            return None, 0, False

        if linhas is None:
            return None, 0, False
        total_bytes, excedeu = _medir_bytes_linhas(linhas, max_bytes)
        if excedeu:
            return None, 0, True
        return linhas, total_bytes, False

    def _ler_texto_seguro(
        self,
        caminho_pacote: Optional[Path],
        caminho_interno: str,
        caminho_origem: Optional[str] = None,
    ) -> Tuple[Optional[str], bool]:
        linhas, _tam, excedeu = self._ler_linhas_seguras(
            caminho_pacote,
            caminho_interno,
            _MAX_CONFIG_RISCO_BYTES,
            caminho_origem=caminho_origem,
        )
        if excedeu or linhas is None:
            return None, excedeu
        return "".join(linhas), False

    def analisar(
        self,
        relatorio: RelatorioComparacao,
        caminho_base: Optional[CaminhoPath] = None,
        caminho_alvo: Optional[CaminhoPath] = None,
        analise_profunda: bool = False,
    ) -> ResumoRiscoPacote:
        """Executa análise de risco estrutural e, quando habilitada, análise profunda de contratos Java."""
        base_path = self._resolver_existente(caminho_base)
        alvo_path = self._resolver_existente(caminho_alvo)

        achados: List[AchadoRisco] = []

        # 1. Dependências aninhadas (BOOT-INF/lib, WEB-INF/lib, lib/)
        dependencias, achados_deps = analisar_dependencias_aninhadas(
            caminhos_adicionados=[a.caminho for a in relatorio.adicionados],
            caminhos_removidos=[r.caminho for r in relatorio.removidos],
            caminhos_modificados=[m.caminho for m in relatorio.modificados],
            caminho_base=base_path,
            caminho_alvo=alvo_path,
            configuracoes=self.configuracoes,
        )
        achados.extend(achados_deps)

        # 2. Arquivos removidos (excluindo JARs de dependência já tratados acima)
        for r in relatorio.removidos:
            if eh_caminho_dependencia_jar(r.caminho):
                continue
            if _eh_seguranca(r.caminho):
                achados.append(
                    AchadoRisco(
                        caminho=r.caminho,
                        nivel="critico",
                        categoria="seguranca",
                        titulo="Arquivo de segurança/certificado removido",
                    )
                )
            elif _eh_sql(r.caminho):
                achados.append(
                    AchadoRisco(
                        caminho=r.caminho,
                        nivel="critico",
                        categoria="sql",
                        titulo="Script/migration SQL removido",
                    )
                )
            elif _eh_codigo_java(r.caminho):
                achados.append(
                    AchadoRisco(
                        caminho=r.caminho,
                        nivel="alto",
                        categoria="remocao",
                        titulo="Classe/código Java removido (possível quebra de referência)",
                    )
                )
            elif _eh_config(r.caminho) or _eh_script(r.caminho):
                achados.append(
                    AchadoRisco(
                        caminho=r.caminho,
                        nivel="alto",
                        categoria="config" if _eh_config(r.caminho) else "seguranca",
                        titulo="Arquivo de configuração ou script removido",
                    )
                )
            else:
                achados.append(
                    AchadoRisco(
                        caminho=r.caminho,
                        nivel="medio",
                        categoria="remocao",
                        titulo="Arquivo removido do pacote",
                    )
                )

        profunda_executada = False
        classes_inspecionadas = 0
        orcamento_java = _MAX_ORCAMENTO_JAVA
        alerta_orcamento_java_emitido = False
        orcamento_texto = _MAX_ORCAMENTO_TEXTO_GERAL

        # 3. Arquivos modificados (inspecionados antes para priorizar breaking changes no orçamento)
        for m in relatorio.modificados:
            if eh_caminho_dependencia_jar(m.caminho):
                continue

            if _eh_seguranca(m.caminho):
                achados.append(
                    AchadoRisco(
                        caminho=m.caminho,
                        nivel="critico",
                        categoria="seguranca",
                        titulo="Arquivo sensível de segurança/certificado modificado",
                    )
                )

            if _eh_sql(m.caminho):
                achados.append(
                    AchadoRisco(
                        caminho=m.caminho,
                        nivel="alto",
                        categoria="sql",
                        titulo="Script/migration SQL modificado",
                    )
                )

            if _eh_script(m.caminho):
                achados.append(
                    AchadoRisco(
                        caminho=m.caminho,
                        nivel="alto",
                        categoria="seguranca",
                        titulo="Script executável modificado",
                    )
                )

            if _eh_config(m.caminho):
                if m.base.tamanho_bytes > _MAX_CONFIG_RISCO_BYTES or m.alvo.tamanho_bytes > _MAX_CONFIG_RISCO_BYTES:
                    achados.append(
                        AchadoRisco(
                            caminho=m.caminho,
                            nivel="medio",
                            categoria="config",
                            titulo="Configuração excede limite de tamanho para inspeção segura",
                        )
                    )
                    continue
                txt_b, exc_b = self._ler_texto_seguro(
                    base_path, m.base.caminho, caminho_origem=m.base.caminho_origem
                )
                txt_a, exc_a = self._ler_texto_seguro(
                    alvo_path, m.alvo.caminho, caminho_origem=m.alvo.caminho_origem
                )
                if exc_b or exc_a:
                    achados.append(
                        AchadoRisco(
                            caminho=m.caminho,
                            nivel="medio",
                            categoria="config",
                            titulo="Configuração excede limite de tamanho para inspeção segura",
                        )
                    )
                elif txt_b is not None and txt_a is not None and m.caminho.lower().endswith((".properties", ".yml", ".yaml", ".xml")):
                    achados_cfg = comparar_configs_sem_segredos(m.caminho, txt_b, txt_a)
                    if achados_cfg:
                        achados.extend(achados_cfg)
                    else:
                        achados.append(
                            AchadoRisco(
                                caminho=m.caminho,
                                nivel="baixo",
                                categoria="config",
                                titulo="Configuração modificada sem alteração estrutural de chaves",
                            )
                        )
                else:
                    achados.append(
                        AchadoRisco(
                            caminho=m.caminho,
                            nivel="medio",
                            categoria="config",
                            titulo="Arquivo de configuração/manifesto modificado",
                        )
                    )
                continue

            if _eh_codigo_java(m.caminho):
                achados_java: List[AchadoRisco] = []
                analise_arquivo_ok = False
                if analise_profunda and self.diferenciador and base_path and alvo_path:
                    if (
                        (m.base.eh_fonte_java and m.base.tamanho_bytes > _MAX_ARQUIVO_RISCO_JAVA)
                        or (m.alvo.eh_fonte_java and m.alvo.tamanho_bytes > _MAX_ARQUIVO_RISCO_JAVA)
                    ):
                        achados.append(
                            AchadoRisco(
                                caminho=m.caminho,
                                nivel="medio",
                                categoria="codigo",
                                titulo="Arquivo Java excede limite de tamanho para inspeção de risco",
                            )
                        )
                        continue
                    if classes_inspecionadas >= _MAX_CLASSES_RISCO or orcamento_java <= 0:
                        if not alerta_orcamento_java_emitido:
                            alerta_orcamento_java_emitido = True
                            achados.append(
                                AchadoRisco(
                                    caminho=m.caminho,
                                    nivel="medio",
                                    categoria="codigo",
                                    titulo="Orçamento global de inspeção Java atingido",
                                    detalhe=f"Limite de {_MAX_CLASSES_RISCO} classes ou {_MAX_ORCAMENTO_JAVA // (1024 * 1024)} MB",
                                )
                            )
                        else:
                            achados.append(
                                AchadoRisco(
                                    caminho=m.caminho,
                                    nivel="medio",
                                    categoria="codigo",
                                    titulo="Código Java modificado (fora do orçamento de inspeção)",
                                )
                            )
                        continue

                    linhas_b, bytes_b, exc_b = self._ler_linhas_seguras(
                        base_path,
                        m.base.caminho,
                        _MAX_ARQUIVO_RISCO_JAVA,
                        caminho_origem=m.base.caminho_origem,
                    )
                    linhas_a, bytes_a, exc_a = self._ler_linhas_seguras(
                        alvo_path,
                        m.alvo.caminho,
                        _MAX_ARQUIVO_RISCO_JAVA,
                        caminho_origem=m.alvo.caminho_origem,
                    )
                    if exc_b or exc_a:
                        achados.append(
                            AchadoRisco(
                                caminho=m.caminho,
                                nivel="medio",
                                categoria="codigo",
                                titulo="Arquivo Java excede limite de tamanho para inspeção de risco",
                            )
                        )
                        continue

                    if linhas_b is not None and linhas_a is not None:
                        classes_inspecionadas += 1
                        orcamento_java = max(0, orcamento_java - (bytes_b + bytes_a))
                        profunda_executada = True
                        analise_arquivo_ok = True

                        contrato_b = extrair_contrato_java(linhas_b)
                        contrato_a = extrair_contrato_java(linhas_a)
                        quebras = detectar_breaking_changes_contratos(
                            m.caminho, contrato_b, contrato_a
                        )
                        achados_java.extend(quebras)

                        imports_b = extrair_imports_java(linhas_b)
                        imports_a = extrair_imports_java(linhas_a)
                        novos_imports = sorted(
                            (s, t)
                            for (s, t) in imports_a
                            if not _import_coberto_na_base((s, t), imports_b)
                        )
                        novos_ext = [
                            f"{'static ' if s else ''}{t}"
                            for s, t in novos_imports
                            if not _eh_stdlib_java(t)
                        ]
                        novos_stdlib = [
                            f"{'static ' if s else ''}{t}"
                            for s, t in novos_imports
                            if _eh_stdlib_java(t)
                        ]
                        if novos_ext:
                            achados_java.append(
                                AchadoRisco(
                                    caminho=m.caminho,
                                    nivel="critico",
                                    categoria="dependencia_codigo",
                                    titulo="Novo módulo ou dependência importada",
                                    detalhe="Imports: " + _formatar_lista_resumida(novos_ext),
                                )
                            )
                        if novos_stdlib:
                            achados_java.append(
                                AchadoRisco(
                                    caminho=m.caminho,
                                    nivel="medio",
                                    categoria="dependencia_codigo",
                                    titulo="Novo import da biblioteca padrão Java (java.*)",
                                    detalhe="Imports: " + _formatar_lista_resumida(novos_stdlib),
                                )
                            )

                        novas_anots = sorted(
                            extrair_anotacoes_java(linhas_a) - extrair_anotacoes_java(linhas_b)
                        )
                        if novas_anots:
                            achados_java.append(
                                AchadoRisco(
                                    caminho=m.caminho,
                                    nivel="alto",
                                    categoria="codigo",
                                    titulo="Nova anotação DI/runtime adicionada",
                                    detalhe="Anotações: " + _formatar_lista_resumida(novas_anots),
                                )
                            )

                        novos_membros, qtd_novos_membros, qtd_constrs = (
                            detectar_adicoes_contrato_java(contrato_b, contrato_a)
                        )
                        if qtd_novos_membros > 0:
                            nivel_novos = (
                                "alto"
                                if (qtd_novos_membros >= 3 or qtd_constrs > 0)
                                else "medio"
                            )
                            achados_java.append(
                                AchadoRisco(
                                    caminho=m.caminho,
                                    nivel=nivel_novos,
                                    categoria="codigo",
                                    titulo=f"{qtd_novos_membros} novo(s) membro(s) público/protegido adicionado(s)",
                                    detalhe="Membros: " + _formatar_lista_resumida(novos_membros),
                                )
                            )

                        diff_cached = relatorio.diffs_precomputados.get(m.caminho)
                        if diff_cached is not None:
                            qtd_add = _contar_linhas_adicionadas_diff(
                                diff_cached, ignorar_imports_java=True
                            )
                        else:
                            diff_mem = list(
                                difflib.unified_diff(
                                    normalizar_linhas_para_diff_java(linhas_b),
                                    normalizar_linhas_para_diff_java(linhas_a),
                                    lineterm="",
                                    n=0,
                                )
                            )
                            qtd_add = _contar_linhas_adicionadas_diff(
                                diff_mem, ignorar_imports_java=True
                            )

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

                if achados_java:
                    achados.extend(achados_java)
                else:
                    achados.append(
                        AchadoRisco(
                            caminho=m.caminho,
                            nivel="baixo",
                            categoria="codigo",
                            titulo=(
                                "Alteração compatível de código Java (sem quebra de assinatura pública)"
                                if analise_arquivo_ok
                                else "Código Java modificado"
                            ),
                        )
                    )
                continue

            if _eh_texto_geral(m.caminho) and not _eh_seguranca(m.caminho) and not _eh_sql(m.caminho) and not _eh_script(m.caminho):
                diff_txt = relatorio.diffs_precomputados.get(m.caminho)
                qtd_add_txt = 0
                if diff_txt is not None:
                    qtd_add_txt = _contar_linhas_adicionadas_diff(diff_txt)
                elif (
                    analise_profunda
                    and self.diferenciador
                    and base_path
                    and alvo_path
                    and orcamento_texto > 0
                    and m.base.tamanho_bytes <= _MAX_TEXTO_GERAL_RISCO
                    and m.alvo.tamanho_bytes <= _MAX_TEXTO_GERAL_RISCO
                ):
                    linhas_tb, bytes_tb, exc_tb = self._ler_linhas_seguras(
                        base_path,
                        m.base.caminho,
                        _MAX_TEXTO_GERAL_RISCO,
                        caminho_origem=m.base.caminho_origem,
                    )
                    linhas_ta, bytes_ta, exc_ta = self._ler_linhas_seguras(
                        alvo_path,
                        m.alvo.caminho,
                        _MAX_TEXTO_GERAL_RISCO,
                        caminho_origem=m.alvo.caminho_origem,
                    )
                    if not exc_tb and not exc_ta and linhas_tb is not None and linhas_ta is not None:
                        orcamento_texto = max(0, orcamento_texto - (bytes_tb + bytes_ta))
                        diff_mem_txt = list(
                            difflib.unified_diff(linhas_tb, linhas_ta, lineterm="", n=0)
                        )
                        qtd_add_txt = _contar_linhas_adicionadas_diff(diff_mem_txt)

                if qtd_add_txt >= 15:
                    achados.append(
                        AchadoRisco(
                            caminho=m.caminho,
                            nivel="medio",
                            categoria="conteudo",
                            titulo=f"Alteração extensa em arquivo de texto ({qtd_add_txt} linhas adicionadas)",
                            detalhe=f"+{qtd_add_txt} linha(s) adicionada(s)",
                        )
                    )

        # 4. Arquivos adicionados (excluindo JARs de dependência já tratados)
        for a in relatorio.adicionados:
            if eh_caminho_dependencia_jar(a.caminho):
                continue
            if _eh_seguranca(a.caminho):
                achados.append(
                    AchadoRisco(
                        caminho=a.caminho,
                        nivel="alto",
                        categoria="seguranca",
                        titulo="Novo arquivo de segurança/certificado adicionado",
                    )
                )
            elif _eh_sql(a.caminho):
                achados.append(
                    AchadoRisco(
                        caminho=a.caminho,
                        nivel="alto",
                        categoria="sql",
                        titulo="Nova migration/script SQL adicionada",
                    )
                )
            elif _eh_script(a.caminho):
                achados.append(
                    AchadoRisco(
                        caminho=a.caminho,
                        nivel="alto",
                        categoria="seguranca",
                        titulo="Novo script executável adicionado",
                    )
                )
            elif _eh_config(a.caminho):
                achados.append(
                    AchadoRisco(
                        caminho=a.caminho,
                        nivel="medio" if "application" in a.caminho.lower() else "baixo",
                        categoria="config",
                        titulo="Novo arquivo de configuração adicionado",
                    )
                )
            elif _eh_codigo_java(a.caminho):
                if (
                    analise_profunda
                    and self.diferenciador
                    and alvo_path
                ):
                    if a.eh_fonte_java and a.tamanho_bytes > _MAX_ARQUIVO_RISCO_JAVA:
                        achados.append(
                            AchadoRisco(
                                caminho=a.caminho,
                                nivel="medio",
                                categoria="codigo",
                                titulo="Nova classe/arquivo Java excede limite de inspeção",
                            )
                        )
                        continue
                    if classes_inspecionadas >= _MAX_CLASSES_RISCO or orcamento_java <= 0:
                        if not alerta_orcamento_java_emitido:
                            alerta_orcamento_java_emitido = True
                            achados.append(
                                AchadoRisco(
                                    caminho=a.caminho,
                                    nivel="medio",
                                    categoria="codigo",
                                    titulo="Orçamento global de inspeção Java atingido",
                                    detalhe=f"Limite de {_MAX_CLASSES_RISCO} classes ou {_MAX_ORCAMENTO_JAVA // (1024 * 1024)} MB",
                                )
                            )
                        else:
                            achados.append(
                                AchadoRisco(
                                    caminho=a.caminho,
                                    nivel="medio",
                                    categoria="codigo",
                                    titulo="Nova classe/arquivo Java adicionada (fora do orçamento de inspeção)",
                                )
                            )
                        continue

                    limite_atual = min(_MAX_ARQUIVO_RISCO_JAVA, orcamento_java)
                    linhas_a, bytes_a, excedeu_a = self._ler_linhas_seguras(
                        alvo_path,
                        a.caminho,
                        limite_atual,
                        caminho_origem=a.caminho_origem,
                    )
                    if excedeu_a:
                        achados.append(
                            AchadoRisco(
                                caminho=a.caminho,
                                nivel="medio",
                                categoria="codigo",
                                titulo="Nova classe/arquivo Java excede limite de inspeção",
                            )
                        )
                        continue
                    if linhas_a is not None:
                        classes_inspecionadas += 1
                        orcamento_java = max(0, orcamento_java - bytes_a)
                        profunda_executada = True

                        imports_adicionados = sorted(extrair_imports_java(linhas_a))
                        imports_ext = [
                            f"{'static ' if s else ''}{t}"
                            for s, t in imports_adicionados
                            if not _eh_stdlib_java(t)
                        ]
                        if imports_ext:
                            achados.append(
                                AchadoRisco(
                                    caminho=a.caminho,
                                    nivel="critico",
                                    categoria="dependencia_codigo",
                                    titulo="Novo módulo ou dependência importada",
                                    detalhe="Imports: " + _formatar_lista_resumida(imports_ext),
                                )
                            )

                        anotacoes_a = sorted(extrair_anotacoes_java(linhas_a))
                        linhas_uteis = [
                            linha for linha in normalizar_linhas_para_diff_java(linhas_a)
                            if linha.strip() and not linha.strip().startswith("import ")
                        ]
                        qtd_uteis = len(linhas_uteis)
                        if anotacoes_a or qtd_uteis >= 15:
                            partes_det: List[str] = [f"{qtd_uteis} linha(s) útil(is)"]
                            if anotacoes_a:
                                partes_det.append(
                                    "Anotações: " + _formatar_lista_resumida(anotacoes_a)
                                )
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
                        continue

                achados.append(
                    AchadoRisco(
                        caminho=a.caminho,
                        nivel="medio",
                        categoria="codigo",
                        titulo="Nova classe/arquivo Java adicionada",
                    )
                )

        # Ordena por severidade decrescente e caminho
        achados_ordenados = tuple(
            sorted(
                achados,
                key=lambda a: (-NIVEIS_RISCO_ORDEM.get(a.nivel, 0), a.caminho, a.titulo),
            )
        )

        totais: Dict[str, int] = {"critico": 0, "alto": 0, "medio": 0, "baixo": 0}
        maior_ordem = 0
        nivel_geral = "nenhum"
        for achado in achados_ordenados:
            if achado.nivel in totais:
                totais[achado.nivel] += 1
            ordem = NIVEIS_RISCO_ORDEM.get(achado.nivel, 0)
            if ordem > maior_ordem:
                maior_ordem = ordem
                nivel_geral = achado.nivel

        return ResumoRiscoPacote(
            nivel_geral=nivel_geral,
            analise_profunda_executada=profunda_executada,
            totais_por_nivel=totais,
            achados=achados_ordenados,
            dependencias=tuple(dependencias),
        )
