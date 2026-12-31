"""Orquestrador concreto e fachada de análise de risco e impacto entre pacotes Java/compactados."""

import difflib
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Union

from safepatch.config.configuracoes import CONFIGURACOES_PADRAO, ConfiguracoesSafePatch
from safepatch.domain.excecoes import LimiteTamanhoExcedidoError
from safepatch.domain.modelos import (
    NIVEIS_RISCO_ORDEM,
    AchadoRisco,
    RelatorioComparacao,
    ResumoRiscoPacote,
)
from safepatch.domain.protocolos import (
    ProtocoloAnalisadorRisco,
    ProtocoloDiferenciador,
    ProtocoloLeitorBytecodeJava,
)
from safepatch.infrastructure.bytecode.adaptador_contrato import LeitorBytecodeJava
from safepatch.infrastructure.diff.motor_diff import chamar_diferenciador_obter_linhas
from safepatch.infrastructure.risco.analisador_configs_e_deps import (
    analisar_dependencias_aninhadas,
    comparar_configs_sem_segredos,
    eh_caminho_dependencia_jar,
)
from safepatch.infrastructure.risco.analisador_java_risco import (
    analisar_java_adicionado,
    analisar_java_modificado,
)
from safepatch.infrastructure.risco.classificadores_arquivo import (
    MAX_ARQUIVO_RISCO_JAVA,
    MAX_CLASSES_RISCO,
    MAX_CONFIG_RISCO_BYTES,
    MAX_ORCAMENTO_JAVA,
    MAX_ORCAMENTO_TEXTO_GERAL,
    MAX_TEXTO_GERAL_RISCO,
    contar_linhas_adicionadas_diff,
    eh_codigo_java,
    eh_config,
    eh_script,
    eh_seguranca,
    eh_sql,
    eh_stdlib_java,
    eh_texto_geral,
    formatar_lista_resumida,
    import_coberto_na_base,
    medir_bytes_linhas,
)

CaminhoPath = Union[str, Path]

# Aliases retrocompatíveis internos para quem importava direto do módulo
_eh_sql = eh_sql
_eh_seguranca = eh_seguranca
_eh_script = eh_script
_eh_config = eh_config
_eh_codigo_java = eh_codigo_java
_eh_texto_geral = eh_texto_geral
_eh_stdlib_java = eh_stdlib_java
_import_coberto_na_base = import_coberto_na_base
_formatar_lista_resumida = formatar_lista_resumida
_contar_linhas_adicionadas_diff = contar_linhas_adicionadas_diff
_medir_bytes_linhas = medir_bytes_linhas
_MAX_CONFIG_RISCO_BYTES = MAX_CONFIG_RISCO_BYTES
_MAX_ARQUIVO_RISCO_JAVA = MAX_ARQUIVO_RISCO_JAVA
_MAX_CLASSES_RISCO = MAX_CLASSES_RISCO
_MAX_ORCAMENTO_JAVA = MAX_ORCAMENTO_JAVA
_MAX_TEXTO_GERAL_RISCO = MAX_TEXTO_GERAL_RISCO
_MAX_ORCAMENTO_TEXTO_GERAL = MAX_ORCAMENTO_TEXTO_GERAL


class AnalisadorRiscoPacote(ProtocoloAnalisadorRisco):
    """Avalia riscos de breaking changes Java, imports/adições, dependências aninhadas e arquivos sensíveis."""

    def __init__(
        self,
        diferenciador: Optional[ProtocoloDiferenciador] = None,
        configuracoes: ConfiguracoesSafePatch = CONFIGURACOES_PADRAO,
        leitor_bytecode: Optional[ProtocoloLeitorBytecodeJava] = None,
    ):
        self.diferenciador = diferenciador
        self.configuracoes = configuracoes
        self.leitor_bytecode = leitor_bytecode or LeitorBytecodeJava(configuracoes=configuracoes)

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
        total_bytes, excedeu = medir_bytes_linhas(linhas, max_bytes)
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
            MAX_CONFIG_RISCO_BYTES,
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
        desativar_cfr: bool = False,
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
            if eh_seguranca(r.caminho):
                achados.append(
                    AchadoRisco(
                        caminho=r.caminho,
                        nivel="critico",
                        categoria="seguranca",
                        titulo="Arquivo de segurança/certificado removido",
                    )
                )
            elif eh_sql(r.caminho):
                achados.append(
                    AchadoRisco(
                        caminho=r.caminho,
                        nivel="critico",
                        categoria="sql",
                        titulo="Script/migration SQL removido",
                    )
                )
            elif eh_codigo_java(r.caminho):
                achados.append(
                    AchadoRisco(
                        caminho=r.caminho,
                        nivel="alto",
                        categoria="remocao",
                        titulo="Classe/código Java removido (possível quebra de referência)",
                    )
                )
            elif eh_config(r.caminho) or eh_script(r.caminho):
                achados.append(
                    AchadoRisco(
                        caminho=r.caminho,
                        nivel="alto",
                        categoria="config" if eh_config(r.caminho) else "seguranca",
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
        orcamento_java = MAX_ORCAMENTO_JAVA
        alerta_orcamento_java_emitido = False
        orcamento_texto = MAX_ORCAMENTO_TEXTO_GERAL
        tentar_cfr = not desativar_cfr and self.diferenciador is not None

        # 3. Arquivos modificados (inspecionados antes para priorizar breaking changes no orçamento)
        for m in relatorio.modificados:
            if eh_caminho_dependencia_jar(m.caminho):
                continue

            if eh_seguranca(m.caminho):
                achados.append(
                    AchadoRisco(
                        caminho=m.caminho,
                        nivel="critico",
                        categoria="seguranca",
                        titulo="Arquivo sensível de segurança/certificado modificado",
                    )
                )

            if eh_sql(m.caminho):
                achados.append(
                    AchadoRisco(
                        caminho=m.caminho,
                        nivel="alto",
                        categoria="sql",
                        titulo="Script/migration SQL modificado",
                    )
                )

            if eh_script(m.caminho):
                achados.append(
                    AchadoRisco(
                        caminho=m.caminho,
                        nivel="alto",
                        categoria="seguranca",
                        titulo="Script executável modificado",
                    )
                )

            if eh_config(m.caminho):
                if m.base.tamanho_bytes > MAX_CONFIG_RISCO_BYTES or m.alvo.tamanho_bytes > MAX_CONFIG_RISCO_BYTES:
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

            if eh_codigo_java(m.caminho):
                achados_java: List[AchadoRisco] = []
                analise_arquivo_ok = False
                if analise_profunda and base_path and alvo_path and (self.diferenciador or self.leitor_bytecode):
                    if (
                        (m.base.eh_fonte_java and m.base.tamanho_bytes > MAX_ARQUIVO_RISCO_JAVA)
                        or (m.alvo.eh_fonte_java and m.alvo.tamanho_bytes > MAX_ARQUIVO_RISCO_JAVA)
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
                    if classes_inspecionadas >= MAX_CLASSES_RISCO or orcamento_java <= 0:
                        if not alerta_orcamento_java_emitido:
                            alerta_orcamento_java_emitido = True
                            achados.append(
                                AchadoRisco(
                                    caminho=m.caminho,
                                    nivel="medio",
                                    categoria="codigo",
                                    titulo="Orçamento global de inspeção Java atingido",
                                    detalhe=f"Limite de {MAX_CLASSES_RISCO} classes ou {MAX_ORCAMENTO_JAVA // (1024 * 1024)} MB",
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

                    ach_j, bytes_lidos, contou_profunda, analise_arquivo_ok = analisar_java_modificado(
                        m=m,
                        relatorio=relatorio,
                        base_path=base_path,
                        alvo_path=alvo_path,
                        ler_linhas_fn=self._ler_linhas_seguras,
                        leitor_bytecode=self.leitor_bytecode,
                        configuracoes=self.configuracoes,
                        tentar_cfr=tentar_cfr,
                    )
                    if bytes_lidos > 0:
                        orcamento_java = max(0, orcamento_java - bytes_lidos)
                    if contou_profunda:
                        classes_inspecionadas += 1
                        profunda_executada = True
                    if ach_j and len(ach_j) == 1 and "excede limite" in ach_j[0].titulo:
                        achados.extend(ach_j)
                        continue
                    achados_java.extend(ach_j)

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

            if eh_texto_geral(m.caminho) and not eh_seguranca(m.caminho) and not eh_sql(m.caminho) and not eh_script(m.caminho):
                diff_txt = relatorio.diffs_precomputados.get(m.caminho)
                qtd_add_txt = 0
                if diff_txt is not None:
                    qtd_add_txt = contar_linhas_adicionadas_diff(diff_txt)
                elif (
                    analise_profunda
                    and self.diferenciador
                    and base_path
                    and alvo_path
                    and orcamento_texto > 0
                    and m.base.tamanho_bytes <= MAX_TEXTO_GERAL_RISCO
                    and m.alvo.tamanho_bytes <= MAX_TEXTO_GERAL_RISCO
                ):
                    linhas_tb, bytes_tb, exc_tb = self._ler_linhas_seguras(
                        base_path,
                        m.base.caminho,
                        MAX_TEXTO_GERAL_RISCO,
                        caminho_origem=m.base.caminho_origem,
                    )
                    linhas_ta, bytes_ta, exc_ta = self._ler_linhas_seguras(
                        alvo_path,
                        m.alvo.caminho,
                        MAX_TEXTO_GERAL_RISCO,
                        caminho_origem=m.alvo.caminho_origem,
                    )
                    if not exc_tb and not exc_ta and linhas_tb is not None and linhas_ta is not None:
                        orcamento_texto = max(0, orcamento_texto - (bytes_tb + bytes_ta))
                        diff_mem_txt = list(
                            difflib.unified_diff(linhas_tb, linhas_ta, lineterm="", n=0)
                        )
                        qtd_add_txt = contar_linhas_adicionadas_diff(diff_mem_txt)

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
            if eh_seguranca(a.caminho):
                achados.append(
                    AchadoRisco(
                        caminho=a.caminho,
                        nivel="alto",
                        categoria="seguranca",
                        titulo="Novo arquivo de segurança/certificado adicionado",
                    )
                )
            elif eh_sql(a.caminho):
                achados.append(
                    AchadoRisco(
                        caminho=a.caminho,
                        nivel="alto",
                        categoria="sql",
                        titulo="Nova migration/script SQL adicionada",
                    )
                )
            elif eh_script(a.caminho):
                achados.append(
                    AchadoRisco(
                        caminho=a.caminho,
                        nivel="alto",
                        categoria="seguranca",
                        titulo="Novo script executável adicionado",
                    )
                )
            elif eh_config(a.caminho):
                achados.append(
                    AchadoRisco(
                        caminho=a.caminho,
                        nivel="medio" if "application" in a.caminho.lower() else "baixo",
                        categoria="config",
                        titulo="Novo arquivo de configuração adicionado",
                    )
                )
            elif eh_codigo_java(a.caminho):
                if analise_profunda and alvo_path and (self.diferenciador or self.leitor_bytecode):
                    if a.eh_fonte_java and a.tamanho_bytes > MAX_ARQUIVO_RISCO_JAVA:
                        achados.append(
                            AchadoRisco(
                                caminho=a.caminho,
                                nivel="medio",
                                categoria="codigo",
                                titulo="Nova classe/arquivo Java excede limite de inspeção",
                            )
                        )
                        continue
                    if classes_inspecionadas >= MAX_CLASSES_RISCO or orcamento_java <= 0:
                        if not alerta_orcamento_java_emitido:
                            alerta_orcamento_java_emitido = True
                            achados.append(
                                AchadoRisco(
                                    caminho=a.caminho,
                                    nivel="medio",
                                    categoria="codigo",
                                    titulo="Orçamento global de inspeção Java atingido",
                                    detalhe=f"Limite de {MAX_CLASSES_RISCO} classes ou {MAX_ORCAMENTO_JAVA // (1024 * 1024)} MB",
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

                    ach_add, bytes_add, contou_add = analisar_java_adicionado(
                        a=a,
                        alvo_path=alvo_path,
                        ler_linhas_fn=self._ler_linhas_seguras,
                        leitor_bytecode=self.leitor_bytecode,
                        configuracoes=self.configuracoes,
                        tentar_cfr=tentar_cfr,
                    )
                    if bytes_add > 0:
                        orcamento_java = max(0, orcamento_java - bytes_add)
                    if contou_add:
                        classes_inspecionadas += 1
                        profunda_executada = True
                    achados.extend(ach_add)
                    continue

                achados.append(
                    AchadoRisco(
                        caminho=a.caminho,
                        nivel="medio",
                        categoria="codigo",
                        titulo="Nova classe/arquivo Java adicionada",
                    )
                )

        achados_ordenados = tuple(
            sorted(
                achados,
                key=lambda item: (-NIVEIS_RISCO_ORDEM.get(item.nivel, 0), item.caminho, item.titulo),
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
