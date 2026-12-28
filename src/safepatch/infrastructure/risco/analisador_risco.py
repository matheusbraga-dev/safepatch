"""Orquestrador concreto de análise de risco e impacto entre pacotes Java/compactados."""

from pathlib import Path
from typing import Dict, List, Optional, Union

from safepatch.config.configuracoes import CONFIGURACOES_PADRAO, ConfiguracoesSafePatch
from safepatch.domain.modelos import (
    NIVEIS_RISCO_ORDEM,
    AchadoRisco,
    RelatorioComparacao,
    ResumoRiscoPacote,
)
from safepatch.domain.protocolos import ProtocoloAnalisadorRisco, ProtocoloDiferenciador
from safepatch.infrastructure.risco.analisador_assinaturas_java import (
    detectar_breaking_changes_java,
)
from safepatch.infrastructure.risco.analisador_configs_e_deps import (
    analisar_dependencias_aninhadas,
    comparar_configs_sem_segredos,
    eh_caminho_dependencia_jar,
)

CaminhoPath = Union[str, Path]

_EXTS_SEGURANCA = (".jks", ".p12", ".pfx", ".pem", ".key", ".crt", ".cer", ".keystore", ".truststore")
_EXTS_SCRIPTS = (".sh", ".bat", ".cmd", ".ps1")
_EXTS_CONFIG = (".properties", ".yml", ".yaml", ".xml")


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
    return False


def _eh_script(caminho: str) -> bool:
    return caminho.lower().endswith(_EXTS_SCRIPTS)


def _eh_config(caminho: str) -> bool:
    norm = caminho.replace("\\", "/").lower()
    nome = norm.rsplit("/", 1)[-1]
    return norm.endswith(_EXTS_CONFIG) or nome == "manifest.mf"


def _eh_codigo_java(caminho: str) -> bool:
    return caminho.lower().endswith((".class", ".java"))


class AnalisadorRiscoPacote(ProtocoloAnalisadorRisco):
    """Avalia riscos de breaking changes Java, dependências aninhadas e arquivos sensíveis."""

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

    def _ler_texto_seguro(
        self, caminho_pacote: Optional[Path], caminho_interno: str
    ) -> Optional[str]:
        if caminho_pacote is None or self.diferenciador is None:
            return None
        try:
            linhas = self.diferenciador.obter_linhas(caminho_pacote, caminho_interno)
            if linhas is None:
                return None
            texto = "".join(linhas)
            if len(texto.encode("utf-8", errors="replace")) > 1 * 1024 * 1024:
                return None
            return texto
        except Exception:
            return None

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

        # 3. Arquivos adicionados (excluindo JARs de dependência já tratados)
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

        # 4. Arquivos modificados
        profunda_executada = False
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
                txt_b = self._ler_texto_seguro(base_path, m.base.caminho)
                txt_a = self._ler_texto_seguro(alvo_path, m.alvo.caminho)
                if txt_b is not None and txt_a is not None and m.caminho.lower().endswith((".properties", ".yml", ".yaml", ".xml")):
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
                quebras: List[AchadoRisco] = []
                analise_arquivo_ok = False
                if analise_profunda and self.diferenciador and base_path and alvo_path:
                    try:
                        linhas_b = self.diferenciador.obter_linhas(base_path, m.base.caminho)
                        linhas_a = self.diferenciador.obter_linhas(alvo_path, m.alvo.caminho)
                    except Exception:
                        linhas_b, linhas_a = None, None
                    if linhas_b is not None and linhas_a is not None:
                        profunda_executada = True
                        analise_arquivo_ok = True
                        quebras = detectar_breaking_changes_java(m.caminho, linhas_b, linhas_a)

                if quebras:
                    achados.extend(quebras)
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
        for a in achados_ordenados:
            if a.nivel in totais:
                totais[a.nivel] += 1
            ordem = NIVEIS_RISCO_ORDEM.get(a.nivel, 0)
            if ordem > maior_ordem:
                maior_ordem = ordem
                nivel_geral = a.nivel

        return ResumoRiscoPacote(
            nivel_geral=nivel_geral,
            analise_profunda_executada=profunda_executada,
            totais_por_nivel=totais,
            achados=achados_ordenados,
            dependencias=tuple(dependencias),
        )
