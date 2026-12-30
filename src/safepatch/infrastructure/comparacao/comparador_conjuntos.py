import fnmatch
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Union
from safepatch.domain.modelos import ArquivoInfo, ArquivoModificadoInfo, RelatorioComparacao
from safepatch.domain.protocolos import ProtocoloComparador, ProtocoloDiferenciador
from safepatch.infrastructure.diff.motor_diff import chamar_diferenciador_obter_linhas
from safepatch.shared.normalizador_java import (
    PREFIXOS_CONTAINER_JAVA,
    remover_prefixo_container_java,
    sao_codigos_java_equivalentes,
)

CaminhoPath = Union[str, Path]


class ComparadorPacotesConjuntos(ProtocoloComparador):
    """Compara dois inventários de pacotes e categoriza os arquivos."""

    def __init__(
        self,
        padroes_ignorar: Optional[Sequence[str]] = None,
        padroes_filtro: Optional[Sequence[str]] = None,
        diferenciador: Optional[ProtocoloDiferenciador] = None,
    ):
        self.padroes_ignorar: List[str] = list(padroes_ignorar) if padroes_ignorar else []
        self.padroes_filtro: List[str] = list(padroes_filtro) if padroes_filtro else []
        self.diferenciador = diferenciador

    def _corresponde_filtro(self, caminho: str) -> bool:
        """Verifica se o caminho atende a pelo menos um dos padrões de inclusão configurados."""
        if not self.padroes_filtro:
            return True
        for padrao in self.padroes_filtro:
            if fnmatch.fnmatch(caminho, padrao) or (
                not any(c in padrao for c in ("*", "?", "[")) and padrao in caminho
            ):
                return True
        return False

    def _deve_ignorar(self, caminho: str) -> bool:
        """Verifica se o caminho corresponde a algum padrão glob de exclusão configurado."""
        for padrao in self.padroes_ignorar:
            if fnmatch.fnmatch(caminho, padrao):
                return True
        return False

    @staticmethod
    def _possui_prefixo_container(inventario: Dict[str, ArquivoInfo]) -> bool:
        """Verifica se o inventário contém caminhos sob BOOT-INF/classes/ ou WEB-INF/classes/."""
        return any(caminho.startswith(PREFIXOS_CONTAINER_JAVA) for caminho in inventario)

    @classmethod
    def _deve_normalizar_prefixos(
        cls,
        inventario_base: Dict[str, ArquivoInfo],
        inventario_alvo: Dict[str, ArquivoInfo],
    ) -> bool:
        """Ativa pareamento canônico quando um dos lados é fonte .java ou diverge no prefixo de container."""
        tem_fonte_java = any(arq.eh_fonte_java for arq in inventario_base.values()) or any(
            arq.eh_fonte_java for arq in inventario_alvo.values()
        )
        if tem_fonte_java:
            return True
        return cls._possui_prefixo_container(inventario_base) != cls._possui_prefixo_container(
            inventario_alvo
        )

    @staticmethod
    def _indexar_inventario(
        inventario: Dict[str, ArquivoInfo], normalizar_prefixos: bool
    ) -> Dict[str, ArquivoInfo]:
        """Indexa o inventário pela chave canônica quando necessário, preservando ArquivoInfo original."""
        if not normalizar_prefixos:
            return dict(inventario)

        indexado: Dict[str, ArquivoInfo] = {}
        for caminho, arq in inventario.items():
            chave = remover_prefixo_container_java(caminho)
            if chave not in indexado:
                indexado[chave] = arq
        return indexado

    def comparar(
        self,
        nome_base: str,
        inventario_base: Dict[str, ArquivoInfo],
        nome_alvo: str,
        inventario_alvo: Dict[str, ArquivoInfo],
        caminho_base: Optional[CaminhoPath] = None,
        caminho_alvo: Optional[CaminhoPath] = None,
        diferenciador: Optional[ProtocoloDiferenciador] = None,
    ) -> RelatorioComparacao:
        """Confronta os inventários e classifica em adicionados, removidos, inalterados e modificados."""
        relatorio = RelatorioComparacao(pacote_base=nome_base, pacote_alvo=nome_alvo)
        diff_engine = diferenciador or self.diferenciador

        tem_fonte_java = any(arq.eh_fonte_java for arq in inventario_base.values()) or any(
            arq.eh_fonte_java for arq in inventario_alvo.values()
        )
        normalizar = self._deve_normalizar_prefixos(inventario_base, inventario_alvo)
        mapa_base = self._indexar_inventario(inventario_base, normalizar)
        mapa_alvo = self._indexar_inventario(inventario_alvo, normalizar)

        todos_caminhos = set(mapa_base.keys()) | set(mapa_alvo.keys())
        caminhos_filtrados_base = set()
        caminhos_filtrados_alvo = set()

        for caminho in sorted(todos_caminhos):
            if not self._corresponde_filtro(caminho):
                continue
            if self._deve_ignorar(caminho):
                relatorio.ignorados.append(caminho)
                continue
            if caminho in mapa_base:
                caminhos_filtrados_base.add(caminho)
            if caminho in mapa_alvo:
                caminhos_filtrados_alvo.add(caminho)

        # 1. Adicionados: presentes no alvo mas não na base
        for caminho in sorted(caminhos_filtrados_alvo - caminhos_filtrados_base):
            relatorio.adicionados.append(mapa_alvo[caminho])

        # 2. Removidos: presentes na base mas não no alvo
        for caminho in sorted(caminhos_filtrados_base - caminhos_filtrados_alvo):
            # Em comparação com código-fonte .java, o arquivo .java principal já cobre suas inner classes
            if tem_fonte_java and "$" in caminho and caminho.endswith(".class"):
                classe_externa = caminho.split("$")[0] + ".class"
                if classe_externa in caminhos_filtrados_alvo:
                    continue
            relatorio.removidos.append(mapa_base[caminho])

        # 3. Intersecção: presentes em ambos
        interseccao = sorted(caminhos_filtrados_base & caminhos_filtrados_alvo)
        pre_aquecer = getattr(diff_engine, "pre_aquecer_descompilacao", None)
        if callable(pre_aquecer) and diff_engine and caminho_base and caminho_alvo:
            classes_base: List[str] = []
            classes_alvo: List[str] = []
            for caminho in interseccao:
                arq_base = mapa_base[caminho]
                arq_alvo = mapa_alvo[caminho]
                if arq_base.hash_sha256 != arq_alvo.hash_sha256 and (
                    arq_base.eh_fonte_java or arq_alvo.eh_fonte_java
                ):
                    if not arq_base.eh_fonte_java and arq_base.caminho.endswith(".class"):
                        classes_base.append(arq_base.caminho)
                    if not arq_alvo.eh_fonte_java and arq_alvo.caminho.endswith(".class"):
                        classes_alvo.append(arq_alvo.caminho)
            if classes_base:
                pre_aquecer(caminho_base, classes_base)
            if classes_alvo:
                pre_aquecer(caminho_alvo, classes_alvo)

        for caminho in interseccao:
            arq_base = mapa_base[caminho]
            arq_alvo = mapa_alvo[caminho]

            if arq_base.hash_sha256 == arq_alvo.hash_sha256:
                relatorio.inalterados.append(arq_alvo)
            elif (arq_base.eh_fonte_java or arq_alvo.eh_fonte_java) and diff_engine and caminho_base and caminho_alvo:
                linhas_base = chamar_diferenciador_obter_linhas(
                    diff_engine, caminho_base, arq_base.caminho, caminho_origem=arq_base.caminho_origem
                )
                linhas_alvo = chamar_diferenciador_obter_linhas(
                    diff_engine, caminho_alvo, arq_alvo.caminho, caminho_origem=arq_alvo.caminho_origem
                )
                if (
                    linhas_base is not None
                    and linhas_alvo is not None
                    and sao_codigos_java_equivalentes("".join(linhas_base), "".join(linhas_alvo))
                ):
                    relatorio.inalterados.append(arq_alvo)
                else:
                    relatorio.modificados.append(
                        ArquivoModificadoInfo(
                            caminho=caminho,
                            base=arq_base,
                            alvo=arq_alvo,
                        )
                    )
            else:
                relatorio.modificados.append(
                    ArquivoModificadoInfo(
                        caminho=caminho,
                        base=arq_base,
                        alvo=arq_alvo,
                    )
                )

        return relatorio
