"""Caso de uso para renderização e exportação de relatórios em memória."""

from pathlib import Path
from typing import Any, Optional, Tuple, Union

from safepatch.application._provedores_padrao import (
    criar_exportador_html_padrao,
    criar_exportador_json_padrao,
    criar_exportador_md_padrao,
)
from safepatch.domain.excecoes import PacoteInvalidoError
from safepatch.domain.modelos import RelatorioComparacao
from safepatch.domain.protocolos import ProtocoloDiferenciador

CaminhoPath = Union[str, Path]


class ExportarRelatorioCasoDeUso:
    """Renderiza bytes UTF-8 de relatório completo em HTML, JSON ou Markdown."""

    def __init__(
        self,
        diferenciador: Optional[ProtocoloDiferenciador] = None,
        exportador_html: Optional[Any] = None,
        exportador_json: Optional[Any] = None,
        exportador_md: Optional[Any] = None,
    ):
        self.diferenciador = diferenciador
        self.exportador_html = exportador_html
        self.exportador_json = exportador_json
        self.exportador_md = exportador_md

    def executar(
        self,
        relatorio: RelatorioComparacao,
        formato: str,
        incluir_diff: bool = True,
        caminho_base: Optional[CaminhoPath] = None,
        caminho_alvo: Optional[CaminhoPath] = None,
        incluir_rastreabilidade_linhas: bool = True,
    ) -> Tuple[bytes, str, str]:
        """Gera (conteudo_bytes, content_type, nome_arquivo) no formato solicitado."""
        fmt = (formato or "").strip().lower()

        if fmt == "html":
            exp_html: Any = self.exportador_html or criar_exportador_html_padrao(self.diferenciador)
            if hasattr(exp_html, "para_html"):
                conteudo = exp_html.para_html(
                    relatorio,
                    incluir_diff=incluir_diff,
                    caminho_base=caminho_base,
                    caminho_alvo=caminho_alvo,
                    incluir_rastreabilidade_linhas=incluir_rastreabilidade_linhas,
                )
            else:
                conteudo = exp_html.renderizar_texto(
                    relatorio,
                    incluir_diff=incluir_diff,
                    caminho_base=caminho_base,
                    caminho_alvo=caminho_alvo,
                    incluir_rastreabilidade_linhas=incluir_rastreabilidade_linhas,
                )
            return conteudo.encode("utf-8"), "text/html; charset=utf-8", "safepatch-relatorio.html"

        if fmt == "json":
            exp_json: Any = self.exportador_json or criar_exportador_json_padrao(self.diferenciador)
            if hasattr(exp_json, "para_json"):
                conteudo = exp_json.para_json(
                    relatorio,
                    incluir_diff=incluir_diff,
                    caminho_base=caminho_base,
                    caminho_alvo=caminho_alvo,
                    incluir_rastreabilidade_linhas=incluir_rastreabilidade_linhas,
                )
            else:
                conteudo = exp_json.renderizar_texto(
                    relatorio,
                    incluir_diff=incluir_diff,
                    caminho_base=caminho_base,
                    caminho_alvo=caminho_alvo,
                    incluir_rastreabilidade_linhas=incluir_rastreabilidade_linhas,
                )
            return conteudo.encode("utf-8"), "application/json; charset=utf-8", "safepatch-relatorio.json"

        if fmt in ("md", "markdown"):
            exp_md: Any = self.exportador_md or criar_exportador_md_padrao(self.diferenciador)
            if hasattr(exp_md, "para_markdown"):
                conteudo = exp_md.para_markdown(
                    relatorio,
                    incluir_diff=incluir_diff,
                    caminho_base=caminho_base,
                    caminho_alvo=caminho_alvo,
                    incluir_commits_por_linha=incluir_rastreabilidade_linhas,
                )
            else:
                conteudo = exp_md.renderizar_texto(
                    relatorio,
                    incluir_diff=incluir_diff,
                    caminho_base=caminho_base,
                    caminho_alvo=caminho_alvo,
                    incluir_rastreabilidade_linhas=incluir_rastreabilidade_linhas,
                )
            return conteudo.encode("utf-8"), "text/markdown; charset=utf-8", "safepatch-relatorio.md"

        raise PacoteInvalidoError(f"Formato de exportação inválido: '{formato}'. Use html, json ou markdown.")
