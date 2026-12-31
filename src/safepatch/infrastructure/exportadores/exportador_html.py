"""Exportador de relatório visual moderno em formato HTML5 com segurança contra XSS (fachada)."""

import json
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Optional, Sequence, Tuple, Union

from safepatch.domain.modelos import (
    CommitGitInfo,
    RastreabilidadeArquivo,
    RelatorioComparacao,
    ResumoRiscoPacote,
)
from safepatch.domain.protocolos import ProtocoloDiferenciador, ProtocoloExportador
from safepatch.infrastructure.diff.motor_diff import (
    MotorDiff,
    chamar_diferenciador_diff_adicionado,
    chamar_diferenciador_diff_modificado,
    chamar_diferenciador_diff_removido,
)
from safepatch.infrastructure.exportadores.html_estilos import ESTILOS_RELATORIO_HTML
from safepatch.infrastructure.exportadores.html_script import SCRIPT_RELATORIO_HTML
from safepatch.infrastructure.exportadores.html_secoes import (
    CLASSE_RISCO_ALLOWLIST,
    ROTULO_RISCO_ALLOWLIST,
    chave_commit,
    classe_e_rotulo_risco,
    registrar_commit_db,
    renderizar_bloco_risco_arquivo,
    renderizar_diff_rastreado_html,
    renderizar_linha_commits,
    renderizar_link_seguro,
    renderizar_painel_risco,
    renderizar_secao_dependencias,
)
from safepatch.infrastructure.sistema_arquivos.escritor_atomico import escrever_arquivo_atomico
from safepatch.shared.sanitizacao import (
    escapar_html,
    escapar_json_para_html,
    formatar_diff_html,
    mascarar_uri_ssh,
)

CaminhoPath = Union[str, Path]

_CLASSE_RISCO_ALLOWLIST = CLASSE_RISCO_ALLOWLIST
_ROTULO_RISCO_ALLOWLIST = ROTULO_RISCO_ALLOWLIST


class ExportadorHTML(ProtocoloExportador):
    """Exporta o relatório em uma página HTML5 moderna, offline e protegida contra XSS."""

    def __init__(self, diferenciador: Optional[ProtocoloDiferenciador] = None):
        self.diferenciador = diferenciador

    @staticmethod
    def _renderizar_link_seguro(texto: str, url: Optional[str], classe: str = "commit-link") -> str:
        return renderizar_link_seguro(texto, url, classe=classe)

    @staticmethod
    def _chave_commit(commit: Optional[CommitGitInfo]) -> str:
        return chave_commit(commit)

    @staticmethod
    def _registrar_commit_db(
        commit: Optional[CommitGitInfo], commits_db: Dict[str, Dict[str, Any]]
    ) -> str:
        return registrar_commit_db(commit, commits_db)

    @classmethod
    def _renderizar_linha_commits(
        cls, caminho_escapado: str, commits_arq: Sequence[CommitGitInfo], tipo: str, colspan: int
    ) -> str:
        return renderizar_linha_commits(caminho_escapado, commits_arq, tipo, colspan)

    @classmethod
    def _renderizar_diff_rastreado_html(
        cls,
        rastr: RastreabilidadeArquivo,
        commits_db: Dict[str, Dict[str, Any]],
    ) -> str:
        return renderizar_diff_rastreado_html(rastr, commits_db)

    @staticmethod
    def _classe_e_rotulo_risco(nivel: str) -> Tuple[str, str]:
        return classe_e_rotulo_risco(nivel)

    @classmethod
    def _renderizar_bloco_risco_arquivo(
        cls, risco: Optional[ResumoRiscoPacote], caminho: str
    ) -> Tuple[str, str]:
        return renderizar_bloco_risco_arquivo(risco, caminho)

    @classmethod
    def _renderizar_painel_risco(cls, risco: Optional[ResumoRiscoPacote]) -> str:
        return renderizar_painel_risco(risco)

    @classmethod
    def _renderizar_secao_dependencias(cls, risco: Optional[ResumoRiscoPacote]) -> str:
        return renderizar_secao_dependencias(risco)

    def para_html(
        self,
        relatorio: RelatorioComparacao,
        incluir_diff: bool = False,
        caminho_base: Optional[CaminhoPath] = None,
        caminho_alvo: Optional[CaminhoPath] = None,
        incluir_rastreabilidade_linhas: bool = True,
    ) -> str:
        """Gera o código HTML completo e sanitizado."""
        diff_motor = self.diferenciador or (MotorDiff() if incluir_diff else None)
        data_formatada = datetime.now().strftime("%d/%m/%Y às %H:%M:%S")

        nome_base_escapado = escapar_html(mascarar_uri_ssh(relatorio.pacote_base))
        nome_alvo_escapado = escapar_html(mascarar_uri_ssh(relatorio.pacote_alvo))
        commits_db: Dict[str, Dict[str, Any]] = {}

        def _render_bloco_diff(caminho_arq: str, diff_linhas: Sequence[str]) -> str:
            rastr = (
                relatorio.rastreabilidade_por_arquivo.get(caminho_arq)
                if incluir_rastreabilidade_linhas
                else None
            )
            if rastr is not None and rastr.linhas:
                return self._renderizar_diff_rastreado_html(rastr, commits_db)
            return formatar_diff_html(diff_linhas)

        modificados_html = ""
        for m in relatorio.modificados:
            caminho_escapado = escapar_html(m.caminho)
            diff_row = ""

            if m.comparando_fonte_com_bytecode:
                badge_delta = '<span class="badge badge-info" title="Comparando bytecode compilado com código-fonte local">Bytecode ↔ Fonte</span>'
            else:
                sinal_classe = "badge-danger" if m.delta_bytes > 0 else "badge-info"
                badge_delta = f'<span class="badge {sinal_classe}">{m.delta_formatado}</span>'

            rotulo_origem = ""
            if m.alvo.caminho_origem and m.alvo.caminho_origem != m.caminho:
                rotulo_origem = f'<br><small style="color:var(--text-muted)">Fonte: {escapar_html(m.alvo.caminho_origem)}</small>'

            if incluir_diff and diff_motor and caminho_base and caminho_alvo:
                diff_linhas = relatorio.diffs_precomputados.get(m.caminho)
                if diff_linhas is None:
                    diff_linhas = chamar_diferenciador_diff_modificado(
                        diff_motor,
                        caminho_base,
                        caminho_alvo,
                        m.caminho,
                        caminho_interno_base=m.base.caminho,
                        caminho_interno_alvo=m.alvo.caminho,
                        caminho_origem_base=m.base.caminho_origem,
                        caminho_origem_alvo=m.alvo.caminho_origem,
                    )
                diff_formatado = _render_bloco_diff(m.caminho, diff_linhas)
                diff_row = f"""
                <tr class="diff-row" data-tipo="modificados" data-caminho="{caminho_escapado}">
                    <td colspan="6">
                        <details class="diff-details">
                            <summary>Ver Diff Estilo Git</summary>
                            <div class="diff-container">{diff_formatado}</div>
                        </details>
                    </td>
                </tr>
                """

            commits_arq = relatorio.commits_por_arquivo.get(m.caminho) or []
            commits_row = self._renderizar_linha_commits(caminho_escapado, commits_arq, "modificados", colspan=6)
            risco_arq, risco_html = self._renderizar_bloco_risco_arquivo(relatorio.risco, m.caminho)

            modificados_html += f"""
            <tr class="data-row" data-tipo="modificados" data-risco="{risco_arq}" data-caminho="{caminho_escapado}">
                <td class="col-file"><code title="{caminho_escapado}">{caminho_escapado}</code>{risco_html}{rotulo_origem}</td>
                <td>{m.base.tamanho_formatado}</td>
                <td>{m.alvo.tamanho_formatado}</td>
                <td>{badge_delta}</td>
                <td><code title="{escapar_html(m.base.hash_sha256)}">{escapar_html(m.base.hash_sha256[:10])}...</code></td>
                <td><code title="{escapar_html(m.alvo.hash_sha256)}">{escapar_html(m.alvo.hash_sha256[:10])}...</code></td>
            </tr>
            {diff_row}
            {commits_row}
            """

        adicionados_html = ""
        for a in relatorio.adicionados:
            caminho_escapado = escapar_html(a.caminho)
            diff_row = ""

            if incluir_diff and diff_motor and caminho_alvo:
                diff_linhas = relatorio.diffs_precomputados.get(a.caminho)
                if diff_linhas is None:
                    diff_linhas = chamar_diferenciador_diff_adicionado(
                        diff_motor,
                        caminho_alvo,
                        a.caminho,
                        caminho_origem=a.caminho_origem,
                    )
                diff_formatado = _render_bloco_diff(a.caminho, diff_linhas)
                diff_row = f"""
                <tr class="diff-row" data-tipo="adicionados" data-caminho="{caminho_escapado}">
                    <td colspan="3">
                        <details class="diff-details">
                            <summary>Ver Conteúdo Adicionado</summary>
                            <div class="diff-container">{diff_formatado}</div>
                        </details>
                    </td>
                </tr>
                """

            commits_arq = relatorio.commits_por_arquivo.get(a.caminho) or []
            commits_row = self._renderizar_linha_commits(caminho_escapado, commits_arq, "adicionados", colspan=3)
            risco_arq, risco_html = self._renderizar_bloco_risco_arquivo(relatorio.risco, a.caminho)

            adicionados_html += f"""
            <tr class="data-row" data-tipo="adicionados" data-risco="{risco_arq}" data-caminho="{caminho_escapado}">
                <td class="col-file"><code title="{caminho_escapado}">{caminho_escapado}</code>{risco_html}</td>
                <td>{a.tamanho_formatado}</td>
                <td><code title="{escapar_html(a.hash_sha256)}">{escapar_html(a.hash_sha256[:10])}...</code></td>
            </tr>
            {diff_row}
            {commits_row}
            """

        removidos_html = ""
        for r in relatorio.removidos:
            caminho_escapado = escapar_html(r.caminho)
            diff_row = ""

            if incluir_diff and diff_motor and caminho_base:
                diff_linhas = relatorio.diffs_precomputados.get(r.caminho)
                if diff_linhas is None:
                    diff_linhas = chamar_diferenciador_diff_removido(
                        diff_motor,
                        caminho_base,
                        r.caminho,
                        caminho_origem=r.caminho_origem,
                    )
                diff_formatado = _render_bloco_diff(r.caminho, diff_linhas)
                diff_row = f"""
                <tr class="diff-row" data-tipo="removidos" data-caminho="{caminho_escapado}">
                    <td colspan="3">
                        <details class="diff-details">
                            <summary>Ver Conteúdo Removido</summary>
                            <div class="diff-container">{diff_formatado}</div>
                        </details>
                    </td>
                </tr>
                """

            commits_arq = relatorio.commits_por_arquivo.get(r.caminho) or []
            commits_row = self._renderizar_linha_commits(caminho_escapado, commits_arq, "removidos", colspan=3)
            risco_arq, risco_html = self._renderizar_bloco_risco_arquivo(relatorio.risco, r.caminho)

            removidos_html += f"""
            <tr class="data-row" data-tipo="removidos" data-risco="{risco_arq}" data-caminho="{caminho_escapado}">
                <td class="col-file"><code title="{caminho_escapado}">{caminho_escapado}</code>{risco_html}</td>
                <td>{r.tamanho_formatado}</td>
                <td><code title="{escapar_html(r.hash_sha256)}">{escapar_html(r.hash_sha256[:10])}...</code></td>
            </tr>
            {diff_row}
            {commits_row}
            """

        secao_modificados = (
            f"""<section class='secao-categoria' data-categoria='modificados'>
                <h2>[~] Arquivos Modificados (Atenção / Conflitos)</h2>
                <div class='table-responsive'>
                    <table>
                        <colgroup>
                            <col style='width: 38%;'><col style='width: 12%;'><col style='width: 12%;'>
                            <col style='width: 14%;'><col style='width: 12%;'><col style='width: 12%;'>
                        </colgroup>
                        <thead>
                            <tr>
                                <th>Arquivo</th><th>Tamanho Base</th><th>Tamanho Alvo</th>
                                <th>Variação</th><th>SHA-256 Base</th><th>SHA-256 Alvo</th>
                            </tr>
                        </thead>
                        <tbody>{modificados_html}</tbody>
                    </table>
                </div>
            </section>"""
            if relatorio.modificados
            else ""
        )

        secao_adicionados = (
            f"""<section class='secao-categoria' data-categoria='adicionados'>
                <h2>[+] Arquivos Adicionados</h2>
                <div class='table-responsive'>
                    <table>
                        <colgroup><col style='width: 60%;'><col style='width: 15%;'><col style='width: 25%;'></colgroup>
                        <thead><tr><th>Arquivo</th><th>Tamanho</th><th>SHA-256</th></tr></thead>
                        <tbody>{adicionados_html}</tbody>
                    </table>
                </div>
            </section>"""
            if relatorio.adicionados
            else ""
        )

        secao_removidos = (
            f"""<section class='secao-categoria' data-categoria='removidos'>
                <h2>[-] Arquivos Removidos</h2>
                <div class='table-responsive'>
                    <table>
                        <colgroup><col style='width: 60%;'><col style='width: 15%;'><col style='width: 25%;'></colgroup>
                        <thead><tr><th>Arquivo</th><th>Tamanho</th><th>SHA-256</th></tr></thead>
                        <tbody>{removidos_html}</tbody>
                    </table>
                </div>
            </section>"""
            if relatorio.removidos
            else ""
        )

        painel_risco_html = self._renderizar_painel_risco(relatorio.risco)
        secao_dependencias_html = self._renderizar_secao_dependencias(relatorio.risco)
        commits_db_json = escapar_json_para_html(json.dumps(commits_db, ensure_ascii=False))

        return f"""<!DOCTYPE html>
<html lang="pt-BR" data-theme="dark">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline';">
    <title>SafePatch — Relatório de Comparação - {nome_alvo_escapado}</title>
    <style>
{ESTILOS_RELATORIO_HTML}
    </style>
</head>
<body>
    <div class="container">
        <header>
            <div class="header-top">
                <div class="brand">
                    <svg class="brand-mark" viewBox="0 0 64 64" width="26" height="26" fill="none" aria-hidden="true">
                        <rect x="2" y="2" width="60" height="60" rx="10" fill="var(--surface)" stroke="var(--border)" stroke-width="2.5" />
                        <path d="M32 10L50 17V31.5C50 42.6 42.4 50.8 32 54.4C21.6 50.8 14 42.6 14 31.5V17L32 10Z" fill="var(--accent-soft)" stroke="var(--primary)" stroke-width="2.8" stroke-linejoin="round" />
                        <path d="M23 26H31M27 22V30" stroke="var(--success)" stroke-width="2.8" stroke-linecap="round" />
                        <path d="M34 38H42" stroke="var(--danger)" stroke-width="2.8" stroke-linecap="round" />
                        <path d="M23 38H29M35 26H41" stroke="var(--primary)" stroke-width="2.8" stroke-linecap="round" />
                    </svg>
                    <span class="brand-wordmark">SAFEPATCH</span>
                </div>
                <button type="button" id="btn-tema-relatorio" class="mono-btn">Claro</button>
            </div>
            <h1>Relatório de Comparação de Pacotes</h1>
            <div class="meta">
                <p><strong>Base:</strong> <code>{nome_base_escapado}</code> &nbsp;|&nbsp; <strong>Alvo:</strong> <code>{nome_alvo_escapado}</code></p>
                <p>Gerado em: {data_formatada}</p>
            </div>
        </header>

        <div class="grid">
            <div class="card modificados">
                <div class="number">{relatorio.total_modificados}</div>
                <div class="label">Modificados</div>
            </div>
            <div class="card adicionados">
                <div class="number">{relatorio.total_adicionados}</div>
                <div class="label">Adicionados</div>
            </div>
            <div class="card removidos">
                <div class="number">{relatorio.total_removidos}</div>
                <div class="label">Removidos</div>
            </div>
            <div class="card inalterados">
                <div class="number">{relatorio.total_inalterados}</div>
                <div class="label">Inalterados</div>
            </div>
        </div>

        {painel_risco_html}

        <div class="search-filter-box">
            <div class="search-wrapper">
                <input type="text" id="filtro-busca" placeholder="Filtrar por nome do arquivo ou pacote (ex: UserDTO, .xml, service)..." autocomplete="off" />
            </div>
            <div class="filtro-botoes">
                <button type="button" class="btn-filtro ativo" data-tipo="todos">Todos</button>
                <button type="button" class="btn-filtro" data-tipo="modificados">Modificados ({relatorio.total_modificados})</button>
                <button type="button" class="btn-filtro" data-tipo="adicionados">Adicionados ({relatorio.total_adicionados})</button>
                <button type="button" class="btn-filtro" data-tipo="removidos">Removidos ({relatorio.total_removidos})</button>
                <span id="status-filtro" class="badge-status-filtro"></span>
            </div>
        </div>

        <div id="empty-state" class="empty-filter-state">
            Nenhum arquivo encontrado para o filtro atual.
        </div>

        {secao_dependencias_html}
        {secao_modificados}
        {secao_adicionados}
        {secao_removidos}

        <div class="footer">
            Make With Coffee by <a href="https://matheusbraga.dev" target="_blank" rel="noopener noreferrer">matheusbraga.dev</a>
        </div>
    </div>

    <div id="sp-blame-popover" class="blame-popover" hidden role="dialog" aria-label="Detalhes de rastreabilidade Git"></div>
    <script type="application/json" id="sp-commits-db">{commits_db_json}</script>

    <script>
{SCRIPT_RELATORIO_HTML}
    </script>
</body>
</html>
"""

    def renderizar_texto(
        self,
        relatorio: RelatorioComparacao,
        incluir_diff: bool = False,
        caminho_base: Optional[CaminhoPath] = None,
        caminho_alvo: Optional[CaminhoPath] = None,
        incluir_rastreabilidade_linhas: bool = False,
    ) -> str:
        """Implementa ProtocoloRenderizadorRelatorio gerando HTML completo em memória."""
        return self.para_html(
            relatorio,
            incluir_diff=incluir_diff,
            caminho_base=caminho_base,
            caminho_alvo=caminho_alvo,
            incluir_rastreabilidade_linhas=incluir_rastreabilidade_linhas,
        )

    def exportar(
        self,
        relatorio: RelatorioComparacao,
        caminho_arquivo: CaminhoPath,
        incluir_diff: bool = False,
        caminho_base: Optional[CaminhoPath] = None,
        caminho_alvo: Optional[CaminhoPath] = None,
        incluir_rastreabilidade_linhas: bool = True,
    ) -> None:
        """Gera e grava o relatório em arquivo HTML de forma atômica."""
        conteudo = self.para_html(
            relatorio,
            incluir_diff=incluir_diff,
            caminho_base=caminho_base,
            caminho_alvo=caminho_alvo,
            incluir_rastreabilidade_linhas=incluir_rastreabilidade_linhas,
        )
        escrever_arquivo_atomico(caminho_arquivo, conteudo)
