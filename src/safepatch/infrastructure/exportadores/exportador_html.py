"""Exportador de relatório visual moderno em formato HTML5 com segurança contra XSS."""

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
from safepatch.infrastructure.sistema_arquivos.escritor_atomico import escrever_arquivo_atomico
from safepatch.shared.sanitizacao import (
    escapar_html,
    escapar_json_para_html,
    formatar_diff_html,
    mascarar_uri_ssh,
    sanitizar_url_http,
)

CaminhoPath = Union[str, Path]

_CLASSE_RISCO_ALLOWLIST: Dict[str, str] = {
    "critico": "risco-critico",
    "alto": "risco-alto",
    "medio": "risco-medio",
    "baixo": "risco-baixo",
    "nenhum": "risco-nenhum",
}
_ROTULO_RISCO_ALLOWLIST: Dict[str, str] = {
    "critico": "CRÍTICO",
    "alto": "ALTO",
    "medio": "MÉDIO",
    "baixo": "BAIXO",
    "nenhum": "NENHUM",
}


class ExportadorHTML(ProtocoloExportador):
    """Exporta o relatório em uma página HTML5 moderna, offline e protegida contra XSS."""

    def __init__(self, diferenciador: Optional[ProtocoloDiferenciador] = None):
        self.diferenciador = diferenciador

    @staticmethod
    def _renderizar_link_seguro(texto: str, url: Optional[str], classe: str = "commit-link") -> str:
        """Renderiza link externo apenas para URLs http/https válidas."""
        url_segura = sanitizar_url_http(url)
        if not url_segura:
            return f"<span>{escapar_html(texto)}</span>"
        return (
            f'<a class="{escapar_html(classe)}" href="{escapar_html(url_segura)}" '
            f'target="_blank" rel="noopener noreferrer">{escapar_html(texto)}</a>'
        )

    @staticmethod
    def _chave_commit(commit: Optional[CommitGitInfo]) -> str:
        if commit is None:
            return ""
        return commit.hash_completo or commit.hash_curto

    @staticmethod
    def _registrar_commit_db(
        commit: Optional[CommitGitInfo], commits_db: Dict[str, Dict[str, Any]]
    ) -> str:
        """Registra commit sanitizado no índice JSON da página e retorna sua chave."""
        chave = ExportadorHTML._chave_commit(commit)
        if not chave:
            return ""
        assert commit is not None
        if chave not in commits_db:
            data_curta = commit.data_iso[:10] if len(commit.data_iso) >= 10 else commit.data_iso
            commits_db[chave] = {
                "hash": commit.hash_curto,
                "hash_completo": commit.hash_completo or "",
                "autor": commit.autor,
                "data": commit.data_iso,
                "data_curta": data_curta,
                "mensagem": commit.mensagem,
                "url_commit": sanitizar_url_http(commit.url_commit) or "",
                "mr_id": commit.mr_id or "",
                "mr_titulo": commit.mr_titulo or "",
                "url_mr": sanitizar_url_http(commit.url_mr) or "",
            }
        return chave

    @classmethod
    def _renderizar_linha_commits(
        cls, caminho_escapado: str, commits_arq: Sequence[CommitGitInfo], tipo: str, colspan: int
    ) -> str:
        """Renderiza a linha expansível de commits Git para um arquivo."""
        if not commits_arq:
            return ""
        partes = []
        for c in commits_arq:
            badge_diff = ""
            if getattr(c, "origem_diff", False):
                qtd = getattr(c, "linhas_no_diff", 0)
                detalhe = f" · {qtd} linha(s)" if qtd > 0 else ""
                badge_diff = f" <strong style='color:#d97706;'>[MODIFICOU O DIFF{escapar_html(detalhe)}]</strong>"
            data_curta = c.data_iso[:10] if len(c.data_iso) >= 10 else c.data_iso
            hash_html = f"<code>{cls._renderizar_link_seguro(c.hash_curto, getattr(c, 'url_commit', None), 'commit-link')}</code>"
            mr_html = ""
            mr_id = getattr(c, "mr_id", None)
            if mr_id:
                mr_link = cls._renderizar_link_seguro(mr_id, getattr(c, "url_mr", None), "mr-badge")
                mr_html = f' <span class="mr-chip">MR {mr_link}</span>'
            partes.append(
                f"<li>{hash_html}{badge_diff}{mr_html} · "
                f"<span>{escapar_html(data_curta)}</span> · "
                f"<strong>{escapar_html(c.autor)}</strong> — {escapar_html(c.mensagem)}</li>"
            )
        itens_commit = "".join(partes)
        return f"""
                <tr class="diff-row" data-tipo="{escapar_html(tipo)}" data-caminho="{caminho_escapado}">
                    <td colspan="{colspan}">
                        <details class="diff-details">
                            <summary>Commits Git ({len(commits_arq)})</summary>
                            <ul class="commits-lista">{itens_commit}</ul>
                        </details>
                    </td>
                </tr>
                """

    @classmethod
    def _renderizar_diff_rastreado_html(
        cls,
        rastr: RastreabilidadeArquivo,
        commits_db: Dict[str, Dict[str, Any]],
    ) -> str:
        """Renderiza o diff com gutter lateral agrupado por commit e diferenciação visual."""
        for c_obj in rastr.commits_detalhes.values():
            cls._registrar_commit_db(c_obj, commits_db)

        linhas_html = [
            '<div class="diff-toolbar">'
            '<div class="diff-legend">'
            '<span class="legend-item legend-add">+ Adicionado</span>'
            '<span class="legend-item legend-mod">~ Modificado</span>'
            '<span class="legend-item legend-del">- Removido</span>'
            "</div>"
            '<button type="button" class="btn-toggle-blame" aria-pressed="true">Ocultar autoria</button>'
            "</div>",
            '<div class="diff-blame-grid">',
        ]

        grupo_anterior: Optional[Tuple[str, str, str]] = None

        for linha in rastr.linhas:
            op = linha.operacao
            conteudo_esc = escapar_html(linha.conteudo)

            if op == "meta":
                grupo_anterior = None
                linhas_html.append(
                    f'<div class="diff-line diff-meta diff-span-all">{conteudo_esc}</div>'
                )
                continue

            if op == "hunk":
                grupo_anterior = None
                linhas_html.append(
                    f'<div class="diff-line diff-hunk diff-span-all">{conteudo_esc}</div>'
                )
                continue

            num_base = str(linha.numero_linha_base) if linha.numero_linha_base is not None else ""
            num_alvo = str(linha.numero_linha_alvo) if linha.numero_linha_alvo is not None else ""

            if op == "contexto":
                grupo_anterior = None
                linhas_html.append(
                    '<div class="diff-grid-row op-ctx">'
                    '<div class="diff-blame-cell"></div>'
                    f'<div class="diff-lnum">{num_base}</div>'
                    f'<div class="diff-lnum">{num_alvo}</div>'
                    f'<div class="diff-code diff-ctx">{conteudo_esc}</div>'
                    "</div>"
                )
                continue

            key_p = cls._registrar_commit_db(linha.commit_principal, commits_db)
            key_o = cls._registrar_commit_db(linha.commit_origem_anterior, commits_db)
            grupo_atual = (op, key_p, key_o)
            mesmo_grupo = grupo_atual == grupo_anterior
            grupo_anterior = grupo_atual

            if op == "adicionado":
                op_cls = "op-add"
                code_cls = "diff-add"
                sinal_op = "+"
            elif op == "modificado":
                op_cls = "op-mod"
                code_cls = "diff-add" if linha.conteudo.startswith("+") else "diff-del"
                sinal_op = "~"
            else:
                op_cls = "op-del"
                code_cls = "diff-del"
                sinal_op = "-"

            gutter_html = ""
            if key_p or key_o:
                if mesmo_grupo:
                    gutter_html = f'<span class="blame-cont {op_cls}" aria-hidden="true"></span>'
                else:
                    c_ref = linha.commit_principal or linha.commit_origem_anterior
                    c_orig = linha.commit_origem_anterior
                    data_curta = (
                        c_ref.data_iso[:10] if c_ref and len(c_ref.data_iso) >= 10 else (c_ref.data_iso if c_ref else "")
                    )
                    autor_curto = c_ref.autor.split()[0] if c_ref and c_ref.autor else ""
                    if len(autor_curto) > 12:
                        autor_curto = autor_curto[:11] + "…"

                    if op == "removido" and linha.commit_principal and c_orig:
                        rotulo_txt = f"{sinal_op} {linha.commit_principal.hash_curto} ← {c_orig.hash_curto}"
                    elif op == "modificado" and linha.commit_principal and c_orig:
                        rotulo_txt = f"{sinal_op} {linha.commit_principal.hash_curto} · {autor_curto}"
                    elif c_ref:
                        rotulo_txt = f"{sinal_op} {c_ref.hash_curto} · {autor_curto} · {data_curta}"
                    else:
                        rotulo_txt = f"{sinal_op} sem histórico"

                    mr_badge = ""
                    c_mr = linha.commit_principal if (linha.commit_principal and linha.commit_principal.mr_id) else c_orig
                    if c_mr and c_mr.mr_id:
                        mr_badge = f'<span class="pill-mr">{escapar_html(c_mr.mr_id)}</span>'

                    gutter_html = (
                        f'<button type="button" class="blame-pill {op_cls}" '
                        f'data-commit-key="{escapar_html(key_p)}" '
                        f'data-orig-key="{escapar_html(key_o)}" '
                        f'data-operacao="{escapar_html(op)}" '
                        f'title="Ver autoria e links do commit">'
                        f'<span class="pill-txt">{escapar_html(rotulo_txt)}</span>'
                        f"{mr_badge}"
                        "</button>"
                    )

            linhas_html.append(
                f'<div class="diff-grid-row {op_cls}">'
                f'<div class="diff-blame-cell">{gutter_html}</div>'
                f'<div class="diff-lnum">{num_base}</div>'
                f'<div class="diff-lnum">{num_alvo}</div>'
                f'<div class="diff-code {code_cls}">{conteudo_esc}</div>'
                "</div>"
            )

        linhas_html.append("</div>")
        return "\n".join(linhas_html)

    @staticmethod
    def _classe_e_rotulo_risco(nivel: str) -> Tuple[str, str]:
        chave = nivel if nivel in _CLASSE_RISCO_ALLOWLIST else "nenhum"
        return _CLASSE_RISCO_ALLOWLIST[chave], _ROTULO_RISCO_ALLOWLIST[chave]

    @classmethod
    def _renderizar_bloco_risco_arquivo(
        cls, risco: Optional[ResumoRiscoPacote], caminho: str
    ) -> Tuple[str, str]:
        """Retorna (nivel_normalizado, html_badge_e_motivos) para a linha do arquivo."""
        if risco is None:
            return "nenhum", ""
        achados = risco.achados_do_arquivo(caminho)
        if not achados:
            return "nenhum", ""
        maior = risco.maior_nivel_arquivo(caminho)
        classe_css, rotulo = cls._classe_e_rotulo_risco(maior)
        itens_html = "".join(
            f'<li><span class="badge-risco {cls._classe_e_rotulo_risco(a.nivel)[0]}">'
            f"{escapar_html(cls._classe_e_rotulo_risco(a.nivel)[1])}</span> "
            f"<strong>{escapar_html(a.titulo)}</strong>"
            + (f" — <code>{escapar_html(a.detalhe)}</code>" if a.detalhe else "")
            + "</li>"
            for a in achados[:6]
        )
        bloco = (
            f' <span class="badge-risco {classe_css}" title="Maior severidade detectada neste arquivo">{escapar_html(rotulo)}</span>'
            f'<ul class="risco-motivos">{itens_html}</ul>'
        )
        return (maior if maior in _CLASSE_RISCO_ALLOWLIST else "nenhum"), bloco

    @classmethod
    def _renderizar_painel_risco(cls, risco: Optional[ResumoRiscoPacote]) -> str:
        """Renderiza o Painel Executivo de Risco e filtros por severidade."""
        if risco is None:
            return ""
        classe_geral, rotulo_geral = cls._classe_e_rotulo_risco(risco.nivel_geral)
        totais = risco.totais_por_nivel
        c_crit = int(totais.get("critico", 0))
        c_alto = int(totais.get("alto", 0))
        c_med = int(totais.get("medio", 0))
        c_baix = int(totais.get("baixo", 0))
        modo_txt = "Análise profunda (contratos Java + estrutural)" if risco.analise_profunda_executada else "Análise estrutural (configs, SQL, segurança e dependências)"
        return f"""
        <section class="painel-risco">
            <div class="painel-risco-topo">
                <div>
                    <h2>Análise de Risco e Impacto do Patch</h2>
                    <p class="meta">{escapar_html(modo_txt)} · {len(risco.achados)} achado(s) · {len(risco.dependencias)} dependência(s) analisada(s)</p>
                </div>
                <div class="risco-geral-box">
                    <span class="risco-geral-label">Risco Geral</span>
                    <span class="badge-risco {classe_geral} badge-risco-lg">{escapar_html(rotulo_geral)}</span>
                </div>
            </div>
            <div class="risco-contadores">
                <button type="button" class="btn-risco ativo" data-risco-filtro="todos">Todos os riscos</button>
                <button type="button" class="btn-risco risco-critico" data-risco-filtro="critico">Crítico ({c_crit})</button>
                <button type="button" class="btn-risco risco-alto" data-risco-filtro="alto">Alto ({c_alto})</button>
                <button type="button" class="btn-risco risco-medio" data-risco-filtro="medio">Médio ({c_med})</button>
                <button type="button" class="btn-risco risco-baixo" data-risco-filtro="baixo">Baixo ({c_baix})</button>
            </div>
        </section>
        """

    @classmethod
    def _renderizar_secao_dependencias(cls, risco: Optional[ResumoRiscoPacote]) -> str:
        """Renderiza tabela dedicada de dependências aninhadas (BOOT-INF/lib, WEB-INF/lib)."""
        if risco is None or not risco.dependencias:
            return ""
        linhas = []
        for dep in risco.dependencias:
            classe_css, rotulo = cls._classe_e_rotulo_risco(dep.nivel_risco)
            grupo = f"<br><small style='color:var(--text-muted)'>{escapar_html(dep.group_id)}</small>" if dep.group_id else ""
            linhas.append(
                "<tr>"
                f"<td><code>{escapar_html(dep.nome_artefato)}</code>{grupo}</td>"
                f"<td>{escapar_html(dep.status)}</td>"
                f"<td><code>{escapar_html(dep.versao_base or '—')}</code></td>"
                f"<td><code>{escapar_html(dep.versao_alvo or '—')}</code></td>"
                f"<td>{escapar_html(dep.tipo_bump or '—')}</td>"
                f"<td><span class='badge-risco {classe_css}'>{escapar_html(rotulo)}</span></td>"
                "</tr>"
            )
        corpo = "".join(linhas)
        return f"""
        <section class="secao-dependencias">
            <h2>[📦] Dependências Aninhadas ({len(risco.dependencias)})</h2>
            <div class="table-responsive">
                <table>
                    <colgroup>
                        <col style="width: 32%;"><col style="width: 14%;"><col style="width: 16%;">
                        <col style="width: 16%;"><col style="width: 10%;"><col style="width: 12%;">
                    </colgroup>
                    <thead>
                        <tr>
                            <th>Artefato</th><th>Status</th><th>Versão Base</th>
                            <th>Versão Alvo</th><th>Bump</th><th>Risco</th>
                        </tr>
                    </thead>
                    <tbody>{corpo}</tbody>
                </table>
            </div>
        </section>
        """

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

        # 1. Modificados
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

        # 2. Adicionados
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

        # 3. Removidos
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
<html lang="pt-BR">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline';">
    <title>Relatório de Comparação - {nome_alvo_escapado}</title>
    <style>
        :root {{
            --bg: #0b1120;
            --surface: #1e293b;
            --surface-hover: #243247;
            --border: #334155;
            --text: #f8fafc;
            --text-muted: #94a3b8;
            --primary: #38bdf8;
            --success: #4ade80;
            --warning: #facc15;
            --danger: #f87171;
            --info: #818cf8;
        }}
        * {{ box-sizing: border-box; margin: 0; padding: 0; }}
        body {{
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
            background-color: var(--bg);
            color: var(--text);
            line-height: 1.5;
            padding: 2rem;
        }}
        .container {{ max-width: 1380px; margin: 0 auto; }}
        header {{
            background: var(--surface);
            padding: 1.5rem 2rem;
            border-radius: 12px;
            border: 1px solid var(--border);
            margin-bottom: 2rem;
            box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.2);
        }}
        h1 {{ font-size: 1.75rem; color: var(--primary); margin-bottom: 0.5rem; }}
        .meta {{ color: var(--text-muted); font-size: 0.9rem; }}
        .meta p {{ margin-bottom: 0.25rem; }}
        .grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 1rem;
            margin-bottom: 2rem;
        }}
        .card {{
            background: var(--surface);
            padding: 1.25rem;
            border-radius: 10px;
            border: 1px solid var(--border);
            text-align: center;
        }}
        .card .number {{ font-size: 2rem; font-weight: bold; margin-bottom: 0.25rem; }}
        .card .label {{ font-size: 0.85rem; text-transform: uppercase; letter-spacing: 0.05em; color: var(--text-muted); }}
        .card.modificados .number {{ color: var(--warning); }}
        .card.adicionados .number {{ color: var(--success); }}
        .card.removidos .number {{ color: var(--danger); }}
        .card.inalterados .number {{ color: var(--info); }}
        section {{
            background: var(--surface);
            padding: 1.5rem;
            border-radius: 12px;
            border: 1px solid var(--border);
            margin-bottom: 1.5rem;
            overflow: hidden;
        }}
        h2 {{ font-size: 1.25rem; margin-bottom: 1.2rem; display: flex; align-items: center; gap: 0.5rem; }}
        .table-responsive {{ width: 100%; overflow-x: auto; }}
        table {{
            width: 100%;
            border-collapse: collapse;
            font-size: 0.88rem;
            table-layout: fixed;
        }}
        th, td {{
            text-align: left;
            padding: 0.75rem 1rem;
            border-bottom: 1px solid var(--border);
            vertical-align: middle;
            overflow: hidden;
            text-overflow: ellipsis;
        }}
        th {{
            background: rgba(255,255,255,0.03);
            color: var(--text-muted);
            font-weight: 600;
        }}
        .col-file {{ white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }}
        code {{
            font-family: Consolas, Monaco, "Courier New", monospace;
            background: rgba(0,0,0,0.35);
            padding: 0.2rem 0.4rem;
            border-radius: 4px;
            font-size: 0.85em;
            word-break: break-all;
        }}
        .badge {{
            display: inline-block;
            padding: 0.2rem 0.6rem;
            border-radius: 9999px;
            font-size: 0.75rem;
            font-weight: 600;
        }}
        .badge-danger {{ background: rgba(248, 113, 113, 0.2); color: var(--danger); }}
        .badge-info {{ background: rgba(56, 189, 248, 0.2); color: var(--primary); }}
        .painel-risco {{
            background: var(--surface);
            border: 1px solid var(--border);
            border-radius: 12px;
            padding: 1.25rem 1.5rem;
            margin-bottom: 1.5rem;
        }}
        .painel-risco-topo {{
            display: flex;
            align-items: center;
            justify-content: space-between;
            flex-wrap: wrap;
            gap: 1rem;
            margin-bottom: 1rem;
        }}
        .painel-risco-topo h2 {{ margin-bottom: 0.25rem; }}
        .risco-geral-box {{
            display: flex;
            align-items: center;
            gap: 0.6rem;
        }}
        .risco-geral-label {{
            font-size: 0.8rem;
            text-transform: uppercase;
            letter-spacing: 0.05em;
            color: var(--text-muted);
            font-weight: 700;
        }}
        .badge-risco {{
            display: inline-block;
            padding: 0.14rem 0.5rem;
            border-radius: 999px;
            font-size: 0.7rem;
            font-weight: 700;
            letter-spacing: 0.03em;
            border: 1px solid transparent;
            vertical-align: middle;
        }}
        .badge-risco-lg {{
            padding: 0.3rem 0.85rem;
            font-size: 0.85rem;
        }}
        .risco-critico {{ background: rgba(239, 68, 68, 0.2); color: #fca5a5; border-color: rgba(239, 68, 68, 0.45); }}
        .risco-alto {{ background: rgba(249, 115, 22, 0.2); color: #fdba74; border-color: rgba(249, 115, 22, 0.45); }}
        .risco-medio {{ background: rgba(250, 204, 21, 0.16); color: #fde047; border-color: rgba(250, 204, 21, 0.4); }}
        .risco-baixo {{ background: rgba(56, 189, 248, 0.16); color: #7dd3fc; border-color: rgba(56, 189, 248, 0.35); }}
        .risco-nenhum {{ background: rgba(148, 163, 184, 0.14); color: #cbd5e1; border-color: rgba(148, 163, 184, 0.3); }}
        .risco-contadores {{
            display: flex;
            flex-wrap: wrap;
            gap: 0.5rem;
        }}
        .btn-risco {{
            background: rgba(148, 163, 184, 0.1);
            color: var(--text-muted);
            border: 1px solid var(--border);
            padding: 0.35rem 0.75rem;
            border-radius: 999px;
            font-size: 0.78rem;
            font-weight: 600;
            cursor: pointer;
        }}
        .btn-risco.ativo {{
            background: var(--primary);
            color: #0b1120;
            border-color: var(--primary);
        }}
        .risco-motivos {{
            list-style: none;
            margin: 0.4rem 0 0 0;
            padding: 0;
            font-size: 0.77rem;
            color: var(--text-muted);
            white-space: normal;
            display: flex;
            flex-direction: column;
            gap: 0.2rem;
        }}
        .diff-row td {{
            padding: 0 1rem 1rem 1rem !important;
            border-bottom: 2px solid var(--border);
            background: rgba(11, 17, 32, 0.4);
        }}
        .diff-details {{ width: 100%; margin-top: 0.5rem; }}
        .diff-details summary {{
            cursor: pointer;
            color: var(--primary);
            font-weight: 600;
            padding: 0.4rem 0.8rem;
            background: rgba(56, 189, 248, 0.08);
            border-radius: 6px;
            border: 1px solid rgba(56, 189, 248, 0.25);
            outline: none;
            display: inline-block;
            user-select: none;
            transition: all 0.2s ease;
            font-size: 0.82rem;
        }}
        .diff-details summary:hover {{
            background: rgba(56, 189, 248, 0.18);
            border-color: var(--primary);
        }}
        .commits-lista {{
            margin: 0.6rem 0 0 1.25rem;
            font-size: 0.84rem;
            color: var(--text-muted);
            display: flex;
            flex-direction: column;
            gap: 0.35rem;
        }}
        .commit-link {{
            color: var(--primary);
            text-decoration: none;
        }}
        .commit-link:hover {{ text-decoration: underline; }}
        .mr-chip {{
            display: inline-block;
            padding: 0.05rem 0.45rem;
            border-radius: 999px;
            background: rgba(129, 140, 248, 0.18);
            border: 1px solid rgba(129, 140, 248, 0.4);
            color: #c7d2fe;
            font-size: 0.74rem;
            font-weight: 600;
        }}
        .mr-badge {{ color: #c7d2fe; text-decoration: none; }}
        .mr-badge:hover {{ text-decoration: underline; }}
        .diff-container {{
            background: #060913;
            border: 1px solid #334155;
            border-radius: 8px;
            margin-top: 0.6rem;
            padding: 0.5rem 0;
            font-family: Consolas, Monaco, "Courier New", monospace;
            font-size: 0.82rem;
            line-height: 1.45;
            overflow-x: auto;
            max-width: 100%;
            box-shadow: inset 0 2px 4px rgba(0, 0, 0, 0.5);
        }}
        .diff-toolbar {{
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 0.75rem;
            padding: 0.4rem 0.9rem 0.6rem 0.9rem;
            border-bottom: 1px solid #1e293b;
            margin-bottom: 0.35rem;
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
            font-size: 0.78rem;
        }}
        .diff-legend {{
            display: flex;
            flex-wrap: wrap;
            gap: 0.5rem;
        }}
        .legend-item {{
            padding: 0.15rem 0.5rem;
            border-radius: 999px;
            font-weight: 600;
            font-size: 0.72rem;
        }}
        .legend-add {{ background: rgba(74, 222, 128, 0.15); color: #4ade80; border: 1px solid rgba(74, 222, 128, 0.35); }}
        .legend-mod {{ background: rgba(250, 204, 21, 0.14); color: #facc15; border: 1px solid rgba(250, 204, 21, 0.35); }}
        .legend-del {{ background: rgba(248, 113, 113, 0.15); color: #f87171; border: 1px solid rgba(248, 113, 113, 0.35); }}
        .btn-toggle-blame {{
            background: rgba(56, 189, 248, 0.12);
            color: var(--primary);
            border: 1px solid rgba(56, 189, 248, 0.35);
            border-radius: 6px;
            padding: 0.25rem 0.65rem;
            font-size: 0.76rem;
            font-weight: 600;
            cursor: pointer;
        }}
        .btn-toggle-blame:hover {{
            background: rgba(56, 189, 248, 0.24);
        }}
        .diff-blame-grid {{
            display: flex;
            flex-direction: column;
            min-width: max-content;
        }}
        .diff-grid-row {{
            display: grid;
            grid-template-columns: 230px 46px 46px minmax(0, 1fr);
            align-items: stretch;
        }}
        .diff-container.hide-blame .diff-grid-row {{
            grid-template-columns: 0px 46px 46px minmax(0, 1fr);
        }}
        .diff-container.hide-blame .diff-blame-cell {{
            display: none;
        }}
        .diff-blame-cell {{
            padding: 0.08rem 0.5rem;
            border-right: 1px solid #1e293b;
            background: rgba(15, 23, 42, 0.75);
            display: flex;
            align-items: center;
            overflow: hidden;
        }}
        .diff-lnum {{
            padding: 0.1rem 0.4rem;
            text-align: right;
            color: #64748b;
            user-select: none;
            border-right: 1px solid #1e293b;
            font-size: 0.75rem;
        }}
        .diff-code {{
            padding: 0.12rem 0.9rem;
            white-space: pre;
            font-family: Consolas, Monaco, "Courier New", monospace;
        }}
        .blame-pill {{
            display: inline-flex;
            align-items: center;
            gap: 0.35rem;
            width: 100%;
            max-width: 100%;
            padding: 0.12rem 0.45rem;
            border-radius: 5px;
            border: 1px solid transparent;
            background: rgba(30, 41, 59, 0.85);
            color: #e2e8f0;
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
            font-size: 0.71rem;
            cursor: pointer;
            text-align: left;
            transition: filter 0.15s ease, border-color 0.15s ease;
        }}
        .blame-pill:hover {{
            filter: brightness(1.18);
            border-color: var(--primary);
        }}
        .blame-pill.op-add {{
            border-left: 3px solid #4ade80;
            background: rgba(74, 222, 128, 0.1);
            color: #bbf7d0;
        }}
        .blame-pill.op-mod {{
            border-left: 3px solid #facc15;
            background: rgba(250, 204, 21, 0.1);
            color: #fef08a;
        }}
        .blame-pill.op-del {{
            border-left: 3px solid #f87171;
            background: rgba(248, 113, 113, 0.1);
            color: #fecaca;
        }}
        .pill-txt {{
            overflow: hidden;
            text-overflow: ellipsis;
            white-space: nowrap;
            flex: 1;
        }}
        .pill-mr {{
            background: rgba(129, 140, 248, 0.25);
            color: #c7d2fe;
            border-radius: 4px;
            padding: 0 0.3rem;
            font-size: 0.66rem;
            font-weight: 700;
            flex-shrink: 0;
        }}
        .blame-cont {{
            display: block;
            width: 3px;
            height: 100%;
            min-height: 1.25rem;
            margin-left: 0.25rem;
            border-radius: 2px;
        }}
        .blame-cont.op-add {{ background: rgba(74, 222, 128, 0.45); }}
        .blame-cont.op-mod {{ background: rgba(250, 204, 21, 0.45); }}
        .blame-cont.op-del {{ background: rgba(248, 113, 113, 0.45); }}
        .diff-line {{
            padding: 0.12rem 1rem;
            white-space: pre;
            font-family: Consolas, Monaco, "Courier New", monospace;
        }}
        .diff-line.diff-add, .diff-code.diff-add {{
            color: #4ade80;
            background-color: rgba(74, 222, 128, 0.12);
            border-left: 3px solid #4ade80;
        }}
        .diff-line.diff-del, .diff-code.diff-del {{
            color: #f87171;
            background-color: rgba(248, 113, 113, 0.12);
            border-left: 3px solid #f87171;
        }}
        .diff-line.diff-hunk {{
            color: #38bdf8;
            background-color: rgba(56, 189, 248, 0.08);
            font-weight: 600;
        }}
        .diff-line.diff-meta {{ color: #94a3b8; font-weight: 600; }}
        .diff-line.diff-ctx, .diff-code.diff-ctx {{ color: #cbd5e1; }}
        .blame-popover {{
            position: fixed;
            z-index: 9999;
            width: min(440px, calc(100vw - 24px));
            background: #0f172a;
            border: 1px solid #475569;
            border-radius: 10px;
            box-shadow: 0 20px 40px rgba(0, 0, 0, 0.55);
            padding: 1rem;
            color: var(--text);
            font-size: 0.85rem;
        }}
        .blame-popover-header {{
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 0.5rem;
            padding-bottom: 0.6rem;
            margin-bottom: 0.7rem;
            border-bottom: 1px solid var(--border);
        }}
        .blame-popover-close {{
            background: transparent;
            border: 1px solid var(--border);
            color: var(--text-muted);
            border-radius: 6px;
            width: 26px;
            height: 26px;
            cursor: pointer;
            font-weight: 700;
        }}
        .blame-popover-close:hover {{ color: var(--text); border-color: var(--primary); }}
        .blame-pop-sec {{
            margin-bottom: 0.75rem;
        }}
        .blame-pop-sec:last-child {{ margin-bottom: 0; }}
        .blame-pop-title {{
            font-size: 0.73rem;
            text-transform: uppercase;
            letter-spacing: 0.04em;
            color: var(--text-muted);
            margin-bottom: 0.3rem;
            font-weight: 700;
        }}
        .blame-pop-msg {{
            background: rgba(30, 41, 59, 0.75);
            border: 1px solid var(--border);
            border-radius: 6px;
            padding: 0.5rem 0.65rem;
            margin: 0.35rem 0;
            white-space: pre-wrap;
            word-break: break-word;
            font-size: 0.83rem;
        }}
        .blame-pop-meta {{
            color: var(--text-muted);
            font-size: 0.78rem;
            margin-bottom: 0.35rem;
        }}
        .blame-pop-links {{
            display: flex;
            flex-wrap: wrap;
            gap: 0.5rem;
            margin-top: 0.35rem;
        }}
        .blame-pop-btn {{
            display: inline-block;
            padding: 0.25rem 0.6rem;
            border-radius: 6px;
            background: rgba(56, 189, 248, 0.14);
            border: 1px solid rgba(56, 189, 248, 0.35);
            color: var(--primary);
            text-decoration: none;
            font-size: 0.77rem;
            font-weight: 600;
        }}
        .blame-pop-btn:hover {{ background: rgba(56, 189, 248, 0.25); }}
        .footer {{
            text-align: center;
            margin-top: 3rem;
            padding: 1.5rem 0;
            color: var(--text-muted);
            font-size: 0.9rem;
            border-top: 1px solid var(--border);
        }}
        .footer a {{ color: var(--primary); text-decoration: none; font-weight: 500; }}
        .footer a:hover {{ text-decoration: underline; }}
        .search-filter-box {{
            background: var(--surface);
            border: 1px solid var(--border);
            border-radius: 12px;
            padding: 1rem 1.5rem;
            margin-bottom: 2rem;
            box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.2);
            display: flex;
            flex-direction: column;
            gap: 1rem;
        }}
        .search-wrapper {{
            display: flex;
            align-items: center;
            position: relative;
        }}
        #filtro-busca {{
            width: 100%;
            background: #0f172a;
            border: 1px solid var(--border);
            color: var(--text);
            padding: 0.75rem 1rem;
            border-radius: 8px;
            font-size: 0.95rem;
            outline: none;
            transition: border-color 0.2s;
        }}
        #filtro-busca:focus {{
            border-color: var(--primary);
            box-shadow: 0 0 0 2px rgba(56, 189, 248, 0.2);
        }}
        .filtro-botoes {{
            display: flex;
            flex-wrap: wrap;
            gap: 0.5rem;
            align-items: center;
        }}
        .btn-filtro {{
            background: rgba(148, 163, 184, 0.1);
            color: var(--text-muted);
            border: 1px solid var(--border);
            padding: 0.4rem 0.9rem;
            border-radius: 6px;
            font-size: 0.85rem;
            font-weight: 500;
            cursor: pointer;
            transition: all 0.2s ease;
        }}
        .btn-filtro:hover {{
            background: rgba(56, 189, 248, 0.15);
            color: var(--primary);
            border-color: var(--primary);
        }}
        .btn-filtro.ativo {{
            background: var(--primary);
            color: #0b1120;
            border-color: var(--primary);
            font-weight: 600;
        }}
        .badge-status-filtro {{
            margin-left: auto;
            font-size: 0.85rem;
            color: var(--text-muted);
        }}
        .empty-filter-state {{
            display: none;
            text-align: center;
            padding: 3rem 1rem;
            background: var(--surface);
            border: 1px dashed var(--border);
            border-radius: 12px;
            color: var(--text-muted);
            font-size: 1rem;
            margin-bottom: 2rem;
        }}
    </style>
</head>
<body>
    <div class="container">
        <header>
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
                <input type="text" id="filtro-busca" placeholder="🔍 Filtrar por nome do arquivo ou pacote (ex: UserDTO, .xml, service)..." autocomplete="off" />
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
        document.addEventListener("DOMContentLoaded", function() {{
            const inputBusca = document.getElementById("filtro-busca");
            const botoes = document.querySelectorAll(".btn-filtro");
            const botoesRisco = document.querySelectorAll(".btn-risco");
            const statusFiltro = document.getElementById("status-filtro");
            const emptyState = document.getElementById("empty-state");
            const popover = document.getElementById("sp-blame-popover");
            const dbEl = document.getElementById("sp-commits-db");
            let commitsDb = {{}};
            if (dbEl && dbEl.textContent) {{
                try {{ commitsDb = JSON.parse(dbEl.textContent); }} catch (e) {{ commitsDb = {{}}; }}
            }}
            let tipoAtivo = "todos";
            let riscoAtivo = "todos";

            function atualizarVisualizacao() {{
                const termo = (inputBusca.value || "").trim().toLowerCase();
                const linhas = document.querySelectorAll("tr.data-row");
                let totalVisiveis = 0;

                linhas.forEach(linha => {{
                    const caminho = (linha.getAttribute("data-caminho") || "").toLowerCase();
                    const tipo = linha.getAttribute("data-tipo") || "";
                    const riscoLinha = linha.getAttribute("data-risco") || "nenhum";
                    const matchTipo = (tipoAtivo === "todos" || tipo === tipoAtivo);
                    const matchRisco = (riscoAtivo === "todos" || riscoLinha === riscoAtivo);
                    const matchTermo = !termo || caminho.includes(termo);
                    const exibir = matchTipo && matchRisco && matchTermo;

                    linha.style.display = exibir ? "" : "none";
                    let sib = linha.nextElementSibling;
                    while (sib && sib.classList.contains("diff-row")) {{
                        sib.style.display = exibir ? "" : "none";
                        sib = sib.nextElementSibling;
                    }}
                    if (exibir) totalVisiveis++;
                }});

                document.querySelectorAll("section.secao-categoria").forEach(sec => {{
                    const visiveisNaSecao = sec.querySelectorAll("tr.data-row:not([style*='display: none'])").length;
                    sec.style.display = visiveisNaSecao > 0 ? "" : "none";
                }});

                if (emptyState) {{
                    emptyState.style.display = (totalVisiveis === 0 && (linhas.length > 0)) ? "block" : "none";
                }}

                if (statusFiltro) {{
                    statusFiltro.textContent = totalVisiveis + " arquivo(s) exibido(s)";
                }}
            }}

            if (inputBusca) {{
                inputBusca.addEventListener("input", atualizarVisualizacao);
            }}

            botoes.forEach(btn => {{
                btn.addEventListener("click", function() {{
                    botoes.forEach(b => b.classList.remove("ativo"));
                    this.classList.add("ativo");
                    tipoAtivo = this.getAttribute("data-tipo") || "todos";
                    atualizarVisualizacao();
                }});
            }});

            botoesRisco.forEach(btn => {{
                btn.addEventListener("click", function() {{
                    botoesRisco.forEach(b => b.classList.remove("ativo"));
                    this.classList.add("ativo");
                    riscoAtivo = this.getAttribute("data-risco-filtro") || "todos";
                    atualizarVisualizacao();
                }});
            }});

            function criarUrlSegura(urlTexto) {{
                if (!urlTexto) return null;
                try {{
                    const parsed = new URL(urlTexto);
                    if (parsed.protocol === "http:" || parsed.protocol === "https:") {{
                        return parsed.href;
                    }}
                }} catch (e) {{
                    return null;
                }}
                return null;
            }}

            function construirSecaoCommit(titulo, dados) {{
                const sec = document.createElement("div");
                sec.className = "blame-pop-sec";

                const titEl = document.createElement("div");
                titEl.className = "blame-pop-title";
                titEl.textContent = titulo;
                sec.appendChild(titEl);

                const metaEl = document.createElement("div");
                metaEl.className = "blame-pop-meta";
                const shaExibir = dados.hash_completo ? dados.hash + " (" + dados.hash_completo.slice(0, 12) + ")" : dados.hash;
                metaEl.textContent = shaExibir + " • " + (dados.autor || "Desconhecido") + " • " + (dados.data || "");
                sec.appendChild(metaEl);

                if (dados.mensagem) {{
                    const msgEl = document.createElement("div");
                    msgEl.className = "blame-pop-msg";
                    msgEl.textContent = dados.mensagem;
                    sec.appendChild(msgEl);
                }}

                const linksEl = document.createElement("div");
                linksEl.className = "blame-pop-links";
                const urlCommit = criarUrlSegura(dados.url_commit);
                if (urlCommit) {{
                    const aCommit = document.createElement("a");
                    aCommit.className = "blame-pop-btn";
                    aCommit.href = urlCommit;
                    aCommit.target = "_blank";
                    aCommit.rel = "noopener noreferrer";
                    aCommit.textContent = "Abrir Commit ↗";
                    linksEl.appendChild(aCommit);
                }}
                const urlMr = criarUrlSegura(dados.url_mr);
                if (urlMr && dados.mr_id) {{
                    const aMr = document.createElement("a");
                    aMr.className = "blame-pop-btn";
                    aMr.href = urlMr;
                    aMr.target = "_blank";
                    aMr.rel = "noopener noreferrer";
                    aMr.textContent = "Abrir MR " + dados.mr_id + " ↗";
                    linksEl.appendChild(aMr);
                }} else if (dados.mr_id) {{
                    const spanMr = document.createElement("span");
                    spanMr.className = "mr-chip";
                    spanMr.textContent = "MR " + dados.mr_id;
                    linksEl.appendChild(spanMr);
                }}
                if (linksEl.childNodes.length > 0) {{
                    sec.appendChild(linksEl);
                }}
                return sec;
            }}

            function abrirPopover(btn) {{
                if (!popover) return;
                const commitKey = btn.getAttribute("data-commit-key") || "";
                const origKey = btn.getAttribute("data-orig-key") || "";
                const operacao = btn.getAttribute("data-operacao") || "";
                const principal = commitsDb[commitKey] || null;
                const origem = commitsDb[origKey] || null;
                if (!principal && !origem) return;

                popover.replaceChildren();

                const header = document.createElement("div");
                header.className = "blame-popover-header";
                const badge = document.createElement("span");
                if (operacao === "adicionado") {{
                    badge.className = "legend-item legend-add";
                    badge.textContent = "+ Código Adicionado";
                }} else if (operacao === "modificado") {{
                    badge.className = "legend-item legend-mod";
                    badge.textContent = "~ Código Modificado";
                }} else {{
                    badge.className = "legend-item legend-del";
                    badge.textContent = "- Código Removido";
                }}
                header.appendChild(badge);

                const closeBtn = document.createElement("button");
                closeBtn.type = "button";
                closeBtn.className = "blame-popover-close";
                closeBtn.textContent = "×";
                closeBtn.setAttribute("aria-label", "Fechar detalhes");
                closeBtn.addEventListener("click", function() {{ popover.hidden = true; }});
                header.appendChild(closeBtn);
                popover.appendChild(header);

                if (principal) {{
                    const rotuloPrincipal = operacao === "removido"
                        ? "Commit que removeu"
                        : (operacao === "modificado" ? "Commit da alteração" : "Commit que introduziu");
                    popover.appendChild(construirSecaoCommit(rotuloPrincipal, principal));
                }}
                if (origem) {{
                    popover.appendChild(construirSecaoCommit("Origem histórica (introduzido originalmente por)", origem));
                }}

                popover.hidden = false;
                const rect = btn.getBoundingClientRect();
                const popRect = popover.getBoundingClientRect();
                const top = Math.min(window.innerHeight - popRect.height - 12, Math.max(12, rect.bottom + 6));
                const left = Math.min(window.innerWidth - popRect.width - 12, Math.max(12, rect.left));
                popover.style.top = top + "px";
                popover.style.left = left + "px";
            }}

            document.addEventListener("click", function(ev) {{
                const toggleBtn = ev.target.closest ? ev.target.closest(".btn-toggle-blame") : null;
                if (toggleBtn) {{
                    const container = toggleBtn.closest(".diff-container");
                    if (container) {{
                        const oculto = container.classList.toggle("hide-blame");
                        toggleBtn.textContent = oculto ? "Exibir autoria" : "Ocultar autoria";
                        toggleBtn.setAttribute("aria-pressed", oculto ? "false" : "true");
                    }}
                    return;
                }}

                const pillBtn = ev.target.closest ? ev.target.closest(".blame-pill") : null;
                if (pillBtn) {{
                    ev.stopPropagation();
                    abrirPopover(pillBtn);
                    return;
                }}

                if (popover && !popover.hidden && !popover.contains(ev.target)) {{
                    popover.hidden = true;
                }}
            }});

            document.addEventListener("keydown", function(ev) {{
                if (ev.key === "Escape" && popover && !popover.hidden) {{
                    popover.hidden = true;
                }}
            }});

            atualizarVisualizacao();
        }});
    </script>
</body>
</html>
"""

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
