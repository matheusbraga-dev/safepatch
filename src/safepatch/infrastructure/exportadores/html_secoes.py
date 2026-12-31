"""Renderizadores de seções HTML seguras contra XSS para o ExportadorHTML."""

from typing import Any, Dict, Optional, Sequence, Tuple

from safepatch.domain.modelos import (
    CommitGitInfo,
    RastreabilidadeArquivo,
    ResumoRiscoPacote,
)
from safepatch.shared.sanitizacao import escapar_html, sanitizar_url_http

CLASSE_RISCO_ALLOWLIST: Dict[str, str] = {
    "critico": "risco-critico",
    "alto": "risco-alto",
    "medio": "risco-medio",
    "baixo": "risco-baixo",
    "nenhum": "risco-nenhum",
}

ROTULO_RISCO_ALLOWLIST: Dict[str, str] = {
    "critico": "CRÍTICO",
    "alto": "ALTO",
    "medio": "MÉDIO",
    "baixo": "BAIXO",
    "nenhum": "NENHUM",
}


def renderizar_link_seguro(texto: str, url: Optional[str], classe: str = "commit-link") -> str:
    """Renderiza link externo apenas para URLs http/https válidas."""
    url_segura = sanitizar_url_http(url)
    if not url_segura:
        return f"<span>{escapar_html(texto)}</span>"
    return (
        f'<a class="{escapar_html(classe)}" href="{escapar_html(url_segura)}" '
        f'target="_blank" rel="noopener noreferrer">{escapar_html(texto)}</a>'
    )


def chave_commit(commit: Optional[CommitGitInfo]) -> str:
    if commit is None:
        return ""
    return commit.hash_completo or commit.hash_curto


def registrar_commit_db(
    commit: Optional[CommitGitInfo], commits_db: Dict[str, Dict[str, Any]]
) -> str:
    """Registra commit sanitizado no índice JSON da página e retorna sua chave."""
    chave = chave_commit(commit)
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


def renderizar_linha_commits(
    caminho_escapado: str, commits_arq: Sequence[CommitGitInfo], tipo: str, colspan: int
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
            badge_diff = f" <strong style='color:var(--accent, var(--primary));'>[MODIFICOU O DIFF{escapar_html(detalhe)}]</strong>"
        data_curta = c.data_iso[:10] if len(c.data_iso) >= 10 else c.data_iso
        hash_html = f"<code>{renderizar_link_seguro(c.hash_curto, getattr(c, 'url_commit', None), 'commit-link')}</code>"
        mr_html = ""
        mr_id = getattr(c, "mr_id", None)
        if mr_id:
            mr_link = renderizar_link_seguro(mr_id, getattr(c, "url_mr", None), "mr-badge")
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


def renderizar_diff_rastreado_html(
    rastr: RastreabilidadeArquivo,
    commits_db: Dict[str, Dict[str, Any]],
) -> str:
    """Renderiza o diff com gutter lateral agrupado por commit e diferenciação visual."""
    for c_obj in rastr.commits_detalhes.values():
        registrar_commit_db(c_obj, commits_db)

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

        key_p = registrar_commit_db(linha.commit_principal, commits_db)
        key_o = registrar_commit_db(linha.commit_origem_anterior, commits_db)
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


def classe_e_rotulo_risco(nivel: str) -> Tuple[str, str]:
    chave = nivel if nivel in CLASSE_RISCO_ALLOWLIST else "nenhum"
    return CLASSE_RISCO_ALLOWLIST[chave], ROTULO_RISCO_ALLOWLIST[chave]


def renderizar_bloco_risco_arquivo(
    risco: Optional[ResumoRiscoPacote], caminho: str
) -> Tuple[str, str]:
    """Retorna (nivel_normalizado, html_badge_e_motivos) para a linha do arquivo."""
    if risco is None:
        return "nenhum", ""
    achados = risco.achados_do_arquivo(caminho)
    if not achados:
        return "nenhum", ""
    maior = risco.maior_nivel_arquivo(caminho)
    classe_css, rotulo = classe_e_rotulo_risco(maior)
    itens_html = "".join(
        f'<li><span class="badge-risco {classe_e_rotulo_risco(a.nivel)[0]}">'
        f"{escapar_html(classe_e_rotulo_risco(a.nivel)[1])}</span> "
        f"<strong>{escapar_html(a.titulo)}</strong>"
        + (f" — <code>{escapar_html(a.detalhe)}</code>" if a.detalhe else "")
        + "</li>"
        for a in achados[:6]
    )
    bloco = (
        f' <span class="badge-risco {classe_css}" title="Maior severidade detectada neste arquivo">{escapar_html(rotulo)}</span>'
        f'<ul class="risco-motivos">{itens_html}</ul>'
    )
    return (maior if maior in CLASSE_RISCO_ALLOWLIST else "nenhum"), bloco


def renderizar_painel_risco(risco: Optional[ResumoRiscoPacote]) -> str:
    """Renderiza o Painel Executivo de Risco e filtros por severidade."""
    if risco is None:
        return ""
    classe_geral, rotulo_geral = classe_e_rotulo_risco(risco.nivel_geral)
    totais = risco.totais_por_nivel
    c_crit = int(totais.get("critico", 0))
    c_alto = int(totais.get("alto", 0))
    c_med = int(totais.get("medio", 0))
    c_baix = int(totais.get("baixo", 0))
    modo_txt = (
        "Análise profunda (contratos Java + estrutural)"
        if risco.analise_profunda_executada
        else "Análise estrutural (configs, SQL, segurança e dependências)"
    )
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


def renderizar_secao_dependencias(risco: Optional[ResumoRiscoPacote]) -> str:
    """Renderiza tabela dedicada de dependências aninhadas (BOOT-INF/lib, WEB-INF/lib)."""
    if risco is None or not risco.dependencias:
        return ""
    linhas = []
    for dep in risco.dependencias:
        classe_css, rotulo = classe_e_rotulo_risco(dep.nivel_risco)
        grupo = (
            f"<br><small style='color:var(--text-muted)'>{escapar_html(dep.group_id)}</small>"
            if dep.group_id
            else ""
        )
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
            <h2>Dependências Aninhadas ({len(risco.dependencias)})</h2>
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
