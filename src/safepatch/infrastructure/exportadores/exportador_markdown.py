"""Exportador de relatório de comparação em formato Markdown (GFM)."""

from datetime import datetime
from pathlib import Path
import re
from typing import List, Optional, Union

from safepatch.domain.modelos import CommitGitInfo, RastreabilidadeArquivo, RelatorioComparacao
from safepatch.domain.protocolos import ProtocoloDiferenciador, ProtocoloExportador
from safepatch.infrastructure.diff.motor_diff import (
    MotorDiff,
    chamar_diferenciador_diff_adicionado,
    chamar_diferenciador_diff_modificado,
    chamar_diferenciador_diff_removido,
)
from safepatch.infrastructure.sistema_arquivos.escritor_atomico import escrever_arquivo_atomico
from safepatch.shared.sanitizacao import escapar_html, mascarar_uri_ssh, sanitizar_url_http

CaminhoPath = Union[str, Path]


def _escapar_celula_md(texto: str) -> str:
    """Escapa caracteres que quebram tabelas Markdown."""
    return texto.replace("|", "\\|").replace("`", "\\`").replace("\r", " ").replace("\n", " ")


def _cerca_codigo_md(conteudo: str) -> str:
    """Retorna cerca de crases maior que qualquer sequência presente no conteúdo do diff."""
    sequencias = re.findall(r"`+", conteudo)
    maior = max((len(s) for s in sequencias), default=0)
    return "`" * max(3, maior + 1)


def _formatar_link_md(texto: str, url: Optional[str]) -> str:
    """Formata link Markdown somente se a URL for http/https válida e sem quebras."""
    url_segura = sanitizar_url_http(url)
    if not url_segura:
        return f"`{texto}`"
    url_esc = url_segura.replace("(", "%28").replace(")", "%29").replace(" ", "%20")
    return f"[`{texto}`]({url_esc})"


def _formatar_commit_curto_md(commit: Optional[CommitGitInfo]) -> str:
    """Formata resumo compacto de um commit para células de tabela Markdown."""
    if commit is None:
        return "—"
    data_curta = commit.data_iso[:10] if len(commit.data_iso) >= 10 else commit.data_iso
    ref_hash = _formatar_link_md(commit.hash_curto, commit.url_commit)
    return f"{ref_hash} ({_escapar_celula_md(commit.autor)} · {data_curta})"


class ExportadorMarkdown(ProtocoloExportador):
    """Exporta o relatório em formato Markdown (GitHub Flavored Markdown)."""

    def __init__(self, diferenciador: Optional[ProtocoloDiferenciador] = None):
        self.diferenciador = diferenciador

    @staticmethod
    def _renderizar_rastreabilidade_md(rastr: Optional[RastreabilidadeArquivo]) -> List[str]:
        """Renderiza tabela compacta de rastreabilidade por trecho para o arquivo."""
        if rastr is None:
            return []
        linhas_relevantes = [
            linha
            for linha in rastr.linhas
            if linha.operacao in ("adicionado", "modificado", "removido")
            and (linha.commit_principal is not None or linha.commit_origem_anterior is not None)
        ]
        if not linhas_relevantes:
            return []

        saida = [
            "#### Rastreabilidade por Trecho\n",
            "| Linha | Operação | Trecho | Commit | Origem Anterior | MR |",
            "| :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
        for linha in linhas_relevantes:
            num_ref = (
                f"alvo:{linha.numero_linha_alvo}"
                if linha.numero_linha_alvo is not None
                else (f"base:{linha.numero_linha_base}" if linha.numero_linha_base is not None else "-")
            )
            trecho = linha.conteudo.strip()
            if len(trecho) > 65:
                trecho = trecho[:62] + "..."
            trecho_md = f"<code>{_escapar_celula_md(trecho)}</code>"
            commit_md = _formatar_commit_curto_md(linha.commit_principal)
            orig_md = _formatar_commit_curto_md(linha.commit_origem_anterior)
            mr_partes = []
            if linha.commit_principal and linha.commit_principal.mr_id:
                mr_partes.append(_formatar_link_md(linha.commit_principal.mr_id, linha.commit_principal.url_mr))
            if (
                linha.commit_origem_anterior
                and linha.commit_origem_anterior.mr_id
                and (
                    not linha.commit_principal
                    or linha.commit_origem_anterior.mr_id != linha.commit_principal.mr_id
                )
            ):
                mr_orig = _formatar_link_md(
                    linha.commit_origem_anterior.mr_id, linha.commit_origem_anterior.url_mr
                )
                mr_partes.append(f"orig: {mr_orig}" if mr_partes else mr_orig)
            mr_ref = " / ".join(mr_partes) if mr_partes else "—"
            saida.append(
                f"| {num_ref} | {linha.operacao} | {trecho_md} | {commit_md} | {orig_md} | {mr_ref} |"
            )
        saida.append("")
        return saida

    def para_markdown(
        self,
        relatorio: RelatorioComparacao,
        incluir_diff: bool = False,
        caminho_base: Optional[CaminhoPath] = None,
        caminho_alvo: Optional[CaminhoPath] = None,
        incluir_commits_por_linha: bool = False,
    ) -> str:
        """Gera o texto em Markdown estruturado com tabelas e diffs."""
        diff_motor = self.diferenciador or (MotorDiff() if incluir_diff else None)
        base_segura = _escapar_celula_md(mascarar_uri_ssh(relatorio.pacote_base))
        alvo_segura = _escapar_celula_md(mascarar_uri_ssh(relatorio.pacote_alvo))
        linhas = [
            "# Relatório de Comparação de Pacotes\n",
            f"**Data da Análise:** {datetime.now().strftime('%d/%m/%Y %H:%M:%S')}\n",
            f"- **Pacote Base:** `{base_segura}`",
            f"- **Pacote Alvo:** `{alvo_segura}`\n",
            "## Resumo Estatístico\n",
            "| Categoria | Quantidade |",
            "| :--- | :--- |",
            f"| **Adicionados** | {relatorio.total_adicionados} |",
            f"| **Removidos** | {relatorio.total_removidos} |",
            f"| **Modificados (Conflitos)** | {relatorio.total_modificados} |",
            f"| **Inalterados** | {relatorio.total_inalterados} |",
        ]

        if relatorio.ignorados:
            linhas.append(f"| **Ignorados** | {relatorio.total_ignorados} |")
        linhas.append("\n---\n")

        if relatorio.risco is not None:
            risco = relatorio.risco
            linhas.append("## Análise de Risco e Impacto\n")
            linhas.append(
                f"**Risco Geral:** `{risco.nivel_geral.upper()}` "
                f"(Análise profunda de contratos Java: {'Sim' if risco.analise_profunda_executada else 'Não'})\n"
            )
            linhas.append("| Severidade | Quantidade |")
            linhas.append("| :--- | :--- |")
            for niv, rot in (("critico", "Crítico"), ("alto", "Alto"), ("medio", "Médio"), ("baixo", "Baixo")):
                linhas.append(f"| **{rot}** | {risco.totais_por_nivel.get(niv, 0)} |")
            linhas.append("")

            if risco.dependencias:
                linhas.append("### Dependências Alteradas\n")
                linhas.append("| Artefato | Status | Versão Base | Versão Alvo | Bump | Risco |")
                linhas.append("| :--- | :--- | :--- | :--- | :--- | :--- |")
                for dep in risco.dependencias:
                    linhas.append(
                        f"| `{_escapar_celula_md(dep.nome_artefato)}` | {dep.status} | "
                        f"`{_escapar_celula_md(dep.versao_base or '-')}` | "
                        f"`{_escapar_celula_md(dep.versao_alvo or '-')}` | "
                        f"{dep.tipo_bump or '-'} | `{dep.nivel_risco.upper()}` |"
                    )
                linhas.append("")

            if risco.achados:
                linhas.append("### Principais Achados de Risco\n")
                linhas.append("| Nível | Categoria | Arquivo | Descrição |")
                linhas.append("| :--- | :--- | :--- | :--- |")
                for ach in risco.achados[:60]:
                    desc = _escapar_celula_md(ach.titulo)
                    if ach.detalhe:
                        desc += f" ({_escapar_celula_md(ach.detalhe)})"
                    linhas.append(
                        f"| `{ach.nivel.upper()}` | {ach.categoria} | `{_escapar_celula_md(ach.caminho)}` | {desc} |"
                    )
                linhas.append("")
            linhas.append("---\n")

        # 1. Modificados
        if relatorio.modificados:
            linhas.append("## [~] Arquivos Modificados (Atenção / Conflitos)\n")
            linhas.append(
                "| Arquivo | Tamanho Anterior | Novo Tamanho | Variação | SHA-256 Base | SHA-256 Alvo |"
            )
            linhas.append("| :--- | :--- | :--- | :--- | :--- | :--- |")
            for m in relatorio.modificados:
                h_base = f"`{m.base.hash_sha256[:8]}...`"
                h_alvo = f"`{m.alvo.hash_sha256[:8]}...`"
                delta_txt = "Bytecode ↔ Fonte" if m.comparando_fonte_com_bytecode else m.delta_formatado
                caminho_md = f"`{_escapar_celula_md(m.caminho)}`"
                if m.alvo.caminho_origem and m.alvo.caminho_origem != m.caminho:
                    caminho_md += f"<br><sub>Fonte: `{_escapar_celula_md(m.alvo.caminho_origem)}`</sub>"
                linhas.append(
                    f"| {caminho_md} | {m.base.tamanho_formatado} | {m.alvo.tamanho_formatado} | {delta_txt} | {h_base} | {h_alvo} |"
                )
            linhas.append("")

            if incluir_diff and diff_motor and caminho_base and caminho_alvo:
                linhas.append("### Detalhes das Alterações (Diff Estilo Git)\n")
                for m in relatorio.modificados:
                    linhas_pre = relatorio.diffs_precomputados.get(m.caminho)
                    diff_linhas = "".join(
                        linhas_pre
                        if linhas_pre is not None
                        else chamar_diferenciador_diff_modificado(
                            diff_motor,
                            caminho_base,
                            caminho_alvo,
                            m.caminho,
                            caminho_interno_base=m.base.caminho,
                            caminho_interno_alvo=m.alvo.caminho,
                            caminho_origem_base=m.base.caminho_origem,
                            caminho_origem_alvo=m.alvo.caminho_origem,
                        )
                    )
                    diff_corpo = diff_linhas.strip()
                    cerca = _cerca_codigo_md(diff_corpo)
                    linhas.append(
                        f"<details><summary><b>Diff:</b> <code>{escapar_html(m.caminho)}</code></summary>\n"
                    )
                    linhas.append(f"{cerca}diff")
                    linhas.append(diff_corpo)
                    linhas.append(f"{cerca}\n")
                    if incluir_commits_por_linha:
                        linhas.extend(
                            self._renderizar_rastreabilidade_md(
                                relatorio.rastreabilidade_por_arquivo.get(m.caminho)
                            )
                        )
                    linhas.append("</details>\n")
            elif incluir_commits_por_linha:
                for m in relatorio.modificados:
                    rastr = relatorio.rastreabilidade_por_arquivo.get(m.caminho)
                    if rastr:
                        linhas.append(f"### Rastreabilidade: `{_escapar_celula_md(m.caminho)}`\n")
                        linhas.extend(self._renderizar_rastreabilidade_md(rastr))

        # 2. Adicionados
        if relatorio.adicionados:
            linhas.append("## [+] Arquivos Adicionados\n")
            linhas.append("| Arquivo | Tamanho | SHA-256 |")
            linhas.append("| :--- | :--- | :--- |")
            for a in relatorio.adicionados:
                linhas.append(f"| `{_escapar_celula_md(a.caminho)}` | {a.tamanho_formatado} | `{a.hash_sha256[:8]}...` |")
            linhas.append("")

            if incluir_diff and diff_motor and caminho_alvo:
                linhas.append("### Conteúdo dos Arquivos Adicionados\n")
                for a in relatorio.adicionados:
                    linhas_pre = relatorio.diffs_precomputados.get(a.caminho)
                    diff_linhas = "".join(
                        linhas_pre
                        if linhas_pre is not None
                        else chamar_diferenciador_diff_adicionado(
                            diff_motor,
                            caminho_alvo,
                            a.caminho,
                            caminho_origem=a.caminho_origem,
                        )
                    )
                    diff_corpo = diff_linhas.strip()
                    cerca = _cerca_codigo_md(diff_corpo)
                    linhas.append(
                        f"<details><summary><b>Novo:</b> <code>{escapar_html(a.caminho)}</code></summary>\n"
                    )
                    linhas.append(f"{cerca}diff")
                    linhas.append(diff_corpo)
                    linhas.append(f"{cerca}\n")
                    if incluir_commits_por_linha:
                        linhas.extend(
                            self._renderizar_rastreabilidade_md(
                                relatorio.rastreabilidade_por_arquivo.get(a.caminho)
                            )
                        )
                    linhas.append("</details>\n")
            elif incluir_commits_por_linha:
                for a in relatorio.adicionados:
                    rastr = relatorio.rastreabilidade_por_arquivo.get(a.caminho)
                    if rastr:
                        linhas.append(f"### Rastreabilidade: `{_escapar_celula_md(a.caminho)}`\n")
                        linhas.extend(self._renderizar_rastreabilidade_md(rastr))

        # 3. Removidos
        if relatorio.removidos:
            linhas.append("## [-] Arquivos Removidos\n")
            linhas.append("| Arquivo | Tamanho | SHA-256 |")
            linhas.append("| :--- | :--- | :--- |")
            for r in relatorio.removidos:
                linhas.append(f"| `{_escapar_celula_md(r.caminho)}` | {r.tamanho_formatado} | `{r.hash_sha256[:8]}...` |")
            linhas.append("")

            if incluir_diff and diff_motor and caminho_base:
                linhas.append("### Conteúdo dos Arquivos Removidos\n")
                for r in relatorio.removidos:
                    linhas_pre = relatorio.diffs_precomputados.get(r.caminho)
                    diff_linhas = "".join(
                        linhas_pre
                        if linhas_pre is not None
                        else chamar_diferenciador_diff_removido(
                            diff_motor,
                            caminho_base,
                            r.caminho,
                            caminho_origem=r.caminho_origem,
                        )
                    )
                    diff_corpo = diff_linhas.strip()
                    cerca = _cerca_codigo_md(diff_corpo)
                    linhas.append(
                        f"<details><summary><b>Removido:</b> <code>{escapar_html(r.caminho)}</code></summary>\n"
                    )
                    linhas.append(f"{cerca}diff")
                    linhas.append(diff_corpo)
                    linhas.append(f"{cerca}\n")
                    if incluir_commits_por_linha:
                        linhas.extend(
                            self._renderizar_rastreabilidade_md(
                                relatorio.rastreabilidade_por_arquivo.get(r.caminho)
                            )
                        )
                    linhas.append("</details>\n")
            elif incluir_commits_por_linha:
                for r in relatorio.removidos:
                    rastr = relatorio.rastreabilidade_por_arquivo.get(r.caminho)
                    if rastr:
                        linhas.append(f"### Rastreabilidade: `{_escapar_celula_md(r.caminho)}`\n")
                        linhas.extend(self._renderizar_rastreabilidade_md(rastr))

        # 4. Ignorados
        if relatorio.ignorados:
            linhas.append("## [*] Arquivos Ignorados\n")
            for ig in relatorio.ignorados:
                linhas.append(f"- `{_escapar_celula_md(ig)}`")
            linhas.append("")

        # 5. Commits Git correlacionados
        if relatorio.commits_por_arquivo:
            linhas.append("## Histórico de Commits Git (Correlação)\n")
            for caminho_arq, commits in relatorio.commits_por_arquivo.items():
                linhas.append(f"- **`{_escapar_celula_md(caminho_arq)}`**")
                for c in commits:
                    data_curta = c.data_iso[:10] if len(c.data_iso) >= 10 else c.data_iso
                    marcador = ""
                    if getattr(c, "origem_diff", False):
                        qtd = getattr(c, "linhas_no_diff", 0)
                        detalhe = f" · {qtd} linha(s)" if qtd > 0 else ""
                        marcador = f" **[MODIFICOU O DIFF{detalhe}]**"
                    hash_md = _formatar_link_md(c.hash_curto, getattr(c, "url_commit", None))
                    mr_md = ""
                    mr_id = getattr(c, "mr_id", None)
                    if mr_id:
                        mr_md = f" · MR {_formatar_link_md(mr_id, getattr(c, 'url_mr', None))}"
                    linhas.append(
                        f"  - {hash_md}{marcador}{mr_md} | {data_curta} | "
                        f"{escapar_html(_escapar_celula_md(c.autor))} — {escapar_html(_escapar_celula_md(c.mensagem))}"
                    )
            linhas.append("")

        return "\n".join(linhas)

    def renderizar_texto(
        self,
        relatorio: RelatorioComparacao,
        incluir_diff: bool = False,
        caminho_base: Optional[CaminhoPath] = None,
        caminho_alvo: Optional[CaminhoPath] = None,
        incluir_rastreabilidade_linhas: bool = False,
    ) -> str:
        """Implementa ProtocoloRenderizadorRelatorio gerando Markdown em memória."""
        return self.para_markdown(
            relatorio,
            incluir_diff=incluir_diff,
            caminho_base=caminho_base,
            caminho_alvo=caminho_alvo,
            incluir_commits_por_linha=incluir_rastreabilidade_linhas,
        )

    def exportar(
        self,
        relatorio: RelatorioComparacao,
        caminho_arquivo: CaminhoPath,
        incluir_diff: bool = False,
        caminho_base: Optional[CaminhoPath] = None,
        caminho_alvo: Optional[CaminhoPath] = None,
        incluir_commits_por_linha: bool = False,
    ) -> None:
        """Gera e grava o relatório em arquivo Markdown de forma atômica."""
        conteudo = self.para_markdown(
            relatorio,
            incluir_diff=incluir_diff,
            caminho_base=caminho_base,
            caminho_alvo=caminho_alvo,
            incluir_commits_por_linha=incluir_commits_por_linha,
        )
        escrever_arquivo_atomico(caminho_arquivo, conteudo)
