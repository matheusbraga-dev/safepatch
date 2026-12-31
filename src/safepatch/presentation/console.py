"""Renderizador do relatório para exibição no console/terminal."""

import sys
from pathlib import Path
from typing import Optional, TextIO, Union

from safepatch.domain.modelos import RastreabilidadeArquivo, RelatorioComparacao
from safepatch.domain.protocolos import ProtocoloDiferenciador
from safepatch.infrastructure.diff.motor_diff import (
    MotorDiff,
    chamar_diferenciador_diff_adicionado,
    chamar_diferenciador_diff_modificado,
    chamar_diferenciador_diff_removido,
)
from safepatch.shared.formatacao import formatar_diff_colorido
from safepatch.shared.sanitizacao import mascarar_uri_ssh, sanitizar_texto_console

CaminhoPath = Union[str, Path]


class RenderizadorConsole:
    """Renderiza o relatório de comparação no terminal com cores ANSI e paginação."""

    def __init__(
        self,
        usar_cores: bool = True,
        limite: Optional[int] = 10,
        verbose: bool = False,
        mostrar_diff: bool = False,
        caminho_base: Optional[CaminhoPath] = None,
        caminho_alvo: Optional[CaminhoPath] = None,
        diferenciador: Optional[ProtocoloDiferenciador] = None,
        saida: Optional[TextIO] = None,
        mostrar_commits_por_linha: bool = False,
    ):
        self.saida = saida or sys.stdout
        is_tty = hasattr(self.saida, "isatty") and self.saida.isatty()
        self.usar_cores = usar_cores and is_tty if usar_cores else False
        self.limite = limite if not verbose else None
        self.verbose = verbose
        self.mostrar_diff = mostrar_diff
        self.caminho_base = caminho_base
        self.caminho_alvo = caminho_alvo
        self.diferenciador = diferenciador or (MotorDiff() if mostrar_diff else None)
        self.mostrar_commits_por_linha = mostrar_commits_por_linha

        if self.usar_cores:
            self.cor_verde = "\033[92m"
            self.cor_amarela = "\033[93m"
            self.cor_vermelha = "\033[91m"
            self.cor_azul = "\033[94m"
            self.cor_ciano = "\033[96m"
            self.reset = "\033[0m"
        else:
            self.cor_verde = ""
            self.cor_amarela = ""
            self.cor_vermelha = ""
            self.cor_azul = ""
            self.cor_ciano = ""
            self.reset = ""

    def _imprimir(self, texto: str = "") -> None:
        self.saida.write(texto + "\n")

    def renderizar(self, relatorio: RelatorioComparacao) -> None:
        """Imprime o relatório consolidado."""
        base_seg = sanitizar_texto_console(mascarar_uri_ssh(relatorio.pacote_base))
        alvo_seg = sanitizar_texto_console(mascarar_uri_ssh(relatorio.pacote_alvo))
        self._imprimir(f"\n{self.cor_azul}=== RELATÓRIO DE COMPARAÇÃO DE PACOTES ==={self.reset}")
        self._imprimir(f"Pacote Base: {base_seg}")
        self._imprimir(f"Pacote Alvo: {alvo_seg}")
        self._imprimir(f"{self.cor_azul}=========================================={self.reset}\n")

        self._imprimir(f"Total Adicionados: {relatorio.total_adicionados}")
        self._imprimir(f"Total Removidos:   {relatorio.total_removidos}")
        self._imprimir(f"Total Modificados: {relatorio.total_modificados}")
        self._imprimir(f"Total Inalterados: {relatorio.total_inalterados}")
        if relatorio.ignorados:
            self._imprimir(f"Total Ignorados:   {relatorio.total_ignorados}")
        if relatorio.risco is not None:
            t_r = relatorio.risco.totais_por_nivel
            cor_r = self._cor_por_nivel_risco(relatorio.risco.nivel_geral)
            self._imprimir(
                f"Risco Geral:       {cor_r}{relatorio.risco.nivel_geral.upper()}{self.reset} "
                f"(Crítico: {t_r.get('critico', 0)} | Alto: {t_r.get('alto', 0)} | "
                f"Médio: {t_r.get('medio', 0)} | Baixo: {t_r.get('baixo', 0)})"
            )
        self._imprimir("-" * 42)

        # 1. Modificados
        if relatorio.modificados:
            self._imprimir(
                f"\n{self.cor_amarela}[~] ARQUIVOS MODIFICADOS (Atenção - Possíveis Conflitos):{self.reset}"
            )
            itens = relatorio.modificados if self.limite is None else relatorio.modificados[: self.limite]
            for arq in itens:
                if arq.comparando_fonte_com_bytecode:
                    detalhe_delta = f"(Bytecode: {arq.base.tamanho_formatado} ↔ Fonte: {arq.alvo.tamanho_formatado})"
                else:
                    detalhe_delta = f"({arq.base.tamanho_formatado} → {arq.alvo.tamanho_formatado} | {arq.delta_formatado})"

                origem_extra = ""
                if arq.alvo.caminho_origem and arq.alvo.caminho_origem != arq.caminho:
                    origem_extra = f" (fonte local: {sanitizar_texto_console(arq.alvo.caminho_origem)})"

                badge_risco = self._formatar_badge_risco_arquivo(relatorio, arq.caminho)
                self._imprimir(f"    {sanitizar_texto_console(arq.caminho)}{origem_extra} {self.cor_ciano}{detalhe_delta}{self.reset}{badge_risco}")
                self._imprimir_achados_risco(relatorio, arq.caminho)

                self._imprimir_commits(relatorio.commits_por_arquivo.get(arq.caminho, []))

                if self.mostrar_diff:
                    rastr = (
                        relatorio.rastreabilidade_por_arquivo.get(arq.caminho)
                        if self.mostrar_commits_por_linha
                        else None
                    )
                    if rastr is not None and rastr.linhas:
                        self._imprimir_diff_rastreado(rastr)
                    else:
                        linhas_diff = relatorio.diffs_precomputados.get(arq.caminho)
                        if linhas_diff is None and self.diferenciador and self.caminho_base and self.caminho_alvo:
                            linhas_diff = chamar_diferenciador_diff_modificado(
                                self.diferenciador,
                                self.caminho_base,
                                self.caminho_alvo,
                                arq.caminho,
                                caminho_interno_base=arq.base.caminho,
                                caminho_interno_alvo=arq.alvo.caminho,
                                caminho_origem_base=arq.base.caminho_origem,
                                caminho_origem_alvo=arq.alvo.caminho_origem,
                            )
                        if linhas_diff is not None:
                            texto_diff = formatar_diff_colorido(linhas_diff, self.usar_cores)
                            self._imprimir(texto_diff.rstrip("\n"))
                elif self.mostrar_commits_por_linha and arq.caminho in relatorio.rastreabilidade_por_arquivo:
                    self._imprimir_resumo_linhas_rastreadas(
                        relatorio.rastreabilidade_por_arquivo[arq.caminho]
                    )

            if self.limite and len(relatorio.modificados) > self.limite:
                sobrando = len(relatorio.modificados) - self.limite
                self._imprimir(f"    ... e mais {sobrando} arquivos modificados (use --verbose para ver todos).")

        # 2. Adicionados
        if relatorio.adicionados:
            self._imprimir(f"\n{self.cor_verde}[+] ARQUIVOS ADICIONADOS:{self.reset}")
            itens_adicionados = relatorio.adicionados if self.limite is None else relatorio.adicionados[: self.limite]
            for arq_add in itens_adicionados:
                badge_risco = self._formatar_badge_risco_arquivo(relatorio, arq_add.caminho)
                self._imprimir(f"    {sanitizar_texto_console(arq_add.caminho)} ({arq_add.tamanho_formatado}){badge_risco}")
                self._imprimir_achados_risco(relatorio, arq_add.caminho)
                self._imprimir_commits(relatorio.commits_por_arquivo.get(arq_add.caminho, []))
                if self.mostrar_diff:
                    rastr = (
                        relatorio.rastreabilidade_por_arquivo.get(arq_add.caminho)
                        if self.mostrar_commits_por_linha
                        else None
                    )
                    if rastr is not None and rastr.linhas:
                        self._imprimir_diff_rastreado(rastr)
                    else:
                        linhas_diff = relatorio.diffs_precomputados.get(arq_add.caminho)
                        if linhas_diff is None and self.diferenciador and self.caminho_alvo:
                            linhas_diff = chamar_diferenciador_diff_adicionado(
                                self.diferenciador,
                                self.caminho_alvo,
                                arq_add.caminho,
                                caminho_origem=arq_add.caminho_origem,
                            )
                        if linhas_diff is not None:
                            texto_diff = formatar_diff_colorido(linhas_diff, self.usar_cores)
                            self._imprimir(texto_diff.rstrip("\n"))
                elif self.mostrar_commits_por_linha and arq_add.caminho in relatorio.rastreabilidade_por_arquivo:
                    self._imprimir_resumo_linhas_rastreadas(
                        relatorio.rastreabilidade_por_arquivo[arq_add.caminho]
                    )

            if self.limite and len(relatorio.adicionados) > self.limite:
                sobrando = len(relatorio.adicionados) - self.limite
                self._imprimir(f"    ... e mais {sobrando} arquivos adicionados (use --verbose para ver todos).")

        # 3. Removidos
        if relatorio.removidos:
            self._imprimir(f"\n{self.cor_vermelha}[-] ARQUIVOS REMOVIDOS:{self.reset}")
            itens_removidos = relatorio.removidos if self.limite is None else relatorio.removidos[: self.limite]
            for arq_rem in itens_removidos:
                badge_risco = self._formatar_badge_risco_arquivo(relatorio, arq_rem.caminho)
                self._imprimir(f"    {sanitizar_texto_console(arq_rem.caminho)} ({arq_rem.tamanho_formatado}){badge_risco}")
                self._imprimir_achados_risco(relatorio, arq_rem.caminho)
                self._imprimir_commits(relatorio.commits_por_arquivo.get(arq_rem.caminho, []))
                if self.mostrar_diff:
                    rastr = (
                        relatorio.rastreabilidade_por_arquivo.get(arq_rem.caminho)
                        if self.mostrar_commits_por_linha
                        else None
                    )
                    if rastr is not None and rastr.linhas:
                        self._imprimir_diff_rastreado(rastr)
                    else:
                        linhas_diff = relatorio.diffs_precomputados.get(arq_rem.caminho)
                        if linhas_diff is None and self.diferenciador and self.caminho_base:
                            linhas_diff = chamar_diferenciador_diff_removido(
                                self.diferenciador,
                                self.caminho_base,
                                arq_rem.caminho,
                                caminho_origem=arq_rem.caminho_origem,
                            )
                        if linhas_diff is not None:
                            texto_diff = formatar_diff_colorido(linhas_diff, self.usar_cores)
                            self._imprimir(texto_diff.rstrip("\n"))
                elif self.mostrar_commits_por_linha and arq_rem.caminho in relatorio.rastreabilidade_por_arquivo:
                    self._imprimir_resumo_linhas_rastreadas(
                        relatorio.rastreabilidade_por_arquivo[arq_rem.caminho]
                    )

            if self.limite and len(relatorio.removidos) > self.limite:
                sobrando = len(relatorio.removidos) - self.limite
                self._imprimir(f"    ... e mais {sobrando} arquivos removidos (use --verbose para ver todos).")

        # 4. Dependências Aninhadas (quando houver análise de risco)
        if relatorio.risco is not None and relatorio.risco.dependencias:
            self._imprimir(f"\n{self.cor_ciano}[*] DEPENDÊNCIAS ANINHADAS ({len(relatorio.risco.dependencias)}):{self.reset}")
            deps_exibir = (
                relatorio.risco.dependencias
                if self.limite is None
                else relatorio.risco.dependencias[: self.limite]
            )
            for dep in deps_exibir:
                cor_d = self._cor_por_nivel_risco(dep.nivel_risco)
                ver_txt = (
                    f"{sanitizar_texto_console(dep.versao_base or '?')} → {sanitizar_texto_console(dep.versao_alvo or '?')}"
                    if dep.status in ("atualizada", "modificada")
                    else sanitizar_texto_console(dep.versao_alvo or dep.versao_base or "-")
                )
                self._imprimir(
                    f"    {sanitizar_texto_console(dep.nome_artefato)} ({dep.status}: {ver_txt}) "
                    f"[{cor_d}{dep.nivel_risco.upper()}{self.reset}]"
                )

        # 5. Ignorados
        if relatorio.ignorados and self.verbose:
            self._imprimir("\n[*] ARQUIVOS IGNORADOS POR PADRÃO DE EXCLUSÃO:")
            for ig in relatorio.ignorados:
                self._imprimir(f"    {sanitizar_texto_console(ig)}")

        self._imprimir("\n")

    def _cor_por_nivel_risco(self, nivel: str) -> str:
        if not self.usar_cores:
            return ""
        if nivel in ("critico", "alto"):
            return self.cor_vermelha
        if nivel == "medio":
            return self.cor_amarela
        return self.cor_ciano

    def _formatar_badge_risco_arquivo(self, relatorio: RelatorioComparacao, caminho: str) -> str:
        if relatorio.risco is None:
            return ""
        maior = relatorio.risco.maior_nivel_arquivo(caminho)
        if maior == "nenhum":
            return ""
        cor = self._cor_por_nivel_risco(maior)
        return f" {cor}[RISCO: {maior.upper()}]{self.reset}"

    def _imprimir_achados_risco(self, relatorio: RelatorioComparacao, caminho: str) -> None:
        if relatorio.risco is None:
            return
        achados = relatorio.risco.achados_do_arquivo(caminho)
        for ach in achados:
            if not self.verbose and ach.nivel not in ("critico", "alto"):
                continue
            det = f" — {sanitizar_texto_console(ach.detalhe)}" if ach.detalhe else ""
            cor = self._cor_por_nivel_risco(ach.nivel)
            self._imprimir(
                f"      {cor}! [{ach.nivel.upper()}] {sanitizar_texto_console(ach.titulo)}{self.reset}{det}"
            )

    def _formatar_tag_rastreio(self, linha) -> str:
        """Formata anotação compacta de commit/origem/MR para linha de diff no console."""
        cp = linha.commit_principal
        co = linha.commit_origem_anterior
        if cp is None and co is None:
            return ""
        partes = []
        if linha.operacao == "removido":
            if cp is not None:
                partes.append(f"rem:{cp.hash_curto}")
            if co is not None:
                partes.append(f"orig:{co.hash_curto} {co.autor}")
        elif cp is not None:
            data_curta = cp.data_iso[:10] if len(cp.data_iso) >= 10 else cp.data_iso
            partes.append(
                f"{sanitizar_texto_console(cp.hash_curto)} · {sanitizar_texto_console(cp.autor)} · {sanitizar_texto_console(data_curta)}"
            )
            if co is not None:
                partes.append(f"orig:{sanitizar_texto_console(co.hash_curto)}")
        elif co is not None:
            partes.append(f"orig:{sanitizar_texto_console(co.hash_curto)} · {sanitizar_texto_console(co.autor)}")
        c_mr = cp if (cp and cp.mr_id) else co
        if c_mr and c_mr.mr_id:
            partes.append(f"MR {sanitizar_texto_console(c_mr.mr_id)}")
        return f"  [{ ' | '.join(partes) }]"

    def _imprimir_diff_rastreado(self, rastr: RastreabilidadeArquivo) -> None:
        """Imprime linhas de diff com anotação inline de rastreabilidade Git."""
        for linha in rastr.linhas:
            texto_base = formatar_diff_colorido([linha.conteudo + "\n"], self.usar_cores).rstrip("\n")
            tag = self._formatar_tag_rastreio(linha)
            if tag:
                self._imprimir(f"{texto_base}{self.cor_ciano}{tag}{self.reset}")
            else:
                self._imprimir(texto_base)

    def _imprimir_resumo_linhas_rastreadas(self, rastr: RastreabilidadeArquivo) -> None:
        """Imprime resumo compacto de linhas rastreadas quando --diff não foi solicitado."""
        for linha in rastr.linhas:
            if linha.operacao not in ("adicionado", "modificado", "removido"):
                continue
            tag = self._formatar_tag_rastreio(linha)
            if tag:
                num = linha.numero_linha_alvo or linha.numero_linha_base or "-"
                trecho = sanitizar_texto_console(linha.conteudo.strip())
                if len(trecho) > 55:
                    trecho = trecho[:52] + "..."
                self._imprimir(f"      L{num} ({linha.operacao}): {trecho}{self.cor_ciano}{tag}{self.reset}")

    def _imprimir_commits(self, commits) -> None:
        """Exibe commits correlacionados, destacando os autores diretos do diff."""
        for c in commits:
            data_curta = sanitizar_texto_console(c.data_iso[:10] if len(c.data_iso) >= 10 else c.data_iso)
            marcador_diff = ""
            if getattr(c, "origem_diff", False):
                qtd = getattr(c, "linhas_no_diff", 0)
                detalhe_linhas = f" · {qtd} linha(s)" if qtd > 0 else ""
                marcador_diff = f" {self.cor_amarela}[MODIFICOU O DIFF{detalhe_linhas}]{self.reset}"
            mr_id = getattr(c, "mr_id", None)
            mr_txt = f" | MR {sanitizar_texto_console(mr_id)}" if mr_id else ""
            self._imprimir(
                f"      {self.cor_azul}• {sanitizar_texto_console(c.hash_curto)}{self.reset}{marcador_diff} | "
                f"{data_curta} | {sanitizar_texto_console(c.autor)}{mr_txt} | {sanitizar_texto_console(c.mensagem)}"
            )
