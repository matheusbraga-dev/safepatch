"""Testes unitários para os exportadores (ExportadorJSON, ExportadorMarkdown, ExportadorHTML)."""

import json
import tempfile
import unittest
from pathlib import Path
from tests.helpers import criar_jar_temporario

from safepatch.domain.modelos import (
    ArquivoInfo,
    ArquivoModificadoInfo,
    RelatorioComparacao,
)
from safepatch.infrastructure.exportadores.exportador_html import ExportadorHTML
from safepatch.infrastructure.exportadores.exportador_json import ExportadorJSON
from safepatch.infrastructure.exportadores.exportador_markdown import ExportadorMarkdown


class TestExporters(unittest.TestCase):
    def setUp(self):
        self.base_info = ArquivoInfo("mod.txt", "h_base_123456", 100)
        self.alvo_info = ArquivoInfo("mod.txt", "h_alvo_123456", 150)
        self.relatorio = RelatorioComparacao(
            pacote_base="base.jar",
            pacote_alvo="alvo.jar",
            adicionados=[ArquivoInfo("add.txt", "h1", 10)],
            removidos=[ArquivoInfo("rem.txt", "h2", 20)],
            inalterados=[ArquivoInfo("same.txt", "h3", 30)],
            modificados=[ArquivoModificadoInfo("mod.txt", self.base_info, self.alvo_info)],
            ignorados=["META-INF/MANIFEST.MF"],
        )

    def test_json_exporter_para_dict_e_arquivo(self):
        exporter = ExportadorJSON()
        dados = exporter.para_dict(self.relatorio)

        self.assertEqual(dados["totais"]["modificados"], 1)
        self.assertEqual(dados["totais"]["adicionados"], 1)
        self.assertEqual(dados["totais"]["removidos"], 1)
        self.assertEqual(dados["totais"]["inalterados"], 1)
        self.assertEqual(dados["totais"]["ignorados"], 1)
        self.assertEqual(dados["modificados"][0]["delta_bytes"], 50)

        with tempfile.TemporaryDirectory() as tmp_dir:
            caminho_arquivo = Path(tmp_dir) / "subpasta" / "saida.json"
            exporter.exportar(self.relatorio, caminho_arquivo)

            self.assertTrue(caminho_arquivo.exists())
            with open(caminho_arquivo, "r", encoding="utf-8") as f:
                carregado = json.load(f)
            self.assertEqual(carregado["totais"]["modificados"], 1)

    def test_markdown_exporter_para_markdown_e_arquivo(self):
        exporter = ExportadorMarkdown()
        md = exporter.para_markdown(self.relatorio)

        self.assertIn("# Relatório de Comparação de Pacotes", md)
        self.assertIn("| **Modificados (Conflitos)** | 1 |", md)
        self.assertIn("`mod.txt`", md)
        self.assertIn("+50 B", md)

        with tempfile.TemporaryDirectory() as tmp_dir:
            caminho_arquivo = Path(tmp_dir) / "saida.md"
            exporter.exportar(self.relatorio, caminho_arquivo)
            self.assertTrue(caminho_arquivo.exists())
            self.assertIn("# Relatório", caminho_arquivo.read_text(encoding="utf-8"))

    def test_html_exporter_sanitizacao_e_arquivo(self):
        # Teste com caractere suspeito de XSS no nome do arquivo
        relatorio_xss = RelatorioComparacao(
            pacote_base="base<script>.jar",
            pacote_alvo='alvo"onload="alert(1).jar',
            adicionados=[ArquivoInfo("<img src=x onerror=alert(1)>.class", "hash", 100)],
        )

        exporter = ExportadorHTML()
        html = exporter.para_html(relatorio_xss)

        # Não pode conter as tags maliciosas cruas nos metadados ou arquivos
        self.assertNotIn("base<script>.jar", html)
        self.assertNotIn("<img src=x", html)
        self.assertIn("base&lt;script&gt;.jar", html)
        self.assertIn("&lt;img src=x", html)

        # Deve conter componentes interativos e meta CSP
        self.assertIn('http-equiv="Content-Security-Policy"', html)
        self.assertIn('id="filtro-busca"', html)
        self.assertIn('class="btn-filtro', html)
        self.assertIn('data-tipo="adicionados"', html)

        # Estética editorial alinhada à Web UI e GitHub Pages (100% offline, sem CDNs)
        self.assertIn('data-theme="dark"', html)
        self.assertIn('id="btn-tema-relatorio"', html)
        self.assertIn('class="brand-mark"', html)
        for token in ("#1a1b1f", "#eb9b38", "#f5f5f2", "#b86c0d", "#7ec699", "#e06c75"):
            self.assertIn(token, html)
        self.assertNotIn("https://fonts.", html)
        self.assertNotIn("https://cdn.", html)

        with tempfile.TemporaryDirectory() as tmp_dir:
            caminho_arquivo = Path(tmp_dir) / "saida.html"
            exporter.exportar(relatorio_xss, caminho_arquivo)
            self.assertTrue(caminho_arquivo.exists())

    def test_html_e_markdown_com_diff_adicionados_e_removidos(self):
        jar_base = criar_jar_temporario({"removido.txt": "linha antiga\n"})
        jar_alvo = criar_jar_temporario({"adicionado.txt": "linha nova\n"})

        relatorio = RelatorioComparacao(
            pacote_base="base.jar",
            pacote_alvo="alvo.jar",
            adicionados=[ArquivoInfo("adicionado.txt", "ha", 11)],
            removidos=[ArquivoInfo("removido.txt", "hr", 13)],
        )

        html = ExportadorHTML().para_html(
            relatorio, incluir_diff=True, caminho_base=jar_base, caminho_alvo=jar_alvo
        )
        self.assertIn("diff --git", html)
        self.assertIn("+linha nova", html)
        self.assertIn("-linha antiga", html)

        md = ExportadorMarkdown().para_markdown(
            relatorio, incluir_diff=True, caminho_base=jar_base, caminho_alvo=jar_alvo
        )
        self.assertIn("<b>Novo:</b> <code>adicionado.txt</code>", md)
        self.assertIn("<b>Removido:</b> <code>removido.txt</code>", md)
        self.assertIn("+linha nova", md)
        self.assertIn("-linha antiga", md)

    def test_exportadores_incluem_commits_git_com_sanitizacao_html(self):
        from safepatch.domain.modelos import CommitGitInfo

        arq_mod = ArquivoModificadoInfo(
            "com/ex/UserDTO.class",
            ArquivoInfo("com/ex/UserDTO.class", "hb", 10),
            ArquivoInfo("com/ex/UserDTO.class", "ha", 12),
        )
        arq_add = ArquivoInfo("Novo.java", "hn", 20)
        commits = [
            CommitGitInfo("abc1234", "Ana<script>", "2026-12-20T01:00:00-03:00", 'feat: ajusta <img src=x onerror=alert(1)>', origem_diff=True, linhas_no_diff=3),
        ]
        relatorio = RelatorioComparacao(
            pacote_base="base.jar",
            pacote_alvo="alvo.jar",
            modificados=[arq_mod],
            adicionados=[arq_add],
            commits_por_arquivo={"com/ex/UserDTO.class": commits, "Novo.java": commits},
        )

        dados_json = ExportadorJSON().para_dict(relatorio)
        self.assertEqual(dados_json["modificados"][0]["commits"][0]["hash"], "abc1234")
        self.assertTrue(dados_json["modificados"][0]["commits"][0]["origem_diff"])
        self.assertEqual(dados_json["modificados"][0]["commits"][0]["linhas_no_diff"], 3)
        self.assertEqual(dados_json["adicionados"][0]["commits"][0]["hash"], "abc1234")

        md = ExportadorMarkdown().para_markdown(relatorio)
        self.assertIn("Histórico de Commits Git", md)
        self.assertIn("`abc1234` **[MODIFICOU O DIFF · 3 linha(s)]**", md)

        html = ExportadorHTML().para_html(relatorio)
        self.assertIn("Commits Git (1)", html)
        self.assertIn("[MODIFICOU O DIFF · 3 linha(s)]", html)
        self.assertNotIn("Ana<script>", html)
        self.assertNotIn("<img src=x", html)
        self.assertIn("Ana&lt;script&gt;", html)

    def test_sanitizacao_urls_tokens_e_rastreabilidade_html_json_md(self):
        from safepatch.domain.modelos import (
            CommitGitInfo,
            LinhaDiffRastreada,
            RastreabilidadeArquivo,
        )
        from safepatch.shared.sanitizacao import (
            escapar_json_para_html,
            mascarar_uri_ssh,
            sanitizar_url_http,
            validar_sha_git,
        )

        self.assertEqual(
            mascarar_uri_ssh("https://oauth2:meu-token@gitlab.com/org/repo.git"),
            "https://oauth2:***@gitlab.com/org/repo.git",
        )
        self.assertEqual(
            mascarar_uri_ssh("https://ghp_secret@github.com/org/repo.git"),
            "https://***@github.com/org/repo.git",
        )
        self.assertEqual(
            mascarar_uri_ssh("ssh://deploy@servidor.com/opt/app.jar"),
            "ssh://deploy@servidor.com/opt/app.jar",
        )
        self.assertIsNone(sanitizar_url_http("javascript:alert(1)"))
        self.assertIsNone(sanitizar_url_http("data:text/html,<script>alert(1)</script>"))
        self.assertIsNone(sanitizar_url_http("https://user:pass@gitlab.com/org/repo"))
        self.assertEqual(
            sanitizar_url_http("https://gitlab.com/org/repo/-/commit/abcdef1"),
            "https://gitlab.com/org/repo/-/commit/abcdef1",
        )
        self.assertTrue(validar_sha_git("abcdef1"))
        self.assertFalse(validar_sha_git("0" * 40))
        self.assertFalse(validar_sha_git("--exec=1"))
        self.assertNotIn("</script>", escapar_json_para_html('{"msg":"</script><img src=x>"}'))

        jar_base = criar_jar_temporario({"App.java": "int x = 1;\n", "Rem.java": "int y = 2;\n"})
        jar_alvo = criar_jar_temporario({"App.java": "int x = 2;\nint z = 3;\n"})

        commit_intro = CommitGitInfo(
            hash_curto="111aaaa",
            autor="Alice<script>",
            data_iso="2026-12-01T10:00:00-03:00",
            mensagem="feat: inicial </script>",
            hash_completo="111aaaa" + "0" * 33,
            url_commit="https://gitlab.com/org/repo/-/commit/" + "111aaaa" + "0" * 33,
            mr_id="!10",
            url_mr="https://gitlab.com/org/repo/-/merge_requests/10",
        )
        commit_mod_xss_url = CommitGitInfo(
            hash_curto="222bbbb",
            autor="Bob",
            data_iso="2026-12-10T12:00:00-03:00",
            mensagem="fix: altera x",
            hash_completo="222bbbb" + "0" * 33,
            url_commit="javascript:alert(1)",
            mr_id="!22",
            url_mr="https://gitlab.com/org/repo/-/merge_requests/22",
        )

        rastr_app = RastreabilidadeArquivo(
            caminho="App.java",
            caminho_repo="src/App.java",
            linhas=(
                LinhaDiffRastreada(0, "meta", "diff --git a/App.java b/App.java"),
                LinhaDiffRastreada(1, "hunk", "@@ -1 +1,2 @@"),
                LinhaDiffRastreada(2, "modificado", "-int x = 1;", numero_linha_base=1, commit_principal=commit_mod_xss_url, commit_origem_anterior=commit_intro),
                LinhaDiffRastreada(3, "modificado", "+int x = 2;", numero_linha_alvo=1, commit_principal=commit_mod_xss_url, commit_origem_anterior=commit_intro),
                LinhaDiffRastreada(4, "adicionado", "+int z = 3;", numero_linha_alvo=2, commit_principal=commit_mod_xss_url),
            ),
            commits_detalhes={"111": commit_intro, "222": commit_mod_xss_url},
        )
        rastr_rem = RastreabilidadeArquivo(
            caminho="Rem.java",
            caminho_repo="src/Rem.java",
            linhas=(
                LinhaDiffRastreada(0, "removido", "-int y = 2;", numero_linha_base=1, commit_principal=commit_mod_xss_url, commit_origem_anterior=commit_intro),
            ),
            commits_detalhes={"111": commit_intro, "222": commit_mod_xss_url},
        )

        relatorio = RelatorioComparacao(
            pacote_base="base.jar",
            pacote_alvo="alvo.jar",
            modificados=[
                ArquivoModificadoInfo(
                    "App.java",
                    ArquivoInfo("App.java", "hb", 10),
                    ArquivoInfo("App.java", "ha", 20),
                )
            ],
            removidos=[ArquivoInfo("Rem.java", "hr", 10)],
            commits_por_arquivo={"App.java": [commit_mod_xss_url], "Rem.java": [commit_mod_xss_url]},
            rastreabilidade_por_arquivo={"App.java": rastr_app, "Rem.java": rastr_rem},
        )

        # HTML: nativo com gutter + popover seguro e bloqueio de javascript:
        html = ExportadorHTML().para_html(
            relatorio, incluir_diff=True, caminho_base=jar_base, caminho_alvo=jar_alvo
        )
        self.assertIn("diff-blame-grid", html)
        self.assertIn("blame-pill", html)
        self.assertIn("sp-blame-popover", html)
        self.assertIn("btn-toggle-blame", html)
        self.assertNotIn("javascript:alert(1)", html)
        self.assertNotIn("Alice<script>", html)
        self.assertNotIn("feat: inicial </script>", html)
        self.assertNotIn("innerHTML", html)

        # HTML com rastreabilidade por linha desativada
        html_sem_linhas = ExportadorHTML().para_html(
            relatorio,
            incluir_diff=True,
            caminho_base=jar_base,
            caminho_alvo=jar_alvo,
            incluir_rastreabilidade_linhas=False,
        )
        self.assertNotIn('<div class="diff-blame-grid">', html_sem_linhas)
        self.assertNotIn('class="blame-pill', html_sem_linhas)

        # JSON: nativo e desativável
        json_padrao = ExportadorJSON().para_dict(relatorio)
        self.assertIn("rastreabilidade", json_padrao["modificados"][0])
        self.assertIn("rastreabilidade", json_padrao["removidos"][0])
        self.assertIn("commits", json_padrao["removidos"][0])

        json_desativado = ExportadorJSON().para_dict(relatorio, incluir_rastreabilidade_linhas=False)
        self.assertNotIn("rastreabilidade", json_desativado["modificados"][0])

        # Markdown: opt-in (desligado por padrão, ligado com incluir_commits_por_linha=True)
        md_padrao = ExportadorMarkdown().para_markdown(
            relatorio, incluir_diff=True, caminho_base=jar_base, caminho_alvo=jar_alvo
        )
        self.assertNotIn("Rastreabilidade por Trecho", md_padrao)

        md_linhas = ExportadorMarkdown().para_markdown(
            relatorio,
            incluir_diff=True,
            caminho_base=jar_base,
            caminho_alvo=jar_alvo,
            incluir_commits_por_linha=True,
        )
        self.assertIn("#### Rastreabilidade por Trecho", md_linhas)
        self.assertIn("111aaaa", md_linhas)
        self.assertIn("[`!10`]", md_linhas)

    def test_exportadores_renderizam_painel_risco_dependencias_e_sanitizam_xss(self):
        from safepatch.domain.modelos import (
            AchadoRisco,
            DependenciaAlteradaInfo,
            ResumoRiscoPacote,
        )

        risco = ResumoRiscoPacote(
            nivel_geral="critico",
            analise_profunda_executada=True,
            totais_por_nivel={"critico": 1, "alto": 1, "medio": 0, "baixo": 0},
            achados=(
                AchadoRisco(
                    caminho="App.java",
                    nivel="critico",
                    categoria="breaking_change",
                    titulo="Método public removido <script>alert(1)</script>",
                    detalhe="public void run()",
                ),
                AchadoRisco(
                    caminho="BOOT-INF/lib/bad-2.0.jar",
                    nivel="alto",
                    categoria="dependencia",
                    titulo="Dependência atualizada (major): bad",
                    detalhe="1.0 -> 2.0",
                ),
            ),
            dependencias=(
                DependenciaAlteradaInfo(
                    nome_artefato='bad<img src=x onerror=alert(1)>',
                    status="atualizada",
                    nivel_risco="alto",
                    versao_base="1.0",
                    versao_alvo="2.0",
                    tipo_bump="major",
                    group_id="com.evil",
                ),
            ),
        )
        rel = RelatorioComparacao(
            pacote_base="v1.jar",
            pacote_alvo="v2.jar",
            modificados=[
                ArquivoModificadoInfo(
                    "App.java",
                    ArquivoInfo("App.java", "h1", 10),
                    ArquivoInfo("App.java", "h2", 20),
                )
            ],
            risco=risco,
        )

        dados_json = ExportadorJSON().para_dict(rel)
        self.assertEqual(dados_json["risco"]["nivel_geral"], "critico")
        self.assertEqual(dados_json["modificados"][0]["risco"]["nivel"], "critico")

        md = ExportadorMarkdown().para_markdown(rel)
        self.assertIn("## Análise de Risco e Impacto", md)
        self.assertIn("### Dependências Alteradas", md)

        html = ExportadorHTML().para_html(rel)
        self.assertIn("Análise de Risco e Impacto do Patch", html)
        self.assertIn("Dependências Aninhadas", html)
        self.assertIn("data-risco-filtro", html)
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertNotIn("<img src=x onerror=alert(1)>", html)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html)

    def test_markdown_cerca_dinamica_escape_tabelas_e_mascaramento_exportadores(self):
        jar_b = criar_jar_temporario({"doc|1.txt": "antes\n```\n"})
        jar_a = criar_jar_temporario({"doc|1.txt": "depois\n```\n<script>x</script>\n"})
        rel = RelatorioComparacao(
            pacote_base="ssh://deploy:Segredo@prod/v1.jar",
            pacote_alvo="ssh://deploy:Segredo@prod/v2.jar",
            modificados=[
                ArquivoModificadoInfo(
                    "doc|1.txt",
                    ArquivoInfo("doc|1.txt", "hb", 10),
                    ArquivoInfo("doc|1.txt", "ha", 20),
                )
            ],
        )
        md = ExportadorMarkdown().para_markdown(rel, incluir_diff=True, caminho_base=jar_b, caminho_alvo=jar_a)
        self.assertIn("doc\\|1.txt", md)
        self.assertIn("````diff", md)
        self.assertNotIn("Segredo", md)
        self.assertNotIn("Segredo", ExportadorHTML().para_html(rel))
        self.assertNotIn("Segredo", json.dumps(ExportadorJSON().para_dict(rel)))


if __name__ == "__main__":
    unittest.main()
