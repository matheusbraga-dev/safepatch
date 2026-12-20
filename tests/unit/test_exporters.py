"""Testes unitários para os exportadores (ExportadorJSON, ExportadorMarkdown, ExportadorHTML)."""

import json
import tempfile
import unittest
from pathlib import Path
from tests.helpers import SRC_PATH, criar_jar_temporario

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


if __name__ == "__main__":
    unittest.main()
