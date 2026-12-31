"""Testes para a interface de linha de comando (CLI)."""

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tests.helpers import SAMPLE_ALVO, SAMPLE_BASE, WORKSPACE_ROOT, criar_jar_temporario

from safepatch.presentation.cli import criar_parser, executar_cli


class TestCLI(unittest.TestCase):
    def test_parser_configuracao(self):
        parser = criar_parser()
        args = parser.parse_args(["--base", "base.jar", "--alvo", "alvo.jar", "-d", "--no-color"])
        self.assertEqual(args.base, "base.jar")
        self.assertEqual(args.alvo, "alvo.jar")
        self.assertTrue(args.diff)
        self.assertTrue(args.no_color)

    def test_executar_cli_sucesso(self):
        with patch("sys.stdout", new_callable=io.StringIO) as mock_stdout:
            codigo = executar_cli([
                "--base", str(SAMPLE_BASE),
                "--alvo", str(SAMPLE_ALVO),
                "--no-color",
            ])
            self.assertEqual(codigo, 0)
            saida = mock_stdout.getvalue()
            self.assertIn("RELATÓRIO DE COMPARAÇÃO DE PACOTES", saida)
            self.assertIn("Total Modificados: 1", saida)

    def test_executar_cli_fail_on_conflict(self):
        with patch("sys.stdout", new_callable=io.StringIO) as mock_stdout:
            codigo = executar_cli([
                "--base", str(SAMPLE_BASE),
                "--alvo", str(SAMPLE_ALVO),
                "--fail-on-conflict",
                "--no-color",
            ])
            self.assertEqual(codigo, 2)
            saida = mock_stdout.getvalue()
            self.assertIn("[FALHA CI/CD]", saida)

    def test_executar_cli_arquivo_inexistente(self):
        with patch("sys.stdout", new_callable=io.StringIO) as mock_stdout:
            codigo = executar_cli([
                "--base", "nao_existe.jar",
                "--alvo", str(SAMPLE_ALVO),
            ])
            self.assertEqual(codigo, 1)
            saida = mock_stdout.getvalue()
            self.assertIn("Erro: O arquivo 'nao_existe.jar' não foi encontrado.", saida)

    def test_executar_cli_extensao_invalida(self):
        with tempfile.NamedTemporaryFile(suffix=".txt", delete=False) as f:
            temp_txt = f.name
        self.addCleanup(lambda: os.path.exists(temp_txt) and os.remove(temp_txt))

        with patch("sys.stdout", new_callable=io.StringIO) as mock_stdout:
            codigo = executar_cli([
                "--base", temp_txt,
                "--alvo", str(SAMPLE_ALVO),
            ])
            self.assertEqual(codigo, 1)
            saida = mock_stdout.getvalue()
            self.assertIn("não parece ser um pacote compactado", saida)

    def test_execucao_subprocesso_main(self):
        cmd = [
            sys.executable,
            str(WORKSPACE_ROOT / "main.py"),
            "--base", str(SAMPLE_BASE),
            "--alvo", str(SAMPLE_ALVO),
            "--no-color",
        ]
        res = subprocess.run(
            cmd,
            cwd=str(WORKSPACE_ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        self.assertEqual(res.returncode, 0)
        self.assertIn("UserDTO.class", res.stdout)

    def test_execucao_com_diff(self):
        cmd = [
            sys.executable,
            str(WORKSPACE_ROOT / "main.py"),
            "--base", str(SAMPLE_BASE),
            "--alvo", str(SAMPLE_ALVO),
            "--diff",
            "--no-color",
        ]
        res = subprocess.run(
            cmd,
            cwd=str(WORKSPACE_ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        self.assertEqual(res.returncode, 0)
        self.assertIn("diff --git", res.stdout)
        self.assertIn("getDisplayName", res.stdout)

    def test_execucao_com_filtro_glob(self):
        cmd = [
            sys.executable,
            str(WORKSPACE_ROOT / "main.py"),
            "--base", str(SAMPLE_BASE),
            "--alvo", str(SAMPLE_ALVO),
            "-i", "*.class",
            "--no-color",
        ]
        res = subprocess.run(
            cmd,
            cwd=str(WORKSPACE_ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        self.assertEqual(res.returncode, 0)
        self.assertIn("Total Modificados: 0", res.stdout)
        self.assertIn("Total Ignorados:   7", res.stdout)

    def test_execucao_com_exportacao_completa(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            caminho_json = Path(tmp_dir) / "relatorio.json"
            caminho_md = Path(tmp_dir) / "relatorio.md"
            caminho_html = Path(tmp_dir) / "relatorio.html"

            cmd = [
                sys.executable,
                str(WORKSPACE_ROOT / "main.py"),
                "--base", str(SAMPLE_BASE),
                "--alvo", str(SAMPLE_ALVO),
                "--json", str(caminho_json),
                "--md", str(caminho_md),
                "--html", str(caminho_html),
                "--no-color",
            ]
            res = subprocess.run(
                cmd,
                cwd=str(WORKSPACE_ROOT),
                capture_output=True,
                text=True,
                encoding="utf-8",
            )
            self.assertEqual(res.returncode, 0)
            self.assertTrue(caminho_json.exists())
            self.assertTrue(caminho_md.exists())
            self.assertTrue(caminho_html.exists())

    def test_cli_versao_flag(self):
        from safepatch import __version__
        with patch("sys.stdout", new_callable=io.StringIO) as mock_stdout:
            codigo = executar_cli(["--version"])
            self.assertEqual(codigo, 0)
            self.assertIn(f"safepatch {__version__}", mock_stdout.getvalue())

    def test_cli_versao_curta_flag(self):
        from safepatch import __version__
        with patch("sys.stdout", new_callable=io.StringIO) as mock_stdout:
            codigo = executar_cli(["-V"])
            self.assertEqual(codigo, 0)
            self.assertIn(f"safepatch {__version__}", mock_stdout.getvalue())

    def test_subprocesso_versao(self):
        from safepatch import __version__
        cmd = [sys.executable, str(WORKSPACE_ROOT / "main.py"), "--version"]
        res = subprocess.run(
            cmd,
            cwd=str(WORKSPACE_ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        self.assertEqual(res.returncode, 0)
        self.assertIn(f"safepatch {__version__}", res.stdout)

    def test_execucao_com_filtro_inclusao(self):
        cmd = [
            sys.executable,
            str(WORKSPACE_ROOT / "main.py"),
            "--base", str(SAMPLE_BASE),
            "--alvo", str(SAMPLE_ALVO),
            "-f", "*UserDTO*",
            "--no-color",
        ]
        res = subprocess.run(
            cmd,
            cwd=str(WORKSPACE_ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        self.assertEqual(res.returncode, 0)
        self.assertIn("Total Modificados: 1", res.stdout)
        self.assertIn("Total Inalterados: 0", res.stdout)
        self.assertIn("UserDTO.class", res.stdout)

    def test_execucao_com_diretorios_locais(self):
        with tempfile.TemporaryDirectory() as dir_base, tempfile.TemporaryDirectory() as dir_alvo:
            f1 = Path(dir_base) / "servico.properties"
            f1.write_text("versao=1.0\n", encoding="utf-8")
            f2 = Path(dir_alvo) / "servico.properties"
            f2.write_text("versao=1.1\n", encoding="utf-8")

            cmd = [
                sys.executable,
                str(WORKSPACE_ROOT / "main.py"),
                "--base", str(dir_base),
                "--alvo", str(dir_alvo),
                "--no-color",
            ]
            res = subprocess.run(
                cmd,
                cwd=str(WORKSPACE_ROOT),
                capture_output=True,
                text=True,
                encoding="utf-8",
            )
            self.assertEqual(res.returncode, 0)
            self.assertIn("Total Modificados: 1", res.stdout)
            self.assertIn("servico.properties", res.stdout)

    def test_execucao_com_codigo_fonte_java_local(self):
        with tempfile.TemporaryDirectory() as dir_fonte:
            caminho_java = Path(dir_fonte) / "src" / "main" / "java" / "com" / "example" / "dto" / "UserDTO.java"
            caminho_java.parent.mkdir(parents=True)
            caminho_java.write_text(
                "package com.example.dto;\n\n"
                "public class UserDTO {\n"
                "    private Long id;\n"
                "    public String metodoNovoIDE() {\n"
                "        return \"alterado direto no fonte\";\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )

            cmd = [
                sys.executable,
                str(WORKSPACE_ROOT / "main.py"),
                "--base", str(SAMPLE_BASE),
                "--alvo", str(dir_fonte),
                "-f", "*UserDTO*",
                "--diff",
                "--no-color",
            ]
            res = subprocess.run(
                cmd,
                cwd=str(WORKSPACE_ROOT),
                capture_output=True,
                text=True,
                encoding="utf-8",
            )
            self.assertEqual(res.returncode, 0)
            self.assertIn("Total Modificados: 1", res.stdout)
            self.assertIn("UserDTO.class", res.stdout)
            self.assertIn("+        return \"alterado direto no fonte\";", res.stdout)

    def test_executar_cli_json_stdout_com_hifen(self):
        with patch("sys.stdout", new_callable=io.StringIO) as mock_stdout, patch("sys.stderr", new_callable=io.StringIO) as mock_stderr:
            codigo = executar_cli([
                "--base", str(SAMPLE_BASE),
                "--alvo", str(SAMPLE_ALVO),
                "--json", "-",
            ])
            self.assertEqual(codigo, 0)
            saida = mock_stdout.getvalue()
            # Deve ser parseável como JSON puro
            dados = json.loads(saida)
            self.assertEqual(dados["totais"]["modificados"], 1)
            self.assertNotIn("Iniciando varredura", saida)
            # Logs informativos vão para stderr
            self.assertIn("Iniciando varredura", mock_stderr.getvalue())

    def test_executar_cli_json_stdout_flag(self):
        with patch("sys.stdout", new_callable=io.StringIO) as mock_stdout, patch("sys.stderr", new_callable=io.StringIO):
            codigo = executar_cli([
                "--base", str(SAMPLE_BASE),
                "--alvo", str(SAMPLE_ALVO),
                "--json-stdout",
            ])
            self.assertEqual(codigo, 0)
            dados = json.loads(mock_stdout.getvalue())
            self.assertEqual(dados["totais"]["modificados"], 1)

    def test_executar_cli_silencioso(self):
        with patch("sys.stdout", new_callable=io.StringIO) as mock_stdout, patch("sys.stderr", new_callable=io.StringIO) as mock_stderr:
            codigo = executar_cli([
                "--base", str(SAMPLE_BASE),
                "--alvo", str(SAMPLE_ALVO),
                "--silencioso",
                "--json", "-",
            ])
            self.assertEqual(codigo, 0)
            self.assertEqual(mock_stderr.getvalue(), "")
            dados = json.loads(mock_stdout.getvalue())
            self.assertEqual(dados["totais"]["modificados"], 1)

    def test_executar_cli_eventos_progresso_ndjson(self):
        with patch("sys.stdout", new_callable=io.StringIO), patch("sys.stderr", new_callable=io.StringIO) as mock_stderr:
            codigo = executar_cli([
                "--base", str(SAMPLE_BASE),
                "--alvo", str(SAMPLE_ALVO),
                "--eventos-progresso",
                "--silencioso",
            ])
            self.assertEqual(codigo, 0)
            linhas_stderr = [linha for linha in mock_stderr.getvalue().splitlines() if linha.strip()]
            self.assertTrue(len(linhas_stderr) > 0)
            for linha in linhas_stderr:
                evento = json.loads(linha)
                self.assertEqual(evento["evento"], "progresso")
                self.assertIn("etapa", evento)
                self.assertIn("percentual", evento)

    def test_executar_cli_diff_arquivo_json(self):
        with patch("sys.stdout", new_callable=io.StringIO) as mock_stdout, patch("sys.stderr", new_callable=io.StringIO):
            codigo = executar_cli([
                "--base", str(SAMPLE_BASE),
                "--alvo", str(SAMPLE_ALVO),
                "--diff-arquivo", "com/example/dto/UserDTO.class",
                "--json", "-",
            ])
            self.assertEqual(codigo, 0)
            dados = json.loads(mock_stdout.getvalue())
            self.assertEqual(dados["caminho"], "com/example/dto/UserDTO.class")
            self.assertEqual(dados["status"], "modificado")
            self.assertIn("diff", dados)
            self.assertTrue(len(dados["diff"]) > 0)

    def test_executar_cli_diff_arquivo_terminal(self):
        with patch("sys.stdout", new_callable=io.StringIO) as mock_stdout, patch("sys.stderr", new_callable=io.StringIO):
            codigo = executar_cli([
                "--base", str(SAMPLE_BASE),
                "--alvo", str(SAMPLE_ALVO),
                "--diff-arquivo", "com/example/dto/UserDTO.class",
                "--no-color",
            ])
            self.assertEqual(codigo, 0)
            saida = mock_stdout.getvalue()
            self.assertIn("UserDTO", saida)

    def test_executar_cli_erro_estruturado_json_stdout(self):
        with patch("sys.stdout", new_callable=io.StringIO) as mock_stdout, patch("sys.stderr", new_callable=io.StringIO):
            codigo = executar_cli([
                "--base", "arquivo_inexistente.jar",
                "--alvo", str(SAMPLE_ALVO),
                "--json", "-",
            ])
            self.assertEqual(codigo, 1)
            dados = json.loads(mock_stdout.getvalue())
            self.assertEqual(dados["status"], "erro")
            self.assertIn("mensagem", dados)

    def test_cli_parser_flags_ssh(self):
        parser = criar_parser()
        args = parser.parse_args([
            "--base", "deploy@servidor.com:/app.jar",
            "--alvo", "local.jar",
            "--chave-ssh", "~/.ssh/id_rsa",
            "--porta-ssh", "2222",
            "--senha-ssh", "segredo",
            "--salvar-copia-local", "./backups",
        ])
        self.assertEqual(args.chave_ssh, "~/.ssh/id_rsa")
        self.assertEqual(args.porta_ssh, 2222)
        self.assertEqual(args.senha_ssh, "segredo")
        self.assertEqual(args.dir_copia_local, "./backups")

    def test_cli_execucao_com_destino_ssh_mockado(self):
        with patch("safepatch.infrastructure.remoto.resolvedor_ssh.ResolvedorCaminhoRemoto.resolver", return_value=SAMPLE_BASE) as mock_resolver, patch("sys.stdout", new_callable=io.StringIO) as mock_stdout:
            codigo = executar_cli([
                "--base", "deploy@cliente.com:/var/app/prod.jar",
                "--alvo", str(SAMPLE_ALVO),
                "--chave-ssh", "chave.pem",
                "--porta-ssh", "22",
                "--no-color",
            ])
            self.assertEqual(codigo, 0)
            self.assertIn("RELATÓRIO DE COMPARAÇÃO DE PACOTES", mock_stdout.getvalue())
            self.assertEqual(mock_resolver.call_count, 2)

    def test_cli_listar_remoto_json(self):
        from safepatch.infrastructure.remoto.transporte import ItemRemotoInfo

        itens_mock = [
            ItemRemotoInfo(nome="app.jar", caminho="/opt/app/app.jar", eh_diretorio=False, tamanho_bytes=1024),
        ]
        with patch("safepatch.infrastructure.remoto.resolvedor_ssh.ResolvedorCaminhoRemoto.listar_remoto", return_value=itens_mock), \
             patch("sys.stdout", new_callable=io.StringIO) as mock_stdout:
            codigo = executar_cli(["--listar-remoto", "deploy@servidor:/opt/app", "--json", "-"])
            self.assertEqual(codigo, 0)
            dados = json.loads(mock_stdout.getvalue())
            self.assertEqual(dados["status"], "sucesso")
            self.assertEqual(dados["total"], 1)
            self.assertEqual(dados["itens"][0]["nome"], "app.jar")

    def test_cli_publicar_sucesso(self):
        resultado_mock = {
            "status": "sucesso",
            "origem_local": "app.jar",
            "destino_remoto": "ssh://deploy@servidor/opt/app.jar",
            "backup_remoto": "/opt/app.jar.bak_20261028",
            "sha256": "abcdef123456",
            "tamanho_bytes": 1024,
        }
        with patch("safepatch.infrastructure.remoto.resolvedor_ssh.ResolvedorCaminhoRemoto.publicar_remoto", return_value=resultado_mock), \
             patch("sys.stdout", new_callable=io.StringIO) as mock_stdout:
            codigo = executar_cli(["--publicar", "app.jar", "deploy@servidor:/opt/app.jar", "--json", "-"])
            self.assertEqual(codigo, 0)
            dados = json.loads(mock_stdout.getvalue())
            self.assertEqual(dados["status"], "sucesso")
            self.assertEqual(dados["sha256"], "abcdef123456")

    def test_cli_publicar_erro(self):
        with patch("safepatch.infrastructure.remoto.resolvedor_ssh.ResolvedorCaminhoRemoto.publicar_remoto", side_effect=Exception("Falha de rede")), \
             patch("sys.stdout", new_callable=io.StringIO) as mock_stdout:
            codigo = executar_cli(["--publicar", "app.jar", "deploy@servidor:/opt/app.jar", "--json", "-"])
            self.assertEqual(codigo, 1)
            dados = json.loads(mock_stdout.getvalue())
            self.assertEqual(dados["status"], "erro")
            self.assertIn("Falha de rede", dados["mensagem"])

    def test_cli_listar_remoto_console(self):
        from safepatch.infrastructure.remoto.transporte import ItemRemotoInfo
        itens_mock = [ItemRemotoInfo(nome="app.jar", caminho="/opt/app/app.jar", eh_diretorio=False)]
        with patch("safepatch.infrastructure.remoto.resolvedor_ssh.ResolvedorCaminhoRemoto.listar_remoto", return_value=itens_mock), \
             patch("safepatch.presentation.navegador_cli.NavegadorRemotoTerminal.exibir_listagem") as mock_exibir:
            codigo = executar_cli(["--listar-remoto", "deploy@servidor:/opt/app"])
            self.assertEqual(codigo, 0)
            mock_exibir.assert_called_once()

    def test_cli_navegar_remoto_json(self):
        with patch("safepatch.presentation.navegador_cli.NavegadorRemotoTerminal.navegar_interativo", return_value="/opt/app/app.jar"), \
             patch("sys.stdout", new_callable=io.StringIO) as mock_stdout:
            codigo = executar_cli(["--navegar-remoto", "deploy@servidor:/opt/app", "--json", "-"])
            self.assertEqual(codigo, 0)
            dados = json.loads(mock_stdout.getvalue())
            self.assertEqual(dados["status"], "sucesso")
            self.assertEqual(dados["selecionado"], "/opt/app/app.jar")

    def test_cli_publicar_console_sucesso(self):
        resultado_mock = {
            "status": "sucesso",
            "origem_local": "app.jar",
            "destino_remoto": "ssh://deploy@servidor/opt/app.jar",
            "backup_remoto": "/opt/app.jar.bak_20261028",
            "sha256": "abcdef123456",
            "tamanho_bytes": 1024,
        }
        with patch("safepatch.infrastructure.remoto.resolvedor_ssh.ResolvedorCaminhoRemoto.publicar_remoto", return_value=resultado_mock), \
             patch("sys.stdout", new_callable=io.StringIO) as mock_stdout:
            codigo = executar_cli(["--publicar", "app.jar", "deploy@servidor:/opt/app.jar"])
            self.assertEqual(codigo, 0)
            saida = mock_stdout.getvalue()
            self.assertIn("Publicação remota concluída com sucesso", saida)
            self.assertIn("abcdef123456", saida)

    def test_cli_falta_argumentos_obrigatorios_retorna_2(self):
        with patch("sys.stderr", new_callable=io.StringIO):
            codigo = executar_cli([])
            self.assertEqual(codigo, 2)

    def test_cli_diff_arquivo_inalterado(self):
        res_mock = {"status": "inalterado", "caminho": "app.properties", "linhas": []}
        with patch("safepatch.application.casos_de_uso.CompararPacotesCasoDeUso.obter_diff_arquivo", return_value=res_mock), \
             patch("sys.stdout", new_callable=io.StringIO) as mock_stdout:
            codigo = executar_cli([
                "--base", str(SAMPLE_BASE),
                "--alvo", str(SAMPLE_ALVO),
                "--diff-arquivo", "app.properties",
            ])
            self.assertEqual(codigo, 0)
            self.assertIn("está inalterado", mock_stdout.getvalue())

    def test_cli_erros_remotos_e_diff_arquivo_e_modulo_main(self):
        from safepatch.domain.excecoes import SafePatchError

        # 1. Erro em --listar-remoto (console e JSON)
        with patch("safepatch.infrastructure.remoto.resolvedor_ssh.ResolvedorCaminhoRemoto.listar_remoto", side_effect=RuntimeError("ssh fora")):
            with patch("sys.stdout", new_callable=io.StringIO) as out_txt:
                self.assertEqual(executar_cli(["--listar-remoto", "deploy@srv:/opt"]), 1)
                self.assertIn("Erro ao listar destino remoto", out_txt.getvalue())

            with patch("sys.stdout", new_callable=io.StringIO) as out_json:
                self.assertEqual(executar_cli(["--listar-remoto", "deploy@srv:/opt", "--json", "-"]), 1)
                self.assertEqual(json.loads(out_json.getvalue())["status"], "erro")

        # 2. Erro em --navegar-remoto (console e JSON)
        with patch("safepatch.presentation.navegador_cli.NavegadorRemotoTerminal.navegar_interativo", side_effect=RuntimeError("tty erro")):
            with patch("sys.stdout", new_callable=io.StringIO) as out_nav:
                self.assertEqual(executar_cli(["--navegar-remoto", "deploy@srv:/opt"]), 1)
                self.assertIn("Erro na navegação remota", out_nav.getvalue())
            with patch("sys.stdout", new_callable=io.StringIO) as out_nav_json:
                self.assertEqual(executar_cli(["--navegar-remoto", "deploy@srv:/opt", "--json", "-"]), 1)
                self.assertEqual(json.loads(out_nav_json.getvalue())["status"], "erro")

        # 2b. --diff-arquivo no terminal com TTY simulado (não pode colorir caractere por caractere)
        class _TTYIO(io.StringIO):
            def isatty(self) -> bool:
                return True

        res_diff_tty = {"status": "modificado", "caminho": "a.txt", "diff": "+linha nova\n", "linhas": ["+linha nova\n"]}
        with patch("safepatch.application.casos_de_uso.CompararPacotesCasoDeUso.obter_diff_arquivo", return_value=res_diff_tty), \
             patch("sys.stdout", new_callable=_TTYIO) as out_tty:
            self.assertEqual(executar_cli([
                "--base", str(SAMPLE_BASE),
                "--alvo", str(SAMPLE_ALVO),
                "--diff-arquivo", "a.txt",
            ]), 0)
            self.assertIn("\033[92m+linha nova\n\033[0m", out_tty.getvalue())

        # 3. --diff-arquivo com --json <arquivo>
        res_diff = {"status": "modificado", "caminho": "a.txt", "diff": "+x", "linhas": ["+x"]}
        with tempfile.TemporaryDirectory() as tmp_dir:
            arq_json = Path(tmp_dir) / "diff.json"
            with patch("safepatch.application.casos_de_uso.CompararPacotesCasoDeUso.obter_diff_arquivo", return_value=res_diff), \
                 patch("sys.stdout", new_callable=io.StringIO):
                self.assertEqual(executar_cli([
                    "--base", str(SAMPLE_BASE),
                    "--alvo", str(SAMPLE_ALVO),
                    "--diff-arquivo", "a.txt",
                    "--json", str(arq_json),
                ]), 0)
                self.assertEqual(json.loads(arq_json.read_text(encoding="utf-8"))["caminho"], "a.txt")

        # 4. Erros em --diff-arquivo (SafePatchError e Exception)
        for exc in (SafePatchError("falha conhecida"), RuntimeError("falha inesperada")):
            with patch("safepatch.application.casos_de_uso.CompararPacotesCasoDeUso.obter_diff_arquivo", side_effect=exc):
                with patch("sys.stdout", new_callable=io.StringIO):
                    self.assertEqual(executar_cli(["--base", str(SAMPLE_BASE), "--alvo", str(SAMPLE_ALVO), "--diff-arquivo", "a.txt"]), 1)
                with patch("sys.stdout", new_callable=io.StringIO) as out_err:
                    self.assertEqual(executar_cli(["--base", str(SAMPLE_BASE), "--alvo", str(SAMPLE_ALVO), "--diff-arquivo", "a.txt", "--json", "-"]), 1)
                    self.assertEqual(json.loads(out_err.getvalue())["status"], "erro")

        # 5. Erros no executar principal (SafePatchError e Exception)
        for exc in (SafePatchError("erro op"), RuntimeError("erro bruto")):
            with patch("safepatch.application.casos_de_uso.CompararPacotesCasoDeUso.executar", side_effect=exc):
                with patch("sys.stdout", new_callable=io.StringIO):
                    self.assertEqual(executar_cli(["--base", str(SAMPLE_BASE), "--alvo", str(SAMPLE_ALVO)]), 1)
                with patch("sys.stdout", new_callable=io.StringIO) as out_err:
                    self.assertEqual(executar_cli(["--base", str(SAMPLE_BASE), "--alvo", str(SAMPLE_ALVO), "--json", "-"]), 1)
                    self.assertEqual(json.loads(out_err.getvalue())["status"], "erro")

        # 6. Execução via python -m safepatch --version (cobre __main__.py)
        proc = subprocess.run(
            [sys.executable, "-m", "safepatch", "--version"],
            cwd=str(WORKSPACE_ROOT),
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertIn("safepatch", proc.stdout)

        # 7. Flag --mcp delega para executar_servidor_mcp
        with patch("safepatch.presentation.mcp_server.executar_servidor_mcp", return_value=0) as mock_mcp:
            codigo_mcp = executar_cli(["--mcp", "--mcp-raiz", "."])
            self.assertEqual(codigo_mcp, 0)
            mock_mcp.assert_called_once_with(raiz=".")

    def test_cli_subcomandos_e_help_organizado(self):
        # 1. --help raiz exibe grupos temáticos, comandos e exemplos em PT-BR
        with patch("sys.stdout", new_callable=io.StringIO) as out_help:
            self.assertEqual(executar_cli(["--help"]), 0)
            texto_help = out_help.getvalue()
            self.assertIn("Comandos disponíveis", texto_help)
            self.assertIn("Comparação e Filtros:", texto_help)
            self.assertIn("Exemplos rápidos:", texto_help)
            self.assertIn("Exibe esta mensagem de ajuda e encerra", texto_help)

        # 2. Subcomandos comparar / compare com posicionais
        for sub in ("comparar", "compare"):
            with patch("sys.stdout", new_callable=io.StringIO) as out_comp, \
                 patch("sys.stderr", new_callable=io.StringIO):
                codigo = executar_cli([sub, str(SAMPLE_BASE), str(SAMPLE_ALVO), "--json", "-"])
                self.assertEqual(codigo, 0)
                dados = json.loads(out_comp.getvalue())
                self.assertEqual(dados["totais"]["modificados"], 1)

        # 3. Subcomando remoto listar / remote list e navegar
        with patch("safepatch.infrastructure.remoto.resolvedor_ssh.ResolvedorCaminhoRemoto.listar_remoto", return_value=[]), \
             patch("sys.stdout", new_callable=io.StringIO) as out_rem:
            self.assertEqual(executar_cli(["remote", "list", "deploy@srv:/opt", "--json", "-"]), 0)
            self.assertEqual(json.loads(out_rem.getvalue())["status"], "sucesso")

        with patch("safepatch.presentation.navegador_cli.NavegadorRemotoTerminal.navegar_interativo", return_value=None):
            self.assertEqual(executar_cli(["remoto", "navegar", "deploy@srv:/opt"]), 0)

        # 4. Subcomando publicar / deploy
        res_pub = {"origem_local": "a.jar", "destino_remoto": "ssh://srv/a.jar", "sha256": "abc"}
        with patch("safepatch.infrastructure.remoto.resolvedor_ssh.ResolvedorCaminhoRemoto.publicar_remoto", return_value=res_pub), \
             patch("sys.stdout", new_callable=io.StringIO):
            self.assertEqual(executar_cli(["deploy", "a.jar", "deploy@srv:/a.jar"]), 0)

        # 5. Subcomando auditoria / audit
        with tempfile.TemporaryDirectory() as tmp_dir:
            log_path = Path(tmp_dir) / ".auditoria.jsonl"
            with patch("sys.stdout", new_callable=io.StringIO) as out_aud:
                self.assertEqual(executar_cli(["audit", "--arquivo-auditoria", str(log_path), "--json", "-"]), 0)
                self.assertEqual(json.loads(out_aud.getvalue()), [])

        # 6. Subcomando mcp
        with patch("safepatch.presentation.mcp_server.executar_servidor_mcp", return_value=0) as mock_mcp:
            self.assertEqual(executar_cli(["mcp", "--mcp-raiz", "."]), 0)
            mock_mcp.assert_called_once_with(raiz=".")

        # 7. --help individual dos subcomandos
        for sub_help in (["comparar", "--help"], ["remoto", "--help"], ["publicar", "--help"], ["auditoria", "--help"], ["mcp", "--help"]):
            with patch("sys.stdout", new_callable=io.StringIO) as out_sub:
                self.assertEqual(executar_cli(sub_help), 0)
                self.assertIn("Exibe esta mensagem de ajuda e encerra", out_sub.getvalue())

        # 8. --help colorido em TTY e sem cores com --no-color
        class _TTYIOHelp(io.StringIO):
            def isatty(self) -> bool:
                return True

        with patch("sys.stdout", new_callable=_TTYIOHelp) as out_tty_help:
            self.assertEqual(executar_cli(["--help"]), 0)
            self.assertIn("\033[1;36m", out_tty_help.getvalue())
            self.assertIn("\033[32m", out_tty_help.getvalue())

        with patch("sys.stdout", new_callable=_TTYIOHelp) as out_nocolor:
            self.assertEqual(executar_cli(["--no-color", "--help"]), 0)
            self.assertNotIn("\033[", out_nocolor.getvalue())

        for cmd_sem_cor in (["comparar", "--no-color", "--help"], ["remoto", "listar", "--no-color", "--help"]):
            with patch("sys.stdout", new_callable=_TTYIOHelp) as out_sub_nc:
                self.assertEqual(executar_cli(cmd_sem_cor), 0)
                self.assertNotIn("\033[", out_sub_nc.getvalue())

        with patch.dict("os.environ", {"NO_COLOR": "1"}), \
             patch("sys.stdout", new_callable=_TTYIOHelp) as out_env_nc:
            self.assertEqual(executar_cli(["--help"]), 0)
            self.assertNotIn("\033[", out_env_nc.getvalue())

        # 9. --com-commits com --limite-commits e --repo-git em comparar
        from safepatch.domain.modelos import CommitGitInfo
        mock_git = {
            "com/example/dto/UserDTO.class": [
                CommitGitInfo("123abcd", "Dev", "2026-12-20T01:00:00", "fix: ajuste via CLI")
            ]
        }
        with patch("safepatch.infrastructure.git.rastreador_git.RastreadorGit.obter_commits_arquivos", return_value=mock_git) as mock_obter, \
             patch("sys.stdout", new_callable=io.StringIO) as out_cli_git, \
             patch("sys.stderr", new_callable=io.StringIO):
            codigo_git = executar_cli([
                "comparar",
                str(SAMPLE_BASE),
                str(SAMPLE_ALVO),
                "--com-commits",
                "--limite-commits", "3",
                "--repo-git", ".",
                "--json", "-",
            ])
            self.assertEqual(codigo_git, 0)
            dados_git = json.loads(out_cli_git.getvalue())
            self.assertEqual(dados_git["modificados"][0]["commits"][0]["hash"], "123abcd")
            self.assertEqual(mock_obter.call_args[1]["limite_commits"], 3)

        # 10. Novas flags --commits-por-linha, --sem-commits-por-linha e --url-repo-git
        with patch("safepatch.infrastructure.git.rastreador_git.RastreadorGit.obter_commits_arquivos", return_value=mock_git) as mock_linhas, \
             patch("sys.stdout", new_callable=io.StringIO) as out_cli_linhas, \
             patch("sys.stderr", new_callable=io.StringIO):
            codigo_linhas = executar_cli([
                "comparar",
                str(SAMPLE_BASE),
                str(SAMPLE_ALVO),
                "--commits-por-linha",
                "--url-repo-git", "https://gitlab.com/org/proj",
                "--json", "-",
            ])
            self.assertEqual(codigo_linhas, 0)
            self.assertEqual(json.loads(out_cli_linhas.getvalue())["modificados"][0]["commits"][0]["hash"], "123abcd")
            self.assertEqual(mock_linhas.call_args[1]["url_repo"], "https://gitlab.com/org/proj")
            self.assertTrue(mock_linhas.call_args[1]["incluir_linhas"])

        with patch("safepatch.infrastructure.git.rastreador_git.RastreadorGit.obter_commits_arquivos", return_value=mock_git) as mock_sem_linhas, \
             patch("sys.stdout", new_callable=io.StringIO), \
             patch("sys.stderr", new_callable=io.StringIO):
            codigo_sem = executar_cli([
                "comparar",
                str(SAMPLE_BASE),
                str(SAMPLE_ALVO),
                "--com-commits",
                "--sem-commits-por-linha",
                "--json", "-",
            ])
            self.assertEqual(codigo_sem, 0)
            self.assertFalse(mock_sem_linhas.call_args[1]["incluir_linhas"])
            self.assertIsNone(mock_sem_linhas.call_args[1]["rastreabilidade_saida"])

        # 11. --analisar-risco, --sem-risco e --fail-on-risk (exit code 2 e erro em conflito)
        with tempfile.TemporaryDirectory() as tmp_risco:
            dir_v1 = Path(tmp_risco) / "v1"
            dir_v2 = Path(tmp_risco) / "v2"
            (dir_v1 / "com" / "ex").mkdir(parents=True)
            (dir_v2 / "com" / "ex").mkdir(parents=True)
            (dir_v1 / "com" / "ex" / "Srv.java").write_text("public class Srv { public void a() {} }\n", encoding="utf-8")
            (dir_v2 / "com" / "ex" / "Srv.java").write_text("public class Srv { public void b() {} }\n", encoding="utf-8")

            with patch("sys.stdout", new_callable=io.StringIO) as out_risco, \
                 patch("sys.stderr", new_callable=io.StringIO):
                cod_risco = executar_cli([
                    "comparar",
                    str(dir_v1),
                    str(dir_v2),
                    "--analisar-risco",
                    "--fail-on-risk", "alto",
                    "--json", "-",
                ])
                self.assertEqual(cod_risco, 2)
                json_risco = json.loads(out_risco.getvalue())
                self.assertEqual(json_risco["risco"]["nivel_geral"], "critico")

            with patch("sys.stdout", new_callable=io.StringIO) as out_sem_risco, \
                 patch("sys.stderr", new_callable=io.StringIO):
                cod_sem_risco = executar_cli([
                    "comparar",
                    str(dir_v1),
                    str(dir_v2),
                    "--sem-risco",
                    "--json", "-",
                ])
                self.assertEqual(cod_sem_risco, 0)
                self.assertNotIn("risco", json.loads(out_sem_risco.getvalue()))

            with patch("sys.stdout", new_callable=io.StringIO) as out_conf_risco, \
                 patch("sys.stderr", new_callable=io.StringIO):
                cod_conf = executar_cli([
                    "comparar",
                    str(dir_v1),
                    str(dir_v2),
                    "--sem-risco",
                    "--fail-on-risk", "alto",
                    "--json", "-",
                ])
                self.assertEqual(cod_conf, 1)
                self.assertEqual(json.loads(out_conf_risco.getvalue())["status"], "erro")

    def test_cli_subcomando_e_flag_ui(self):
        with patch("safepatch.presentation.ui.iniciar_servidor_ui", return_value=0) as mock_ui:
            cod1 = executar_cli(["ui", "--porta", "8765", "--sem-navegador", "--base", "a.jar", "--alvo", "b.jar"])
            self.assertEqual(cod1, 0)
            mock_ui.assert_called_once()
            kwargs1 = mock_ui.call_args.kwargs
            self.assertEqual(kwargs1["porta"], 8765)
            self.assertFalse(kwargs1["abrir_navegador"])
            self.assertEqual(kwargs1["base_inicial"], "a.jar")
            self.assertEqual(kwargs1["alvo_inicial"], "b.jar")

        with patch("safepatch.presentation.ui.iniciar_servidor_ui", return_value=0) as mock_ui2:
            cod2 = executar_cli(["--ui", "--port", "9001", "--no-browser", "--ui-root", "."])
            self.assertEqual(cod2, 0)
            kwargs2 = mock_ui2.call_args.kwargs
            self.assertEqual(kwargs2["porta"], 9001)
            self.assertFalse(kwargs2["abrir_navegador"])
            self.assertEqual(kwargs2["raiz_local"], Path(".").resolve())

        with patch("sys.stderr", new_callable=io.StringIO) as err_ui_err:
            cod_err = executar_cli(["ui", "--porta", "99999", "--sem-navegador"])
            self.assertEqual(cod_err, 1)
            self.assertIn("Erro ao iniciar interface Web local", err_ui_err.getvalue())

    def test_cli_comparar_misto_auditoria_diff_e_mascaramento_erros_ssh(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            a1 = tmp_path / "v1.jar"
            a2 = tmp_path / "v2.jar"
            import zipfile
            for arq, txt in ((a1, "a=1"), (a2, "a=2")):
                with zipfile.ZipFile(arq, "w") as zf:
                    zf.writestr("app.properties", txt)
            log_aud = tmp_path / "custom_aud.jsonl"

            # Subcomando comparar aceita --base + alvo posicional e --diff-arquivo grava em --arquivo-auditoria
            with patch("sys.stdout", new_callable=io.StringIO), patch("sys.stderr", new_callable=io.StringIO):
                cod_misto = executar_cli([
                    "comparar", "--base", str(a1), str(a2),
                    "--diff-arquivo", "app.properties",
                    "--arquivo-auditoria", str(log_aud),
                    "--json-stdout",
                ])
                self.assertEqual(cod_misto, 0)
            self.assertTrue(log_aud.exists())
            self.assertIn("diff_arquivo", log_aud.read_text(encoding="utf-8"))

            # Erros de --listar-remoto e --publicar mascaram senha de URI SSH
            with patch(
                "safepatch.infrastructure.remoto.resolvedor_ssh.ResolvedorCaminhoRemoto.listar_remoto",
                side_effect=RuntimeError("Falha ssh://deploy:SenhaUltra123@srv/opt"),
            ), patch("sys.stdout", new_callable=io.StringIO) as out_rem:
                cod_rem = executar_cli(["--listar-remoto", "deploy@srv:/opt", "--json-stdout"])
                self.assertEqual(cod_rem, 1)
                self.assertNotIn("SenhaUltra123", out_rem.getvalue())
                self.assertIn("***", out_rem.getvalue())

            with patch(
                "safepatch.infrastructure.remoto.resolvedor_ssh.ResolvedorCaminhoRemoto.publicar_remoto",
                side_effect=RuntimeError("Erro ssh://deploy:SenhaUltra123@srv/opt/app.jar"),
            ), patch("sys.stdout", new_callable=io.StringIO) as out_pub:
                cod_pub = executar_cli(["--publicar", str(a1), "deploy@srv:/opt/app.jar", "--json-stdout"])
                self.assertEqual(cod_pub, 1)
                self.assertNotIn("SenhaUltra123", out_pub.getvalue())
                self.assertIn("***", out_pub.getvalue())

    def test_cli_json_stdout_erro_sem_base_alvo_e_ssh_estrito_e_sem_auditoria(self):
        with patch("sys.stdout", new_callable=io.StringIO) as out_err:
            cod = executar_cli(["--json", "-"])
            self.assertEqual(cod, 2)
            payload_err = json.loads(out_err.getvalue())
            self.assertEqual(payload_err["status"], "erro")
            self.assertEqual(payload_err["tipo"], "ArgumentoObrigatorio")

        with patch("safepatch.infrastructure.remoto.resolvedor_ssh.ResolvedorCaminhoRemoto") as mock_res, \
             patch("safepatch.presentation.cli.ListarRemotoCasoDeUso") as mock_listar:
            mock_listar.return_value.executar.return_value = []
            cod_est = executar_cli(["remoto", "listar", "deploy@srv:/opt", "--ssh-estrito", "--json", "-"])
            self.assertEqual(cod_est, 0)
            mock_res.assert_called_once()
            self.assertTrue(mock_res.call_args.kwargs["ssh_estrito"])

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            a1 = criar_jar_temporario({"a.txt": "1"})
            a2 = criar_jar_temporario({"a.txt": "2"})
            log_aud = tmp_path / "nao_deve_existir.jsonl"
            with patch("sys.stdout", new_callable=io.StringIO):
                cod_cmp = executar_cli([
                    "comparar", str(a1), str(a2),
                    "--sem-auditoria",
                    "--arquivo-auditoria", str(log_aud),
                    "--json-stdout",
                ])
                self.assertEqual(cod_cmp, 0)
            self.assertFalse(log_aud.exists())


if __name__ == "__main__":
    unittest.main()

