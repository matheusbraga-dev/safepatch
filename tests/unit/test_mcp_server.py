"""Testes unitários para o servidor MCP (Model Context Protocol) do SafePatch."""

import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from safepatch.infrastructure.auditoria.gravador_auditoria import GravadorAuditoriaJSONL
from safepatch.presentation import mcp_server
from tests.helpers import SAMPLE_ALVO, SAMPLE_BASE, criar_jar_temporario


class TestValidacaoCaminhoMCP(unittest.TestCase):
    def test_rejeita_vazio_ssh_e_fora_da_raiz(self):
        with self.assertRaises(ValueError):
            mcp_server._validar_caminho_local("   ")

        with self.assertRaises(ValueError):
            mcp_server._validar_caminho_local("ssh://deploy@servidor/opt/app.jar")

        with self.assertRaises(ValueError):
            mcp_server._validar_caminho_local("deploy@servidor:/opt/app.jar")

        with tempfile.TemporaryDirectory() as tmp_dir:
            raiz = Path(tmp_dir) / "workspace"
            raiz.mkdir()
            fora = Path(tmp_dir) / "segredo.jar"
            fora.write_bytes(b"zip")

            with self.assertRaises(ValueError):
                mcp_server._validar_caminho_local(str(fora), raiz_permitida=raiz)

            dentro = raiz / "app.jar"
            dentro.write_bytes(b"zip")
            self.assertEqual(mcp_server._validar_caminho_local(str(dentro), raiz_permitida=raiz), dentro.resolve())
            # Relativo é resolvido contra raiz_permitida (não cwd)
            self.assertEqual(mcp_server._validar_caminho_local("app.jar", raiz_permitida=raiz), dentro.resolve())
            with self.assertRaises(ValueError):
                mcp_server._validar_caminho_local("app\x00.jar", raiz_permitida=raiz)


class TestFerramentasMCP(unittest.TestCase):
    def test_comparar_pacotes_resumo_e_truncamento(self):
        jar_base = criar_jar_temporario({"a.txt": "1", "b.txt": "2", "igual.txt": "ok"})
        jar_alvo = criar_jar_temporario({"a.txt": "1_mod", "b.txt": "2_mod", "c.txt": "novo", "igual.txt": "ok"})

        res = mcp_server.executar_comparar_pacotes(
            caminho_base=str(jar_base),
            caminho_alvo=str(jar_alvo),
            limite=1,
            desativar_auditoria=True,
        )
        self.assertTrue(res["tem_conflitos"])
        self.assertEqual(res["totais"]["modificados"], 2)
        self.assertEqual(res["totais"]["adicionados"], 1)
        self.assertEqual(res["totais"]["inalterados"], 1)
        self.assertTrue(res["truncado"])
        self.assertEqual(len(res["modificados"]), 1)
        self.assertNotIn("inalterados", res)

    def test_obter_diff_arquivo_mcp(self):
        res = mcp_server.executar_obter_diff_arquivo(
            caminho_base=str(SAMPLE_BASE),
            caminho_alvo=str(SAMPLE_ALVO),
            caminho_interno="com/example/dto/UserDTO.class",
            desativar_auditoria=True,
        )
        self.assertEqual(res["status"], "modificado")
        self.assertIn("diff --git", res["diff"])

    def test_gerar_relatorio_html_json_md_e_validacoes(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            raiz = Path(tmp_dir)
            base = criar_jar_temporario({"a.txt": "v1\n"})
            alvo = criar_jar_temporario({"a.txt": "v2\n"})

            # Formato inválido
            with self.assertRaises(ValueError):
                mcp_server.executar_gerar_relatorio(str(base), str(alvo), formato="pdf", caminho_saida=str(raiz / "r.pdf"))

            # Caminho de saída vazio ou '-'
            with self.assertRaises(ValueError):
                mcp_server.executar_gerar_relatorio(str(base), str(alvo), formato="json", caminho_saida="-")

            # Geração HTML, JSON e Markdown
            for fmt, ext in (("html", "html"), ("json", "json"), ("md", "md")):
                saida = raiz / f"relatorio.{ext}"
                res = mcp_server.executar_gerar_relatorio(
                    caminho_base=str(base),
                    caminho_alvo=str(alvo),
                    formato=fmt,
                    caminho_saida=str(saida),
                    incluir_diff=True,
                    desativar_auditoria=True,
                )
                self.assertEqual(res["status"], "sucesso")
                self.assertTrue(saida.exists())

            # JSON válido
            dados_json = json.loads((raiz / "relatorio.json").read_text(encoding="utf-8"))
            self.assertEqual(dados_json["totais"]["modificados"], 1)

    def test_consultar_auditoria_mcp(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            log_path = Path(tmp_dir) / ".auditoria.jsonl"
            gravador = GravadorAuditoriaJSONL(caminho_arquivo=log_path)
            gravador.registrar("comparacao", {"pacote_base": "a.jar", "pacote_alvo": "b.jar"}, sucesso=True)

            historico = mcp_server.executar_consultar_auditoria(
                limite=10,
                caminho_auditoria=str(log_path),
                raiz_permitida=Path(tmp_dir),
            )
            self.assertEqual(len(historico), 1)
            self.assertEqual(historico[0]["operacao"], "comparacao")

    def test_rastrear_commits_e_comparar_com_commits_mcp(self):
        from safepatch.domain.modelos import CommitGitInfo

        mock_commits = {
            "com/example/dto/UserDTO.class": [
                CommitGitInfo("abc1234", "Matheus", "2026-12-20T01:00:00", "feat: ajuste DTO")
            ]
        }
        with patch(
            "safepatch.infrastructure.git.rastreador_git.RastreadorGit.obter_commits_arquivos",
            return_value=mock_commits,
        ):
            res_git = mcp_server.executar_rastrear_commits(
                caminhos=["com/example/dto/UserDTO.class"],
                limite_commits=3,
            )
            self.assertEqual(res_git["limite_commits"], 3)
            self.assertEqual(res_git["commits_por_arquivo"]["com/example/dto/UserDTO.class"][0]["hash"], "abc1234")

            res_comp = mcp_server.executar_comparar_pacotes(
                caminho_base=str(SAMPLE_BASE),
                caminho_alvo=str(SAMPLE_ALVO),
                incluir_commits=True,
                limite_commits=3,
                desativar_auditoria=True,
            )
            self.assertEqual(res_comp["modificados"][0]["commits"][0]["hash"], "abc1234")
            self.assertIn("risco", res_comp)
            self.assertIn("nivel_geral", res_comp["risco"])

    def test_mcp_git_blame_em_diff_relatorio_e_rastrear_commits(self):
        from safepatch.domain.modelos import CommitGitInfo

        blame_commits = {
            "com/example/dto/UserDTO.class": [
                CommitGitInfo(
                    "WORKING",
                    "Local",
                    "2026-12-20T03:00:00-03:00",
                    "Alteração local não commitada (working tree)",
                    origem_diff=True,
                    linhas_no_diff=2,
                )
            ]
        }
        jar1 = SAMPLE_BASE
        jar2 = SAMPLE_ALVO
        with tempfile.TemporaryDirectory() as tmp_dir, patch(
            "safepatch.infrastructure.git.rastreador_git.RastreadorGit.obter_commits_arquivos",
            return_value=blame_commits,
        ) as mock_git:
            saida_json = Path(tmp_dir) / "rel.json"
            res_rel = mcp_server.executar_gerar_relatorio(
                caminho_base=str(jar1),
                caminho_alvo=str(jar2),
                formato="json",
                caminho_saida=str(saida_json),
                incluir_commits=True,
                limite_commits=2,
                desativar_auditoria=True,
                raiz_permitida=None,
            )
            self.assertEqual(res_rel["status"], "sucesso")
            self.assertTrue(saida_json.is_file())
            self.assertIn("WORKING", saida_json.read_text(encoding="utf-8"))

            res_diff = mcp_server.executar_obter_diff_arquivo(
                caminho_base=str(jar1),
                caminho_alvo=str(jar2),
                caminho_interno="com/example/dto/UserDTO.class",
                desativar_auditoria=True,
                incluir_commits=True,
                limite_commits=2,
            )
            self.assertTrue(res_diff["commits"][0]["origem_diff"])
            self.assertEqual(res_diff["commits"][0]["linhas_no_diff"], 2)

            res_rastreio = mcp_server.executar_rastrear_commits(
                caminhos=["com/example/dto/UserDTO.class"],
                caminho_base=str(jar1),
                caminho_alvo=str(jar2),
                limite_commits=2,
                incluir_rastreabilidade_linhas=True,
                url_repo_git="https://gitlab.com/org/proj",
            )
            self.assertEqual(res_rastreio["commits_por_arquivo"]["com/example/dto/UserDTO.class"][0]["hash"], "WORKING")
            self.assertGreaterEqual(mock_git.call_count, 3)

            with self.assertRaises(ValueError):
                mcp_server.executar_rastrear_commits(
                    caminhos=["A.java"],
                    url_repo_git="javascript:alert(1)",
                )

    def test_mcp_confinamento_git_e_validacao_extensao_relatorio(self):
        import shutil
        import subprocess
        from safepatch.domain.excecoes import PacoteInvalidoError

        with tempfile.TemporaryDirectory() as tmp_dir:
            repo = Path(tmp_dir) / "repo"
            sub = repo / "sub"
            sub.mkdir(parents=True)
            base = sub / "v1.jar"
            alvo = sub / "v2.jar"
            import zipfile
            for arq, txt in ((base, "a=1\n"), (alvo, "a=2\n")):
                with zipfile.ZipFile(arq, "w") as zf:
                    zf.writestr("app.properties", txt)

            # Extensão incompatível com formato em gerar_relatorio é rejeitada
            with self.assertRaises(ValueError):
                mcp_server.executar_gerar_relatorio(
                    str(base), str(alvo), formato="html", caminho_saida=str(sub / "pom.xml"), raiz_permitida=sub
                )

            if shutil.which("git"):
                subprocess.run(["git", "-C", str(repo), "init"], check=True, capture_output=True)
                # .git está fora de 'sub' (raiz_permitida): rastrear_commits com caminho_repo_git='.' deve ser bloqueado
                with self.assertRaises(PacoteInvalidoError):
                    mcp_server.executar_rastrear_commits(
                        caminhos=["app.properties"],
                        caminho_repo_git=".",
                        raiz_permitida=sub,
                    )
                # Em comparar_pacotes (inferência automática), raiz Git externa não vaza commits
                res = mcp_server.executar_comparar_pacotes(
                    caminho_base=str(base),
                    caminho_alvo=str(alvo),
                    incluir_commits=True,
                    desativar_auditoria=True,
                    raiz_permitida=sub,
                )
                self.assertNotIn("commits", res["modificados"][0])


class TestInicializacaoServidorMCP(unittest.TestCase):
    def test_erro_amigavel_quando_mcp_nao_instalado(self):
        with patch.object(mcp_server, "TEM_MCP", False), \
             patch("sys.stderr", new_callable=io.StringIO) as mock_err:
            codigo = mcp_server.executar_servidor_mcp()
            self.assertEqual(codigo, 1)
            self.assertIn('pip install "safepatch[mcp]"', mock_err.getvalue())

        with patch.object(mcp_server, "TEM_MCP", False):
            with self.assertRaises(ImportError):
                mcp_server.criar_servidor_mcp()

    def test_registro_tools_e_execucao_com_fastmcp_mockado(self):
        tools_registradas = {}

        class _FakeFastMCP:
            def __init__(self, nome):
                self.nome = nome
                self.run_transport = None

            def tool(self):
                def _decorator(fn):
                    tools_registradas[fn.__name__] = fn
                    return fn
                return _decorator

            def run(self, transport="stdio"):
                self.run_transport = transport

        with patch.object(mcp_server, "TEM_MCP", True), \
             patch.object(mcp_server, "FastMCP", _FakeFastMCP):
            codigo = mcp_server.executar_servidor_mcp()
            self.assertEqual(codigo, 0)
            self.assertEqual(
                set(tools_registradas.keys()),
                {
                    "comparar_pacotes",
                    "obter_diff_arquivo",
                    "gerar_relatorio",
                    "consultar_auditoria",
                    "rastrear_commits",
                },
            )

    def test_mcp_paridade_caminho_origem_inalterados_diff_e_validacao_limites(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            base = root / "v1.jar"
            alvo = root / "src_repo"
            mod_dir = alvo / "modulo-custom" / "com" / "acme"
            mod_dir.mkdir(parents=True)
            (mod_dir / "Novo.java").write_text("package com.acme;\npublic class Novo {}\n", encoding="utf-8")
            (mod_dir / "Igual.java").write_text("package com.acme;\npublic class Igual {}\n", encoding="utf-8")
            (mod_dir / "AlvoMod.java").write_text("package com.acme;\npublic class AlvoMod { int v = 2; }\n", encoding="utf-8")

            (mod_dir / "Igual.java").unlink()

            import zipfile
            with zipfile.ZipFile(base, "w") as zf:
                zf.writestr("com/acme/AlvoMod.class", "BYTECODE_V1")
                zf.writestr("com/acme/Antigo.class", "BYTECODE_ANTIGO")

            with patch(
                "safepatch.infrastructure.descompilador.executor_cfr.DescompiladorCFR.descompilar",
                return_value=["package com.acme;\n", "public class AlvoMod { int v = 1; }\n"],
            ):
                res = mcp_server.executar_comparar_pacotes(
                    caminho_base=str(base),
                    caminho_alvo=str(alvo),
                    incluir_diff=True,
                    desativar_auditoria=True,
                )
            self.assertEqual(res["adicionados"][0]["caminho_origem"], "modulo-custom/com/acme/Novo.java")
            self.assertIn("caminho_origem", res["removidos"][0])
            mod_java = next(m for m in res["modificados"] if m["caminho"] == "com/acme/AlvoMod.class")
            self.assertIn("+public class AlvoMod", mod_java["diff"])

            jar_i1 = criar_jar_temporario({"a.txt": "1", "igual.txt": "ok"})
            jar_i2 = criar_jar_temporario({"a.txt": "2", "igual.txt": "ok"})
            res_inalt = mcp_server.executar_comparar_pacotes(
                caminho_base=str(jar_i1),
                caminho_alvo=str(jar_i2),
                incluir_inalterados=True,
                desativar_auditoria=True,
            )
            self.assertEqual([i["caminho"] for i in res_inalt["inalterados"]], ["igual.txt"])

            # obter_diff_arquivo propaga mapa_origens para RastrearCommitsCasoDeUso
            from safepatch.domain.modelos import CommitGitInfo
            with patch(
                "safepatch.infrastructure.git.rastreador_git.RastreadorGit.obter_commits_arquivos",
                return_value={"com/acme/AlvoMod.class": [CommitGitInfo("111aaaa", "Dev", "2026-12-30", "fix")]},
            ) as mock_git:
                res_diff = mcp_server.executar_obter_diff_arquivo(
                    caminho_base=str(base),
                    caminho_alvo=str(alvo),
                    caminho_interno="com/acme/AlvoMod.class",
                    incluir_commits=True,
                    desativar_auditoria=True,
                )
                self.assertEqual(res_diff["caminho_origem"], "modulo-custom/com/acme/AlvoMod.java")
                self.assertEqual(
                    mock_git.call_args.kwargs["mapa_origens"],
                    {"com/acme/AlvoMod.class": "modulo-custom/com/acme/AlvoMod.java"},
                )

            # Rejeita path traversal, ':', prefixo '-', >500 caminhos e diff >4 MB
            for ruim in ("../segredo.java", "/etc/passwd", "C:file.txt", "-flag.java", "CON.java", "a\n.java"):
                with self.assertRaises(ValueError):
                    mcp_server.executar_rastrear_commits(caminhos=[ruim])
            with self.assertRaises(ValueError):
                mcp_server.executar_rastrear_commits(caminhos=["A.java"], mapa_origens={"A.java": "../fora.java"})
            with self.assertRaises(ValueError):
                mcp_server.executar_rastrear_commits(caminhos=[f"F{i}.java" for i in range(501)])
            with self.assertRaises(ValueError):
                mcp_server.executar_rastrear_commits(
                    caminhos=["A.java"],
                    diffs_por_arquivo={"A.java": "X" * (mcp_server.MAX_BYTES_DIFF_MCP + 10)},
                )


if __name__ == "__main__":
    unittest.main()
