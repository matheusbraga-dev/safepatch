"""Testes unitários para o rastreador de commits Git (RastreadorGit)."""

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from safepatch.infrastructure.git.rastreador_git import RastreadorGit, _normalizar_caminho_para_busca


class TestNormalizacaoCaminhoGit(unittest.TestCase):
    def test_normaliza_prefixos_war_boot_e_inner_class(self):
        self.assertEqual(
            _normalizar_caminho_para_busca("BOOT-INF/classes/com/ex/UserDTO$Builder.class"),
            "com/ex/UserDTO.java",
        )
        self.assertEqual(
            _normalizar_caminho_para_busca("WEB-INF/classes/com/ex/Pedido.class"),
            "com/ex/Pedido.java",
        )
        self.assertEqual(_normalizar_caminho_para_busca("application.properties"), "application.properties")


class TestRastreadorGit(unittest.TestCase):
    def test_degradacao_graciosa_sem_binario_ou_sem_repo(self):
        avisos = []
        with patch("shutil.which", return_value=None):
            rastreador = RastreadorGit(notificador=avisos.append)
            res = rastreador.obter_commits_arquivos(["com/ex/A.class"])
            self.assertEqual(res, {})
            self.assertTrue(any("Binário 'git' não encontrado" in a for a in avisos))

        if shutil.which("git"):
            avisos_repo = []
            with tempfile.TemporaryDirectory() as pasta_sem_git:
                rastreador = RastreadorGit(notificador=avisos_repo.append)
                res = rastreador.obter_commits_arquivos(
                    ["com/ex/A.class"],
                    caminho_repo=pasta_sem_git,
                )
                self.assertEqual(res, {})
                self.assertTrue(any("Nenhum repositório Git válido" in a for a in avisos_repo))

    @unittest.skipUnless(shutil.which("git"), "git CLI não disponível no ambiente")
    def test_consulta_commits_reais_com_limite_e_mapeamento_class(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            repo = Path(tmp_dir) / "backend"
            java_dir = repo / "src" / "main" / "java" / "com" / "empresa"
            java_dir.mkdir(parents=True)
            arq_java = java_dir / "UserDTO.java"

            env = os.environ.copy()
            env["GIT_AUTHOR_NAME"] = "Matheus"
            env["GIT_AUTHOR_EMAIL"] = "matheus@example.com"
            env["GIT_COMMITTER_NAME"] = "Matheus"
            env["GIT_COMMITTER_EMAIL"] = "matheus@example.com"

            def _git(*args):
                subprocess.run(["git", "-C", str(repo), *args], env=env, check=True, capture_output=True)

            _git("init")
            for idx in range(1, 4):
                arq_java.write_text(f"package com.empresa;\npublic class UserDTO {{ int v = {idx}; }}\n", encoding="utf-8")
                _git("add", ".")
                _git("commit", "-m", f"feat: alteração {idx} | acentuação UTF-8")

            rastreador = RastreadorGit()
            res = rastreador.obter_commits_arquivos(
                caminhos=[
                    "BOOT-INF/classes/com/empresa/UserDTO.class",
                    "BOOT-INF/classes/com/empresa/UserDTO$Inner.class",
                ],
                caminho_repo=repo,
                limite_commits=2,
            )

            self.assertIn("BOOT-INF/classes/com/empresa/UserDTO.class", res)
            self.assertIn("BOOT-INF/classes/com/empresa/UserDTO$Inner.class", res)
            commits = res["BOOT-INF/classes/com/empresa/UserDTO.class"]
            self.assertEqual(len(commits), 2)
            self.assertEqual(commits[0].autor, "Matheus")
            self.assertIn("alteração 3 | acentuação UTF-8", commits[0].mensagem)
            self.assertIn("alteração 2", commits[1].mensagem)

    def test_identifica_commit_exato_do_diff_e_alteracao_nao_commitada(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            arq_java = repo / "src" / "main" / "java" / "com" / "empresa" / "Api.java"
            arq_java.parent.mkdir(parents=True)
            env = {
                **os.environ,
                "GIT_AUTHOR_NAME": "Matheus",
                "GIT_AUTHOR_EMAIL": "matheus@example.com",
                "GIT_COMMITTER_NAME": "Matheus",
                "GIT_COMMITTER_EMAIL": "matheus@example.com",
            }

            def _git(*args):
                subprocess.run(["git", "-C", str(repo), *args], env=env, check=True, capture_output=True)

            _git("init")
            arq_java.write_text("package com.empresa;\npublic class Api {\n    int a() { return 1; }\n}\n", encoding="utf-8")
            _git("add", ".")
            _git("commit", "-m", "feat: metodo a")

            arq_java.write_text(
                "package com.empresa;\npublic class Api {\n    int a() { return 1; }\n    int b() { return 2; }\n}\n",
                encoding="utf-8",
            )
            _git("add", ".")
            _git("commit", "-m", "feat: metodo b")

            # Alteração local ainda não commitada
            arq_java.write_text(
                "package com.empresa;\npublic class Api {\n    int a() { return 1; }\n    int b() { return 2; }\n    int c() { return 3; }\n}\n",
                encoding="utf-8",
            )

            diff_b = [
                "diff --git a/com/empresa/Api.class b/com/empresa/Api.class\n",
                "+    int b() { return 2; }\n",
            ]
            rastreador = RastreadorGit()
            res_b = rastreador.obter_commits_arquivos(
                caminhos=["com/empresa/Api.class"],
                caminho_repo=repo,
                limite_commits=3,
                diffs_por_arquivo={"com/empresa/Api.class": diff_b},
            )
            commits_b = res_b["com/empresa/Api.class"]
            self.assertTrue(commits_b[0].origem_diff)
            self.assertEqual(commits_b[0].mensagem, "feat: metodo b")
            self.assertEqual(commits_b[0].linhas_no_diff, 1)

            diff_c = [
                "diff --git a/com/empresa/Api.class b/com/empresa/Api.class\n",
                "+    int c() { return 3; }\n",
            ]
            res_c = rastreador.obter_commits_arquivos(
                caminhos=["com/empresa/Api.class"],
                caminho_repo=repo,
                limite_commits=3,
                diffs_por_arquivo={"com/empresa/Api.class": diff_c},
            )
            commits_c = res_c["com/empresa/Api.class"]
            self.assertTrue(commits_c[0].origem_diff)
            self.assertEqual(commits_c[0].hash_curto, "WORKING")
            self.assertIn("Alteração local não commitada", commits_c[0].mensagem)


if __name__ == "__main__":
    unittest.main()
