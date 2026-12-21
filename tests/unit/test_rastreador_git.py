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

    def test_monorepo_mapa_origens_e_inferencia_automatica_e_timeout(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            arq_a = repo / "svc-a" / "src" / "main" / "java" / "com" / "a" / "Shared.java"
            arq_b = repo / "svc-b" / "src" / "main" / "java" / "com" / "b" / "Shared.java"
            arq_unico = repo / "svc-a" / "src" / "main" / "java" / "com" / "a" / "Unico.java"
            arq_a.parent.mkdir(parents=True)
            arq_b.parent.mkdir(parents=True)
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
            arq_a.write_text("package com.a;\npublic class Shared { int a = 1; }\n", encoding="utf-8")
            arq_b.write_text("package com.b;\npublic class Shared { int b = 2; }\n", encoding="utf-8")
            arq_unico.write_text("package com.a;\npublic class Unico {}\n", encoding="utf-8")
            _git("add", ".")
            _git("commit", "-m", "feat: commit inicial monorepo")

            # Inferência automática via caminhos_referencia (sem caminho_repo) e desempate por pacote
            rastreador = RastreadorGit()
            res = rastreador.obter_commits_arquivos(
                caminhos=["com/b/Shared.class", "com/outro/Unico.class"],
                caminho_repo=None,
                caminhos_referencia=(arq_b,),
                limite_commits=2,
                mapa_origens={"com/b/Shared.class": "Shared.java"},
            )
            self.assertEqual(res["com/b/Shared.class"][0].mensagem, "feat: commit inicial monorepo")
            self.assertEqual(res["com/outro/Unico.class"][0].mensagem, "feat: commit inicial monorepo")

            # Cobertura de caminho_origem multi-segmento com sufixo e TimeoutExpired
            res_qualificado = rastreador.obter_commits_arquivos(
                caminhos=["com/a/Shared.class"],
                caminho_repo=repo,
                mapa_origens={"com/a/Shared.class": "svc-a/src/main/java/com/a/Shared.java"},
            )
            self.assertEqual(len(res_qualificado["com/a/Shared.class"]), 1)

            from unittest.mock import patch

            with patch("subprocess.run", side_effect=subprocess.TimeoutExpired(cmd="git", timeout=1)):
                self.assertEqual(rastreador.obter_commits_arquivos(["com/a/Shared.class"], caminho_repo=repo), {})

    def test_sem_binario_git_ou_sem_repo_valido_emite_aviso(self):
        from unittest.mock import patch

        avisos = []
        with patch("shutil.which", return_value=None):
            sem_git = RastreadorGit(binario_git=None, notificador=avisos.append)
            self.assertEqual(sem_git.obter_commits_arquivos(["A.java"]), {})
            self.assertTrue(any("Binário 'git' não encontrado" in a for a in avisos))

        with tempfile.TemporaryDirectory() as sem_repo_dir:
            avisos2 = []
            com_git = RastreadorGit(notificador=avisos2.append)
            self.assertEqual(com_git.obter_commits_arquivos(["A.java"], caminho_repo=sem_repo_dir), {})
            self.assertTrue(any("Nenhum repositório Git válido" in a for a in avisos2))

    def test_git_blame_linha_curta_com_this_e_fallback_sem_blame(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            arq = repo / "A.java"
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
            arq.write_text("public class A {\n    int get() { return this.x; }\n}\n", encoding="utf-8")
            _git("add", ".")
            _git("commit", "-m", "feat: retorna x")

            rastreador = RastreadorGit()
            res = rastreador.obter_commits_arquivos(
                caminhos=["A.class"],
                caminho_repo=repo,
                diffs_por_arquivo={"A.class": ["+    int get() { return x; }\n"]},
            )
            self.assertTrue(res["A.class"][0].origem_diff)
            self.assertEqual(rastreador.obter_commits_arquivos([], caminho_repo=repo), {})
            self.assertEqual(rastreador.obter_commits_arquivos(["Inexistente.class"], caminho_repo=repo), {})


if __name__ == "__main__":
    unittest.main()
