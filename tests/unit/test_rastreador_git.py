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

    @unittest.skipUnless(shutil.which("git"), "git CLI não disponível no ambiente")
    def test_rastreabilidade_por_linha_adicionado_modificado_removido_renomeado_e_mr(self):
        from safepatch.infrastructure.git.rastreador_git import _normalizar_url_remota

        # Normalização de remote remove credenciais/tokens
        self.assertEqual(
            _normalizar_url_remota("https://oauth2:SEGREDO@gitlab.empresa.com/grupo/app.git"),
            ("https://gitlab.empresa.com/grupo/app", "gitlab"),
        )
        self.assertEqual(
            _normalizar_url_remota("git@github.com:org/repo.git"),
            ("https://github.com/org/repo", "github"),
        )
        self.assertIsNone(_normalizar_url_remota("javascript:alert(1)"))

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            env_alice = {
                **os.environ,
                "GIT_AUTHOR_NAME": "Alice",
                "GIT_AUTHOR_EMAIL": "alice@example.com",
                "GIT_COMMITTER_NAME": "Alice",
                "GIT_COMMITTER_EMAIL": "alice@example.com",
            }
            env_bob = {
                **os.environ,
                "GIT_AUTHOR_NAME": "Bob",
                "GIT_AUTHOR_EMAIL": "bob@example.com",
                "GIT_COMMITTER_NAME": "Bob",
                "GIT_COMMITTER_EMAIL": "bob@example.com",
            }

            def _git(env_use, *args):
                return subprocess.run(
                    ["git", "-C", str(repo), *args],
                    env=env_use,
                    check=True,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                )

            _git(env_alice, "init", "-b", "main")
            _git(env_alice, "remote", "add", "origin", "https://oauth2:TOKEN_SECRETO@gitlab.com/org/proj.git")

            arq = repo / "src" / "ServiceOld.java"
            arq.parent.mkdir(parents=True)
            arq.write_text(
                "public class Service {\n"
                "    int legado() { return 10; }\n"
                "    int manter() { return 20; }\n"
                "    int removerDepois() { return 30; }\n"
                "}\n",
                encoding="utf-8",
            )
            _git(env_alice, "add", ".")
            _git(env_alice, "commit", "-m", "feat: cria Service inicial (!10)")

            arq_exc = repo / "src" / "Obsoleto.java"
            arq_exc.write_text("public class Obsoleto {\n    int oldVal = 1;\n}\n", encoding="utf-8")
            _git(env_alice, "add", ".")
            _git(env_alice, "commit", "-m", "feat: adiciona Obsoleto (!11)")

            # Branch de feature com commit sem MR na mensagem, depois mergeado com --no-ff citando MR !25
            _git(env_bob, "checkout", "-b", "feat/refatoracao")
            arq_novo = repo / "src" / "Service.java"
            _git(env_bob, "mv", "src/ServiceOld.java", "src/Service.java")
            arq_novo.write_text(
                "public class Service {\n"
                "    int legado() { return 99; }\n"
                "    int manter() { return 20; }\n"
                "    int adicionado() { return 40; }\n"
                "}\n",
                encoding="utf-8",
            )
            _git(env_bob, "rm", "src/Obsoleto.java")
            _git(env_bob, "add", ".")
            _git(env_bob, "commit", "-m", "refactor: altera legado, remove antigo e exclui Obsoleto")
            _git(env_alice, "checkout", "main")
            _git(
                env_alice,
                "merge",
                "--no-ff",
                "feat/refatoracao",
                "-m",
                "Merge branch 'feat/refatoracao' into 'main'\n\nSee merge request org/proj!25",
            )

            diff_mod = [
                "diff --git a/src/Service.java b/src/Service.java\n",
                "--- a/src/Service.java\n",
                "+++ b/src/Service.java\n",
                "@@ -1,5 +1,5 @@\n",
                " public class Service {\n",
                "-    int legado() { return 10; }\n",
                "+    int legado() { return 99; }\n",
                "     int manter() { return 20; }\n",
                "-    int removerDepois() { return 30; }\n",
                "+    int adicionado() { return 40; }\n",
                " }\n",
            ]
            diff_del_file = [
                "diff --git a/src/Obsoleto.java b/src/Obsoleto.java\n",
                "deleted file mode 100644\n",
                "--- a/src/Obsoleto.java\n",
                "+++ /dev/null\n",
                "@@ -1,3 +0,0 @@\n",
                "-public class Obsoleto {\n",
                "-    int oldVal = 1;\n",
                "-}\n",
            ]

            rastr_saida = {}
            rastreador = RastreadorGit()
            commits_res = rastreador.obter_commits_arquivos(
                caminhos=["src/Service.java", "src/Obsoleto.java"],
                caminho_repo=repo,
                limite_commits=5,
                diffs_por_arquivo={
                    "src/Service.java": diff_mod,
                    "src/Obsoleto.java": diff_del_file,
                },
                rastreabilidade_saida=rastr_saida,
                incluir_linhas=True,
            )

            self.assertIn("src/Service.java", rastr_saida)
            self.assertIn("src/Obsoleto.java", rastr_saida)
            self.assertIn("src/Obsoleto.java", commits_res)

            rastr_svc = rastr_saida["src/Service.java"]
            linha_del_legado = next(
                linha for linha in rastr_svc.linhas if linha.conteudo.startswith("-    int legado()")
            )
            self.assertEqual(linha_del_legado.operacao, "modificado")
            self.assertEqual(linha_del_legado.commit_principal.autor, "Bob")
            self.assertEqual(linha_del_legado.commit_origem_anterior.autor, "Alice")
            self.assertEqual(linha_del_legado.commit_origem_anterior.mr_id, "!10")
            # MR !25 descoberto via --ancestry-path no merge commit
            self.assertEqual(linha_del_legado.commit_principal.mr_id, "!25")
            self.assertEqual(
                linha_del_legado.commit_principal.url_mr,
                "https://gitlab.com/org/proj/-/merge_requests/25",
            )
            self.assertNotIn("TOKEN_SECRETO", linha_del_legado.commit_principal.url_commit or "")

            linha_add_legado = next(
                linha for linha in rastr_svc.linhas if linha.conteudo.startswith("+    int legado()")
            )
            self.assertEqual(linha_add_legado.operacao, "modificado")
            self.assertEqual(linha_add_legado.commit_principal.autor, "Bob")
            self.assertEqual(linha_add_legado.commit_origem_anterior.autor, "Alice")

            rastr_obs = rastr_saida["src/Obsoleto.java"]
            linha_obs_val = next(linha for linha in rastr_obs.linhas if "oldVal" in linha.conteudo)
            self.assertEqual(linha_obs_val.operacao, "removido")
            self.assertEqual(linha_obs_val.commit_principal.autor, "Bob")
            self.assertEqual(linha_obs_val.commit_origem_anterior.autor, "Alice")
            self.assertEqual(linha_obs_val.commit_origem_anterior.mr_id, "!11")

    @unittest.skipUnless(shutil.which("git"), "git CLI não disponível no ambiente")
    def test_seguranca_pickaxe_e_rejeicao_nul(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            env = {
                **os.environ,
                "GIT_AUTHOR_NAME": "Dev",
                "GIT_AUTHOR_EMAIL": "dev@example.com",
                "GIT_COMMITTER_NAME": "Dev",
                "GIT_COMMITTER_EMAIL": "dev@example.com",
            }

            def _git(*args):
                subprocess.run(["git", "-C", str(repo), *args], env=env, check=True, capture_output=True)

            _git("init")
            arq = repo / "A.txt"
            arq.write_text("--exec=touch_evil\n", encoding="utf-8")
            _git("add", ".")
            _git("commit", "-m", "add")

            rastreador = RastreadorGit()
            self.assertIsNone(rastreador._executar_git(repo, ["status", "bad\x00arg"]))
            # Linha começando com '-' não pode ser interpretada como flag
            self.assertIsNone(rastreador._buscar_remocao_pickaxe(repo, "A.txt", "--exec=touch_evil"))


    def test_fsmonitor_desabilitado_e_confinamento_raiz_git(self):
        from unittest.mock import patch
        from safepatch.domain.excecoes import PacoteInvalidoError

        rastreador = RastreadorGit()
        cmds = []

        def _run_fake(cmd, **_kwargs):
            cmds.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            with patch("safepatch.infrastructure.git.rastreador_git.shutil.which", return_value="git"), \
                 patch("safepatch.infrastructure.git.rastreador_git.subprocess.run", side_effect=_run_fake):
                rastreador._executar_git(repo, ["status"])

            self.assertEqual(len(cmds), 1)
            self.assertIn("-c", cmds[0])
            self.assertIn("core.fsmonitor=false", cmds[0])
            self.assertIn("--literal-pathspecs", cmds[0])
            self.assertIn("core.quotePath=false", cmds[0])
            self.assertIn("core.pager=", cmds[0])

            with tempfile.TemporaryDirectory() as fora:
                fora_path = Path(fora)
                # Explicit repo fora de raiz_confinada é rejeitado
                with self.assertRaises(PacoteInvalidoError):
                    rastreador.obter_commits_arquivos(
                        caminhos=["A.java"],
                        caminho_repo=fora_path,
                        raiz_confinada=repo,
                    )

                # toplevel fora da raiz confinada: rejeitado se explícito; ignorado com segurança se inferido
                sub = repo / "sub"
                sub.mkdir()
                with patch("safepatch.infrastructure.git.rastreador_git.shutil.which", return_value="git"), \
                     patch.object(rastreador, "_executar_git", return_value=str(fora_path.resolve())):
                    self.assertIsNone(rastreador._resolver_raiz_git(None, [sub], raiz_confinada=repo))
                    with self.assertRaises(PacoteInvalidoError):
                        rastreador._resolver_raiz_git(sub, [sub], raiz_confinada=repo)

                # Se --git-common-dir (ex: arquivo .git gitdir:) escapar da raiz confinada, também bloqueia
                def _git_dir_escape(_dir, args):
                    if "--show-toplevel" in args:
                        return str(sub.resolve())
                    if "--git-common-dir" in args:
                        return str(fora_path.resolve())
                    return None

                with patch("safepatch.infrastructure.git.rastreador_git.shutil.which", return_value="git"), \
                     patch.object(rastreador, "_executar_git", side_effect=_git_dir_escape):
                    with self.assertRaises(PacoteInvalidoError):
                        rastreador._resolver_raiz_git(sub, [sub], raiz_confinada=repo)

    def test_resolver_arquivo_rejeita_traversal_e_alternates_escapando_raiz(self):
        from safepatch.domain.excecoes import PacoteInvalidoError

        rastreador = RastreadorGit()
        # Não aplica lstrip('/') nem aceita traversal '..' em caminho_origem
        self.assertIsNone(
            rastreador._resolver_arquivo_no_repo("X.class", ["etc/passwd", "src/X.java"], caminho_origem="/etc/passwd")
        )
        self.assertIsNone(
            rastreador._resolver_arquivo_no_repo("X.class", ["etc/passwd"], caminho_origem="../etc/passwd")
        )
        self.assertIsNone(
            rastreador._resolver_arquivo_no_repo("X.class", ["a:b"], caminho_origem="C:ads")
        )

        # objects/info/alternates apontando para fora da raiz confinada deve ser bloqueado
        with tempfile.TemporaryDirectory() as tmp_root, tempfile.TemporaryDirectory() as tmp_out:
            root_p = Path(tmp_root).resolve()
            out_p = Path(tmp_out).resolve()
            repo = root_p / "repo"
            git_dir = repo / ".git"
            alt_dir = git_dir / "objects" / "info"
            alt_dir.mkdir(parents=True)
            (alt_dir / "alternates").write_text(str(out_p) + "\n", encoding="utf-8")

            def _fake_git_alt(_dir, args):
                if "--show-toplevel" in args:
                    return str(repo)
                if "--git-common-dir" in args or "--git-dir" in args:
                    return str(git_dir)
                return None

            with patch("safepatch.infrastructure.git.rastreador_git.shutil.which", return_value="git"), \
                 patch.object(rastreador, "_executar_git", side_effect=_fake_git_alt):
                self.assertIsNone(rastreador._resolver_raiz_git(None, [repo], raiz_confinada=root_p))
                with self.assertRaises(PacoteInvalidoError):
                    rastreador._resolver_raiz_git(repo, [repo], raiz_confinada=root_p)

        # _arquivo_repo_confinado bloqueia symlink no working tree
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            with patch.object(Path, "is_symlink", return_value=True):
                self.assertFalse(rastreador._arquivo_repo_confinado(base, "src/App.java", base))


if __name__ == "__main__":
    unittest.main()
