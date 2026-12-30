"""Testes de integração para a camada de aplicação (CompararPacotesCasoDeUso)."""

import tempfile
import unittest
from pathlib import Path
from tests.helpers import SAMPLE_ALVO, SAMPLE_BASE, SRC_PATH

from safepatch.application.casos_de_uso import CompararPacotesCasoDeUso, ListarLocalCasoDeUso
from safepatch.application.dtos import ParametrosComparacao


class TestCompararPacotesCasoDeUso(unittest.TestCase):
    def test_execucao_completa_com_pacotes_reais(self):
        mensagens = []
        caso_de_uso = CompararPacotesCasoDeUso(notificador=mensagens.append)

        with tempfile.TemporaryDirectory() as tmp_dir:
            caminho_json = Path(tmp_dir) / "relatorio.json"
            caminho_md = Path(tmp_dir) / "relatorio.md"
            caminho_html = Path(tmp_dir) / "relatorio.html"

            parametros = ParametrosComparacao(
                caminho_base=SAMPLE_BASE,
                caminho_alvo=SAMPLE_ALVO,
                padroes_ignorar=("*.md",),
                incluir_diff=True,
                caminho_json=caminho_json,
                caminho_md=caminho_md,
                caminho_html=caminho_html,
            )

            relatorio = caso_de_uso.executar(parametros)

            self.assertEqual(relatorio.total_modificados, 1)
            self.assertEqual(relatorio.total_adicionados, 0)
            self.assertEqual(relatorio.total_removidos, 0)
            self.assertEqual(relatorio.total_inalterados, 7)

            # Verifica se os arquivos foram exportados
            self.assertTrue(caminho_json.exists())
            self.assertTrue(caminho_md.exists())
            self.assertTrue(caminho_html.exists())

            # Verifica mensagens de notificação
            self.assertTrue(any("Lendo pacote base" in m for m in mensagens))
            self.assertTrue(any("Lendo pacote alvo" in m for m in mensagens))
            self.assertTrue(any("exportado para" in m for m in mensagens))

    def test_execucao_jar_contra_workspace_fonte_java(self):
        caso_de_uso = CompararPacotesCasoDeUso()

        with tempfile.TemporaryDirectory() as tmp_dir:
            dir_workspace = Path(tmp_dir) / "meu_projeto"
            dir_java = dir_workspace / "src" / "main" / "java" / "com" / "example" / "dto"
            dir_java.mkdir(parents=True)

            # UserDTO modificado
            (dir_java / "UserDTO.java").write_text(
                "package com.example.dto;\n\n"
                "public class UserDTO {\n"
                "    private Long id;\n"
                "    public String campoCustom() { return \"custom\"; }\n"
                "}\n",
                encoding="utf-8",
            )

            # Nova classe adicionada no workspace
            (dir_java / "NovoDTO.java").write_text(
                "package com.example.dto;\n\n"
                "public class NovoDTO {}\n",
                encoding="utf-8",
            )

            parametros = ParametrosComparacao(
                caminho_base=SAMPLE_BASE,
                caminho_alvo=dir_workspace,
                padroes_filtro=("*DTO*",),
                incluir_diff=True,
            )

            relatorio = caso_de_uso.executar(parametros)

            # UserDTO.class deve ser modificado
            self.assertEqual(relatorio.total_modificados, 1)
            self.assertEqual(relatorio.modificados[0].caminho, "com/example/dto/UserDTO.class")

            # NovoDTO.class deve ser adicionado
            self.assertEqual(relatorio.total_adicionados, 1)
            self.assertEqual(relatorio.adicionados[0].caminho, "com/example/dto/NovoDTO.class")

    def test_execucao_com_pacote_remoto_ssh(self):
        from unittest.mock import MagicMock
        from safepatch.infrastructure.remoto.resolvedor_ssh import ResolvedorCaminhoRemoto

        transporte_mock = MagicMock()
        def simular_download(destino, caminho_destino_local, notificador_progresso=None):
            caminho_destino_local.write_bytes(SAMPLE_BASE.read_bytes())
            return caminho_destino_local

        transporte_mock.baixar_arquivo.side_effect = simular_download

        resolvedor = ResolvedorCaminhoRemoto(transporte=transporte_mock)
        caso_de_uso = CompararPacotesCasoDeUso(resolvedor_remoto=resolvedor)

        with tempfile.TemporaryDirectory() as dir_backup:
            parametros = ParametrosComparacao(
                caminho_base="deploy@servidor.cliente.com:/opt/producao/app.jar",
                caminho_alvo=SAMPLE_ALVO,
                dir_copia_local=dir_backup,
            )

            relatorio = caso_de_uso.executar(parametros)

            self.assertEqual(relatorio.total_modificados, 1)
            self.assertEqual(relatorio.total_inalterados, 7)

            # Valida que o transporte remoto foi chamado com a URI correta
            transporte_mock.baixar_arquivo.assert_called_once()
            destino_chamado = transporte_mock.baixar_arquivo.call_args[1]["destino"]
            self.assertEqual(destino_chamado.host, "servidor.cliente.com")
            self.assertEqual(destino_chamado.usuario, "deploy")
            self.assertEqual(destino_chamado.caminho_remoto, "/opt/producao/app.jar")

            # Valida cópia de backup do original (Passo 6)
            copia_backup = Path(dir_backup) / "app.jar"
            self.assertTrue(copia_backup.exists())
            self.assertEqual(copia_backup.stat().st_size, SAMPLE_BASE.stat().st_size)

    def test_obter_diff_arquivo_variacoes_status(self):
        from tests.helpers import criar_jar_temporario
        import os

        jar_base = criar_jar_temporario({
            "mesmo.txt": "conteudo igual\n",
            "apenas_base.txt": "linha antiga\n",
        })
        jar_alvo = criar_jar_temporario({
            "mesmo.txt": "conteudo igual\n",
            "apenas_alvo.txt": "linha nova\n",
        })
        self.addCleanup(lambda: os.path.exists(jar_base) and os.remove(jar_base))
        self.addCleanup(lambda: os.path.exists(jar_alvo) and os.remove(jar_alvo))

        caso_de_uso = CompararPacotesCasoDeUso()

        # Inalterado
        res_inalterado = caso_de_uso.obter_diff_arquivo(jar_base, jar_alvo, "mesmo.txt")
        self.assertEqual(res_inalterado["status"], "inalterado")

        # Adicionado
        res_add = caso_de_uso.obter_diff_arquivo(jar_base, jar_alvo, "apenas_alvo.txt")
        self.assertEqual(res_add["status"], "adicionado")
        self.assertIn("+linha nova", res_add["diff"])

        # Removido
        res_rem = caso_de_uso.obter_diff_arquivo(jar_base, jar_alvo, "apenas_base.txt")
        self.assertEqual(res_rem["status"], "removido")
        self.assertIn("-linha antiga", res_rem["diff"])

    def test_obter_diff_arquivo_busca_tolerante_e_inexistente(self):
        from safepatch.domain.excecoes import ArquivoNaoEncontradoError

        caso_de_uso = CompararPacotesCasoDeUso()

        # Busca tolerante (pelo sufixo do caminho da classe)
        res_tolerante = caso_de_uso.obter_diff_arquivo(
            SAMPLE_BASE, SAMPLE_ALVO, "UserDTO.class"
        )
        self.assertEqual(res_tolerante["caminho"], "com/example/dto/UserDTO.class")
        self.assertEqual(res_tolerante["status"], "modificado")

        # Arquivo inexistente em ambos
        with self.assertRaises(ArquivoNaoEncontradoError):
            caso_de_uso.obter_diff_arquivo(SAMPLE_BASE, SAMPLE_ALVO, "nao_existe.txt")

    def test_executar_com_erro_registra_auditoria_falha(self):
        from unittest.mock import MagicMock
        from safepatch.domain.excecoes import PacoteInvalidoError

        auditor_mock = MagicMock()
        caso_de_uso = CompararPacotesCasoDeUso(auditor=auditor_mock)

        parametros = ParametrosComparacao(
            caminho_base="inexistente_123.jar",
            caminho_alvo=SAMPLE_ALVO,
        )

        with self.assertRaises(PacoteInvalidoError):
            caso_de_uso.executar(parametros)

        auditor_mock.registrar.assert_called_once()
        args = auditor_mock.registrar.call_args[1]
        self.assertEqual(args["operacao"], "comparacao")
        self.assertFalse(args["sucesso"])
        self.assertIsNotNone(args.get("erro"))

    def test_execucao_remota_com_incluir_diff_precomputa_para_console(self):
        import io
        from unittest.mock import MagicMock
        from safepatch.infrastructure.remoto.resolvedor_ssh import ResolvedorCaminhoRemoto
        from safepatch.presentation.console import RenderizadorConsole

        transporte_mock = MagicMock()

        def simular_download(destino, caminho_destino_local, notificador_progresso=None):
            caminho_destino_local.write_bytes(SAMPLE_BASE.read_bytes())
            return caminho_destino_local

        transporte_mock.baixar_arquivo.side_effect = simular_download
        resolvedor = ResolvedorCaminhoRemoto(transporte=transporte_mock)
        caso_de_uso = CompararPacotesCasoDeUso(resolvedor_remoto=resolvedor, desativar_auditoria=True)

        parametros = ParametrosComparacao(
            caminho_base="deploy@servidor.com:/opt/app-base.jar",
            caminho_alvo=SAMPLE_ALVO,
            incluir_diff=True,
        )
        relatorio = caso_de_uso.executar(parametros)
        self.assertTrue(len(relatorio.diffs_precomputados) > 0)

        saida = io.StringIO()
        renderizador = RenderizadorConsole(
            usar_cores=False,
            mostrar_diff=True,
            caminho_base="ssh://deploy@servidor.com/opt/app-base.jar",
            caminho_alvo=SAMPLE_ALVO,
            saida=saida,
        )
        renderizador.renderizar(relatorio)
        self.assertIn("diff --git", saida.getvalue())

    def test_execucao_com_commits_preenche_antes_da_exportacao_json(self):
        import json
        import tempfile
        from unittest.mock import MagicMock
        from safepatch.domain.modelos import CommitGitInfo

        rastreador_mock = MagicMock()
        rastreador_mock.obter_commits_arquivos.return_value = {
            "com/example/dto/UserDTO.class": [
                CommitGitInfo("deadbee", "Matheus", "2026-12-20T01:00:00", "feat: commit no json")
            ]
        }
        caso_de_uso = CompararPacotesCasoDeUso(rastreador_git=rastreador_mock, desativar_auditoria=True)

        with tempfile.TemporaryDirectory() as tmp_dir:
            saida_json = Path(tmp_dir) / "relatorio.json"
            relatorio = caso_de_uso.executar(
                ParametrosComparacao(
                    caminho_base=SAMPLE_BASE,
                    caminho_alvo=SAMPLE_ALVO,
                    caminho_json=saida_json,
                    incluir_commits=True,
                    limite_commits=4,
                    caminho_repo_git=tmp_dir,
                )
            )
            self.assertIn("com/example/dto/UserDTO.class", relatorio.commits_por_arquivo)
            dados = json.loads(saida_json.read_text(encoding="utf-8"))
            self.assertEqual(dados["modificados"][0]["commits"][0]["hash"], "deadbee")

    def test_fluxo_completo_rastreabilidade_por_linha_html_json_md_e_precedencia(self):
        import json
        import os
        import shutil
        import subprocess
        import tempfile
        from tests.helpers import criar_jar_temporario

        if not shutil.which("git"):
            self.skipTest("git CLI não disponível")

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo = tmp_path / "repo"
            repo.mkdir()
            env = {
                **os.environ,
                "GIT_AUTHOR_NAME": "Alice",
                "GIT_AUTHOR_EMAIL": "alice@example.com",
                "GIT_COMMITTER_NAME": "Alice",
                "GIT_COMMITTER_EMAIL": "alice@example.com",
            }

            def _git(*args):
                subprocess.run(["git", "-C", str(repo), *args], env=env, check=True, capture_output=True)

            _git("init", "-b", "main")
            _git("remote", "add", "origin", "https://github.com/org/safepatch-demo.git")

            arq_java = repo / "src" / "main" / "java" / "com" / "ex" / "Demo.java"
            arq_java.parent.mkdir(parents=True)
            arq_java.write_text(
                "package com.ex;\npublic class Demo {\n    int antigo = 1;\n    int fica = 2;\n}\n",
                encoding="utf-8",
            )
            _git("add", ".")
            _git("commit", "-m", "feat: cria Demo (#1)")

            base_jar = criar_jar_temporario({
                "com/ex/Demo.java": arq_java.read_text(encoding="utf-8"),
            })

            arq_java.write_text(
                "package com.ex;\npublic class Demo {\n    int fica = 2;\n    int novo = 3;\n}\n",
                encoding="utf-8",
            )
            _git("add", ".")
            _git("commit", "-m", "refactor: remove antigo e adiciona novo (#2)")

            alvo_jar = criar_jar_temporario({
                "com/ex/Demo.java": arq_java.read_text(encoding="utf-8"),
            })

            saida_html = tmp_path / "rel.html"
            saida_json = tmp_path / "rel.json"
            saida_md = tmp_path / "rel.md"

            caso = CompararPacotesCasoDeUso(desativar_auditoria=True)
            rel = caso.executar(
                ParametrosComparacao(
                    caminho_base=base_jar,
                    caminho_alvo=alvo_jar,
                    incluir_diff=True,
                    incluir_commits=True,
                    caminho_repo_git=repo,
                    caminho_html=saida_html,
                    caminho_json=saida_json,
                    caminho_md=saida_md,
                )
            )
            self.assertIn("com/ex/Demo.java", rel.rastreabilidade_por_arquivo)
            html_txt = saida_html.read_text(encoding="utf-8")
            self.assertIn("diff-blame-grid", html_txt)
            self.assertIn("#1", html_txt)
            self.assertIn("#2", html_txt)

            json_dados = json.loads(saida_json.read_text(encoding="utf-8"))
            self.assertIn("rastreabilidade", json_dados["modificados"][0])

            # Markdown sem --commits-por-linha não inclui tabela detalhada
            self.assertNotIn("#### Rastreabilidade por Trecho", saida_md.read_text(encoding="utf-8"))

            # Com commits_por_linha=True e sem incluir_commits explícito, ativa Git e exibe no Markdown
            saida_md_optin = tmp_path / "rel_optin.md"
            caso.executar(
                ParametrosComparacao(
                    caminho_base=base_jar,
                    caminho_alvo=alvo_jar,
                    incluir_diff=True,
                    commits_por_linha=True,
                    caminho_repo_git=repo,
                    caminho_md=saida_md_optin,
                )
            )
            self.assertIn("#### Rastreabilidade por Trecho", saida_md_optin.read_text(encoding="utf-8"))

            # desativar_commits_por_linha=True desabilita HTML e JSON mesmo com commits_por_linha=True
            saida_html_off = tmp_path / "rel_off.html"
            saida_json_off = tmp_path / "rel_off.json"
            caso.executar(
                ParametrosComparacao(
                    caminho_base=base_jar,
                    caminho_alvo=alvo_jar,
                    incluir_diff=True,
                    incluir_commits=True,
                    commits_por_linha=True,
                    desativar_commits_por_linha=True,
                    caminho_repo_git=repo,
                    caminho_html=saida_html_off,
                    caminho_json=saida_json_off,
                )
            )
            self.assertNotIn('<div class="diff-blame-grid">', saida_html_off.read_text(encoding="utf-8"))
            self.assertNotIn('class="blame-pill', saida_html_off.read_text(encoding="utf-8"))
            self.assertNotIn("rastreabilidade", json.loads(saida_json_off.read_text(encoding="utf-8"))["modificados"][0])

    def test_fluxo_analise_risco_breaking_change_java_e_desativacao(self):
        import json
        import tempfile
        from tests.helpers import criar_jar_temporario
        from safepatch.domain.excecoes import PacoteInvalidoError

        base_jar = criar_jar_temporario({
            "com/ex/Api.java": "package com.ex;\npublic class Api {\n    public void antigo() {}\n}\n",
        })
        alvo_jar = criar_jar_temporario({
            "com/ex/Api.java": "package com.ex;\npublic class Api {\n    public void novo() {}\n}\n",
        })

        caso = CompararPacotesCasoDeUso(desativar_auditoria=True)
        with tempfile.TemporaryDirectory() as tmp_dir:
            saida_json = Path(tmp_dir) / "risco.json"
            rel = caso.executar(
                ParametrosComparacao(
                    caminho_base=base_jar,
                    caminho_alvo=alvo_jar,
                    analisar_risco=True,
                    caminho_json=saida_json,
                )
            )
            self.assertIsNotNone(rel.risco)
            self.assertEqual(rel.risco.nivel_geral, "critico")
            self.assertTrue(rel.risco.analise_profunda_executada)
            dados = json.loads(saida_json.read_text(encoding="utf-8"))
            self.assertEqual(dados["risco"]["nivel_geral"], "critico")

            rel_sem = caso.executar(
                ParametrosComparacao(
                    caminho_base=base_jar,
                    caminho_alvo=alvo_jar,
                    desativar_risco=True,
                )
            )
            self.assertIsNone(rel_sem.risco)

            with self.assertRaises(PacoteInvalidoError):
                caso.executar(
                    ParametrosComparacao(
                        caminho_base=base_jar,
                        caminho_alvo=alvo_jar,
                        desativar_risco=True,
                        nivel_falha_risco="alto",
                    )
                )

    def test_listar_local_e_rotulos_exibicao_mascarados(self):
        import tempfile
        from safepatch.domain.excecoes import PacoteInvalidoError
        from tests.helpers import criar_jar_temporario

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            sub = tmp_path / "pasta_java"
            sub.mkdir()
            (sub / "Demo.java").write_text("public class Demo {}\n", encoding="utf-8")

            caso_local = ListarLocalCasoDeUso(raiz_confinada=tmp_path)
            res = caso_local.executar(sub)
            self.assertEqual(res["caminho_atual"], str(sub.resolve()))
            self.assertEqual(res["itens"][0]["nome"], "Demo.java")
            self.assertTrue(res["itens"][0]["eh_pacote"])

            with self.assertRaises(PacoteInvalidoError):
                caso_local.executar(tmp_path.parent)

            # Arquivo passado diretamente cai no diretório pai; symlink externo é ocultado quando confinado
            res_arq = caso_local.executar(sub / "Demo.java")
            self.assertEqual(res_arq["caminho_atual"], str(sub.resolve()))
            (sub / ".oculto.txt").write_text("hidden", encoding="utf-8")
            self.assertFalse(any(i["nome"] == ".oculto.txt" for i in caso_local.executar(sub)["itens"]))
            self.assertTrue(
                any(i["nome"] == ".oculto.txt" for i in caso_local.executar(sub, incluir_ocultos=True)["itens"])
            )
            with tempfile.TemporaryDirectory() as tmp_externo:
                alvo_ext = Path(tmp_externo) / "secreto.txt"
                alvo_ext.write_text("fora", encoding="utf-8")
                link_escape = sub / "escape.txt"
                try:
                    link_escape.symlink_to(alvo_ext)
                except OSError:
                    pass
                else:
                    itens_conf = caso_local.executar(sub)["itens"]
                    self.assertFalse(any(i["nome"] == "escape.txt" for i in itens_conf))

            from safepatch.domain.excecoes import ArquivoNaoEncontradoError
            with self.assertRaises(ArquivoNaoEncontradoError):
                caso_local.executar(tmp_path / "inexistente")

            jar1 = criar_jar_temporario({"com/ex/A.txt": "1"})
            jar2 = criar_jar_temporario({"com/ex/A.txt": "2"})
            try:
                rel = CompararPacotesCasoDeUso(desativar_auditoria=True).executar(
                    ParametrosComparacao(
                        caminho_base=jar1,
                        caminho_alvo=jar2,
                        nome_exibicao_base="ssh://user:segredo@prod:22/opt/v1.jar",
                        nome_exibicao_alvo="ssh://user:segredo@prod:22/opt/v2.jar",
                    )
                )
                self.assertEqual(rel.pacote_base, "ssh://user:***@prod:22/opt/v1.jar")
                self.assertEqual(rel.pacote_alvo, "ssh://user:***@prod:22/opt/v2.jar")
            finally:
                for p in (jar1, jar2):
                    p_obj = Path(p)
                    if p_obj.exists():
                        p_obj.unlink()

    def test_obter_diff_arquivo_fat_jar_vs_fonte_java_e_equivalencia(self):
        from unittest.mock import MagicMock
        from tests.helpers import criar_jar_temporario

        jar_fat = criar_jar_temporario({
            "BOOT-INF/classes/com/ex/FatDemo.class": b"bytecode-placeholder",
        })
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            arq_java = ws / "src" / "main" / "java" / "com" / "ex" / "FatDemo.java"
            arq_java.parent.mkdir(parents=True)
            arq_java.write_text("package com.ex;\npublic class FatDemo { int x = 2; }\n", encoding="utf-8")

            motor_mock = MagicMock()
            motor_mock.obter_linhas.side_effect = [
                ["package com.ex;\n", "public class FatDemo { int x = 1; }\n"],
                ["package com.ex;\n", "public class FatDemo { int x = 2; }\n"],
            ]
            motor_mock.diff_modificado.return_value = ["-    int x = 1;\n", "+    int x = 2;\n"]

            try:
                caso = CompararPacotesCasoDeUso(motor_diff=motor_mock, desativar_auditoria=True)
                res_mod = caso.obter_diff_arquivo(jar_fat, ws, "BOOT-INF/classes/com/ex/FatDemo.class")
                self.assertEqual(res_mod["status"], "modificado")
                self.assertEqual(res_mod["caminho"], "com/ex/FatDemo.class")

                # Equivalência lógica semântica (@Override / comentário) retorna 'inalterado'
                motor_eq = MagicMock()
                motor_eq.obter_linhas.side_effect = [
                    ["package com.ex;\n", "public class FatDemo {\n", "    public String ok() { return \"1\"; }\n", "}\n"],
                    ["package com.ex;\n", "// comentario\n", "public class FatDemo {\n", "    @Override\n", "    public String ok() { return \"1\"; }\n", "}\n"],
                ]
                caso_eq = CompararPacotesCasoDeUso(motor_diff=motor_eq, desativar_auditoria=True)
                res_eq = caso_eq.obter_diff_arquivo(jar_fat, ws, "com/ex/FatDemo.class")
                self.assertEqual(res_eq["status"], "inalterado")
            finally:
                Path(jar_fat).unlink(missing_ok=True)


    def test_fluxo_jar_vs_java_diffs_precomputados_risco_profundo_padrao_e_novo_import_critico(self):
        from unittest.mock import MagicMock
        from tests.helpers import criar_jar_temporario

        jar_base = criar_jar_temporario({
            "BOOT-INF/classes/com/ex/MeuServico.class": b"\xca\xfe\xba\xbe\x00\x00\x00\x3d",
        })
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "ws_custom"
            arq_java = ws / "modulo_fora_maven" / "MeuServico.java"
            arq_java.parent.mkdir(parents=True)
            arq_java.write_text(
                "package com.ex;\n"
                "import com.externo.NovaDependencia;\n"
                "public class MeuServico {\n"
                "    public int calcular() { return 42; }\n"
                "}\n",
                encoding="utf-8",
            )

            motor_mock = MagicMock()
            motor_mock.obter_linhas.side_effect = [
                [
                    "package com.ex;\n",
                    "public class MeuServico {\n",
                    "    public int calcular() { return 1; }\n",
                    "}\n",
                ],
                [
                    "package com.ex;\n",
                    "import com.externo.NovaDependencia;\n",
                    "public class MeuServico {\n",
                    "    public int calcular() { return 42; }\n",
                    "}\n",
                ],
                # Leituras usadas durante análise de risco profunda
                [
                    "package com.ex;\n",
                    "public class MeuServico {\n",
                    "    public int calcular() { return 1; }\n",
                    "}\n",
                ],
                [
                    "package com.ex;\n",
                    "import com.externo.NovaDependencia;\n",
                    "public class MeuServico {\n",
                    "    public int calcular() { return 42; }\n",
                    "}\n",
                ],
            ]
            motor_mock.diff_modificado.return_value = [
                "--- base\n",
                "+++ alvo\n",
                "@@ -1,4 +1,5 @@\n",
                " package com.ex;\n",
                "+import com.externo.NovaDependencia;\n",
                " public class MeuServico {\n",
                "-    public int calcular() { return 1; }\n",
                "+    public int calcular() { return 42; }\n",
                " }\n",
            ]

            rastreador_mock = MagicMock()
            rastreador_mock.obter_commits_arquivos.return_value = {}

            try:
                caso = CompararPacotesCasoDeUso(
                    motor_diff=motor_mock,
                    rastreador_git=rastreador_mock,
                    desativar_auditoria=True,
                )
                rel = caso.executar(
                    ParametrosComparacao(
                        caminho_base=jar_base,
                        caminho_alvo=ws,
                        incluir_diff=False,
                        incluir_commits=True,
                        desativar_risco=False,
                    )
                )
                # diffs_git é preservado em diffs_precomputados mesmo quando incluir_diff=False
                self.assertIn("com/ex/MeuServico.class", rel.diffs_precomputados)
                # analise_profunda executa por padrão quando risco não está desativado
                self.assertIsNotNone(rel.risco)
                self.assertTrue(rel.risco.analise_profunda_executada)
                # Novo import fora de java.* classifica como CRÍTICO
                self.assertEqual(rel.risco.nivel_geral, "critico")
                self.assertTrue(
                    any(
                        a.categoria == "dependencia_codigo" and "com.externo.NovaDependencia" in (a.detalhe or "")
                        for a in rel.risco.achados
                    )
                )
            finally:
                Path(jar_base).unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
