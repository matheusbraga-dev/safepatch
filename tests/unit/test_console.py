"""Testes unitários para o renderizador de console (RenderizadorConsole)."""

import io
import unittest
from tests.helpers import SRC_PATH, criar_jar_temporario

from safepatch.domain.modelos import (
    ArquivoInfo,
    ArquivoModificadoInfo,
    RelatorioComparacao,
)
from safepatch.presentation.console import RenderizadorConsole


class TestRenderizadorConsole(unittest.TestCase):
    def test_relatorio_console_limite_e_verbose(self):
        adicionados = [ArquivoInfo(f"arq_{i}.txt", f"hash_{i}", 10) for i in range(15)]
        relatorio = RelatorioComparacao(
            pacote_base="base.jar",
            pacote_alvo="alvo.jar",
            adicionados=adicionados,
        )

        # Modo limitado
        saida_limitada = io.StringIO()
        gerador_limitado = RenderizadorConsole(
            usar_cores=False, limite=5, verbose=False, saida=saida_limitada
        )
        gerador_limitado.renderizar(relatorio)
        texto_limitado = saida_limitada.getvalue()
        self.assertIn("... e mais 10 arquivos adicionados (use --verbose para ver todos)", texto_limitado)

        # Modo verbose
        saida_verbose = io.StringIO()
        gerador_verbose = RenderizadorConsole(
            usar_cores=False, limite=5, verbose=True, saida=saida_verbose
        )
        gerador_verbose.renderizar(relatorio)
        texto_verbose = saida_verbose.getvalue()
        self.assertNotIn("... e mais", texto_verbose)
        self.assertIn("arq_14.txt", texto_verbose)

    def test_relatorio_console_com_diff(self):
        jar_base = criar_jar_temporario({"texto.txt": "versao 1\n"})
        jar_alvo = criar_jar_temporario({"texto.txt": "versao 2\n"})

        base_info = ArquivoInfo("texto.txt", "h_base", 9)
        alvo_info = ArquivoInfo("texto.txt", "h_alvo", 9)
        relatorio = RelatorioComparacao(
            pacote_base="base.jar",
            pacote_alvo="alvo.jar",
            modificados=[ArquivoModificadoInfo("texto.txt", base_info, alvo_info)],
        )

        saida = io.StringIO()
        gerador = RenderizadorConsole(
            usar_cores=False,
            mostrar_diff=True,
            caminho_base=jar_base,
            caminho_alvo=jar_alvo,
            saida=saida,
        )
        gerador.renderizar(relatorio)
        conteudo = saida.getvalue()

        self.assertIn("diff --git a/texto.txt b/texto.txt", conteudo)
        self.assertIn("-versao 1", conteudo)
        self.assertIn("+versao 2", conteudo)

    def test_console_cores_tty_truncamento_modificados_removidos_e_ignorados(self):
        jar_base = criar_jar_temporario({"rem_0.txt": "antigo\n", "rem_1.txt": "outro\n"})
        jar_alvo = criar_jar_temporario({"add_0.txt": "novo\n"})

        modificados = [
            ArquivoModificadoInfo(
                f"com/ex/Classe{i}.class",
                ArquivoInfo(f"com/ex/Classe{i}.class", "hb", 100),
                ArquivoInfo(
                    f"com/ex/Classe{i}.java",
                    "ha",
                    120,
                    caminho_origem=f"src/main/java/com/ex/Classe{i}.java",
                ),
            )
            for i in range(3)
        ]
        removidos = [ArquivoInfo(f"rem_{i}.txt", f"hr{i}", 10) for i in range(3)]
        relatorio = RelatorioComparacao(
            pacote_base="base.jar",
            pacote_alvo="alvo.jar",
            modificados=modificados,
            adicionados=[ArquivoInfo("add_0.txt", "ha0", 10)],
            removidos=removidos,
            ignorados=["META-INF/MANIFEST.MF"],
        )

        class _TTYStringIO(io.StringIO):
            def isatty(self) -> bool:
                return True

        saida_tty = _TTYStringIO()
        render_tty = RenderizadorConsole(
            usar_cores=True,
            limite=1,
            verbose=False,
            mostrar_diff=True,
            caminho_base=jar_base,
            caminho_alvo=jar_alvo,
            saida=saida_tty,
        )
        render_tty.renderizar(relatorio)
        texto_tty = saida_tty.getvalue()

        self.assertIn("\033[94m", texto_tty)
        self.assertIn("Total Ignorados:   1", texto_tty)
        self.assertIn("Bytecode:", texto_tty)
        self.assertIn("fonte local: src/main/java/com/ex/Classe0.java", texto_tty)
        self.assertIn("... e mais 2 arquivos modificados", texto_tty)
        self.assertIn("... e mais 2 arquivos removidos", texto_tty)

        # Modo verbose exibe ignorados
        saida_verbose = io.StringIO()
        render_verbose = RenderizadorConsole(usar_cores=False, verbose=True, saida=saida_verbose)
        render_verbose.renderizar(relatorio)
        self.assertIn("[*] ARQUIVOS IGNORADOS POR PADRÃO DE EXCLUSÃO:", saida_verbose.getvalue())
        self.assertIn("META-INF/MANIFEST.MF", saida_verbose.getvalue())

    def test_console_exibe_commits_correlacionados(self):
        from safepatch.domain.modelos import CommitGitInfo

        relatorio = RelatorioComparacao(
            pacote_base="base.jar",
            pacote_alvo="alvo.jar",
            modificados=[
                ArquivoModificadoInfo(
                    "UserDTO.class",
                    ArquivoInfo("UserDTO.class", "h1", 10),
                    ArquivoInfo("UserDTO.class", "h2", 12),
                )
            ],
            adicionados=[ArquivoInfo("Novo.class", "h3", 15)],
            commits_por_arquivo={
                "UserDTO.class": [CommitGitInfo("a1b2c3d", "Matheus", "2026-12-20T01:00:00", "feat: campo novo")],
                "Novo.class": [CommitGitInfo("9f8e7d6", "Ana", "2026-12-19T10:00:00", "feat: classe nova")],
            },
        )
        saida = io.StringIO()
        RenderizadorConsole(usar_cores=False, saida=saida).renderizar(relatorio)
        texto = saida.getvalue()
        self.assertIn("a1b2c3d | 2026-12-20 | Matheus | feat: campo novo", texto)
        self.assertIn("9f8e7d6 | 2026-12-19 | Ana | feat: classe nova", texto)

    def test_console_rastreabilidade_por_linha_opt_in(self):
        from safepatch.domain.modelos import (
            CommitGitInfo,
            LinhaDiffRastreada,
            RastreabilidadeArquivo,
        )

        c_orig = CommitGitInfo("111aaaa", "Alice", "2026-12-01T10:00:00", "init")
        c_rem = CommitGitInfo("222bbbb", "Bob", "2026-12-10T10:00:00", "remove", mr_id="!7")
        relatorio = RelatorioComparacao(
            pacote_base="base.jar",
            pacote_alvo="alvo.jar",
            modificados=[
                ArquivoModificadoInfo(
                    "App.java",
                    ArquivoInfo("App.java", "h1", 10),
                    ArquivoInfo("App.java", "h2", 12),
                )
            ],
            rastreabilidade_por_arquivo={
                "App.java": RastreabilidadeArquivo(
                    caminho="App.java",
                    linhas=(
                        LinhaDiffRastreada(0, "removido", "-int old = 1;", numero_linha_base=1, commit_principal=c_rem, commit_origem_anterior=c_orig),
                        LinhaDiffRastreada(1, "adicionado", "+int new = 2;", numero_linha_alvo=1, commit_principal=c_rem),
                    ),
                )
            },
        )
        saida_sem = io.StringIO()
        RenderizadorConsole(usar_cores=False, saida=saida_sem).renderizar(relatorio)
        self.assertNotIn("orig:111aaaa", saida_sem.getvalue())

        saida_com = io.StringIO()
        RenderizadorConsole(
            usar_cores=False,
            mostrar_diff=True,
            mostrar_commits_por_linha=True,
            saida=saida_com,
        ).renderizar(relatorio)
        texto_com = saida_com.getvalue()
        self.assertIn("rem:222bbbb | orig:111aaaa Alice | MR !7", texto_com)
        self.assertIn("222bbbb · Bob · 2026-12-10 | MR !7", texto_com)

    def test_console_exibe_resumo_risco_e_sanitiza_escape_ansi(self):
        from safepatch.domain.modelos import (
            AchadoRisco,
            DependenciaAlteradaInfo,
            ResumoRiscoPacote,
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
            risco=ResumoRiscoPacote(
                nivel_geral="alto",
                totais_por_nivel={"critico": 0, "alto": 1, "medio": 0, "baixo": 0},
                achados=(
                    AchadoRisco("App.java", "alto", "breaking_change", "Quebra\x1b[31mDetectada"),
                ),
                dependencias=(
                    DependenciaAlteradaInfo("lib-x", "atualizada", "alto", versao_base="1.0", versao_alvo="2.0", tipo_bump="major"),
                ),
            ),
        )
        saida = io.StringIO()
        RenderizadorConsole(usar_cores=False, saida=saida).renderizar(rel)
        txt = saida.getvalue()
        self.assertIn("Risco Geral:       ALTO", txt)
        self.assertIn("[RISCO: ALTO]", txt)
        self.assertIn("QuebraDetectada", txt)
        self.assertNotIn("\x1b[31m", txt)
        self.assertIn("DEPENDÊNCIAS ANINHADAS", txt)


if __name__ == "__main__":
    unittest.main()
