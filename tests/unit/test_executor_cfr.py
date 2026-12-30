"""Testes unitários para o descompilador CFR e fallback javap."""

import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from safepatch.config.configuracoes import ConfiguracoesSafePatch
from safepatch.infrastructure.descompilador.executor_cfr import DescompiladorCFR
from tests.helpers import criar_jar_temporario


class TestDescompiladorCFR(unittest.TestCase):
    def test_resolver_caminho_cfr_fornecido_e_home(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            jar_custom = Path(tmp_dir) / "meu_cfr.jar"
            jar_custom.write_bytes(b"jar")
            descomp = DescompiladorCFR(caminho_cfr_jar=jar_custom, java_cmd="java")
            self.assertEqual(descomp._caminho_cfr, jar_custom.resolve())

        with tempfile.TemporaryDirectory() as fake_home:
            pasta_sp = Path(fake_home) / ".safepatch"
            pasta_sp.mkdir()
            jar_home = pasta_sp / "cfr.jar"
            jar_home.write_bytes(b"jar")
            with patch("pathlib.Path.home", return_value=Path(fake_home)), \
                 patch.object(Path, "is_file", side_effect=[False, True]):
                descomp = DescompiladorCFR(java_cmd="java")
                self.assertEqual(descomp._caminho_cfr, jar_home)

    def test_descompilar_de_diretorio_solto_e_limite_tamanho(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            pasta = Path(tmp_dir)
            classe = pasta / "com" / "ex" / "Teste.class"
            classe.parent.mkdir(parents=True)
            classe.write_bytes(b"\xca\xfe\xba\xbe" + b"\x00" * 50)

            # Arquivo inexistente em pasta retorna None
            descomp = DescompiladorCFR(java_cmd="java")
            self.assertIsNone(descomp.descompilar(pasta, "com/ex/Inexistente.class"))

            # Limite excedido em pasta retorna None
            cfg_pequena = ConfiguracoesSafePatch(tamanho_maximo_descompactado=10)
            descomp_lim = DescompiladorCFR(java_cmd="java", configuracoes=cfg_pequena)
            self.assertIsNone(descomp_lim.descompilar(pasta, "com/ex/Teste.class"))

            # Limite excedido em ZIP retorna None
            jar = criar_jar_temporario({"com/ex/Teste.class": b"\xca\xfe\xba\xbe" + b"\x00" * 50})
            self.assertIsNone(descomp_lim.descompilar(jar, "com/ex/Teste.class"))

            # Descompilação de pasta solta com sucesso via CFR mockado
            with patch("subprocess.run", return_value=MagicMock(returncode=0, stdout="class Teste {}\n")):
                linhas = descomp.descompilar(pasta, "com/ex/Teste.class")
                self.assertEqual(linhas, ["class Teste {}\n"])

    def test_timeout_cfr_aciona_fallback_javap_e_falha_total(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            pasta = Path(tmp_dir)
            classe = pasta / "App.class"
            classe.write_bytes(b"\xca\xfe\xba\xbe")

            descomp = DescompiladorCFR(java_cmd="java", javap_cmd="javap")

            # CFR dá timeout e javap funciona
            with patch(
                "subprocess.run",
                side_effect=[
                    subprocess.TimeoutExpired(cmd="java", timeout=1),
                    MagicMock(returncode=0, stdout="Compiled from App.java\n"),
                ],
            ):
                linhas = descomp.descompilar(pasta, "App.class")
                self.assertEqual(linhas, ["Compiled from App.java\n"])

            # Ambos falham com OSError em bytecode inédito -> retorna None
            classe_falha = pasta / "AppFalha.class"
            classe_falha.write_bytes(b"\xca\xfe\xba\xbe\x99")
            with patch("subprocess.run", side_effect=OSError("binario ausente")):
                self.assertIsNone(descomp.descompilar(pasta, "AppFalha.class"))

    def test_cache_memoria_evita_subprocesso_repetido_na_sessao(self):
        jar = criar_jar_temporario({"com/app/Cached.class": b"\xca\xfe\xba\xbe\x01"})
        descomp = DescompiladorCFR(java_cmd="java")
        with patch("subprocess.run", return_value=MagicMock(returncode=0, stdout="class Cached {}\n")) as run_mock:
            primeira = descomp.descompilar(jar, "com/app/Cached.class")
            segunda = descomp.descompilar(jar, "com/app/Cached.class")
            self.assertEqual(primeira, ["class Cached {}\n"])
            self.assertEqual(segunda, ["class Cached {}\n"])
            self.assertEqual(run_mock.call_count, 1)

            # Garantir isolamento contra mutação da lista retornada
            primeira.append("// mutado\n")
            terceira = descomp.descompilar(jar, "com/app/Cached.class")
            self.assertEqual(terceira, ["class Cached {}\n"])

    def test_descompilar_lote_outputdir_e_fallback_parcial(self):
        jar = criar_jar_temporario(
            {
                "BOOT-INF/classes/com/app/Alpha.class": b"\xca\xfe\xba\xbeA",
                "BOOT-INF/classes/com/app/Beta.class": b"\xca\xfe\xba\xbeB",
            }
        )
        descomp = DescompiladorCFR(java_cmd="java", javap_cmd="javap")

        def fake_run(cmd, **_kwargs):
            if "--outputdir" in cmd:
                out_dir = Path(cmd[cmd.index("--outputdir") + 1])
                alpha_java = out_dir / "com" / "app" / "Alpha.java"
                alpha_java.parent.mkdir(parents=True, exist_ok=True)
                alpha_java.write_text("package com.app;\npublic class Alpha {}\n", encoding="utf-8")
                # Beta.java omitido propositalmente para acionar fallback unitário
                return MagicMock(returncode=0, stdout="", stderr="")
            return MagicMock(returncode=0, stdout="package com.app;\npublic class Beta {}\n")

        with patch("subprocess.run", side_effect=fake_run) as run_mock:
            mapa = descomp.descompilar_lote(
                jar,
                [
                    "BOOT-INF/classes/com/app/Alpha.class",
                    "BOOT-INF/classes/com/app/Beta.class",
                    "BOOT-INF/classes/com/app/Ausente.class",
                ],
                tamanho_lote=2,
                max_workers=2,
            )

        self.assertIn("public class Alpha {}", "".join(mapa["BOOT-INF/classes/com/app/Alpha.class"]))
        self.assertIn("public class Beta {}", "".join(mapa["BOOT-INF/classes/com/app/Beta.class"]))
        self.assertIsNone(mapa["BOOT-INF/classes/com/app/Ausente.class"])
        # 1 chamada em lote + 1 fallback unitário (Beta) = 2 chamadas (em vez de 3+ sequenciais)
        self.assertEqual(run_mock.call_count, 2)

    def test_descompilar_lote_diretorio_paralelo_e_cache_duplicado(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            pasta = Path(tmp_dir)
            (pasta / "com" / "app").mkdir(parents=True)
            (pasta / "com" / "app" / "A.class").write_bytes(b"\xca\xfe\xba\xbeSAME")
            (pasta / "com" / "app" / "B.class").write_bytes(b"\xca\xfe\xba\xbeSAME")
            (pasta / "com" / "app" / "C.class").write_bytes(b"\xca\xfe\xba\xbeOTHER")

            descomp = DescompiladorCFR(java_cmd="java", javap_cmd="javap")

            def fake_run(cmd, **_kwargs):
                if "--outputdir" in cmd:
                    raise subprocess.TimeoutExpired(cmd="java", timeout=1)
                if "javap" in cmd[0]:
                    return MagicMock(returncode=0, stdout="class Fallback {}\n")
                return MagicMock(returncode=1, stdout="")

            with patch("subprocess.run", side_effect=fake_run):
                mapa = descomp.descompilar_lote(
                    pasta,
                    ["com/app/A.class", "com/app/B.class", "com/app/C.class", "com/app/Falta.class"],
                    tamanho_lote=1,
                    max_workers=2,
                )

            self.assertEqual(mapa["com/app/A.class"], ["class Fallback {}\n"])
            self.assertEqual(mapa["com/app/B.class"], ["class Fallback {}\n"])
            self.assertEqual(mapa["com/app/C.class"], ["class Fallback {}\n"])
            self.assertIsNone(mapa["com/app/Falta.class"])
            # Segunda chamada em lote com os mesmos arquivos deve vir 100% do cache em memória
            with patch("subprocess.run") as nao_chamado:
                mapa2 = descomp.descompilar_lote(pasta, ["com/app/A.class", "com/app/B.class"])
                nao_chamado.assert_not_called()
                self.assertEqual(mapa2["com/app/A.class"], ["class Fallback {}\n"])


    def test_cfr_usa_xmx_lru_e_evita_cascata_em_timeout_de_lote(self):
        from collections import OrderedDict
        from pathlib import Path
        import subprocess
        import tempfile
        import zipfile
        from unittest.mock import patch
        from safepatch.infrastructure.descompilador.executor_cfr import (
            DescompiladorCFR,
            _MAX_CACHE_DESCOMPILACAO,
        )

        with tempfile.TemporaryDirectory() as tmp:
            fake_cfr = Path(tmp) / "cfr.jar"
            fake_cfr.write_bytes(b"PK")
            jar = Path(tmp) / "app.jar"
            with zipfile.ZipFile(jar, "w") as zf:
                zf.writestr("com/ex/A.class", b"\xca\xfe\xba\xbe\x00\x00\x00\x3d")
                zf.writestr("com/ex/B.class", b"\xca\xfe\xba\xbe\x00\x00\x00\x3e")

            desc = DescompiladorCFR(
                caminho_cfr_jar=fake_cfr,
                java_cmd="java",
                javap_cmd="javap",
            )
            self.assertIsInstance(desc._cache_memoria, OrderedDict)
            for i in range(_MAX_CACHE_DESCOMPILACAO + 10):
                desc._salvar_no_cache(f"sha_{i}", [f"line {i}"])
            self.assertLessEqual(len(desc._cache_memoria), _MAX_CACHE_DESCOMPILACAO)

            cmds = []

            def _run_side(cmd, **_kwargs):
                cmds.append(list(cmd))
                if "--outputdir" in cmd:
                    raise subprocess.TimeoutExpired(cmd=cmd, timeout=1)
                return subprocess.CompletedProcess(cmd, 0, stdout='public class "com.ex.A" {}', stderr="")

            with patch("safepatch.infrastructure.descompilador.executor_cfr.subprocess.run", side_effect=_run_side):
                saida = desc.descompilar_lote(jar, ["com/ex/A.class", "com/ex/B.class"])

            self.assertTrue(any("-Xmx512m" in c for c in cmds))
            # Timeout em lote vai direto ao javap sem repetir CFR por arquivo
            cfr_cmds = [c for c in cmds if str(desc._caminho_cfr) in c]
            javap_cmds = [c for c in cmds if c[0] == "javap"]
            self.assertEqual(len(cfr_cmds), 1)
            self.assertEqual(len(javap_cmds), 2)
            self.assertIn("com/ex/A.class", saida)


if __name__ == "__main__":
    unittest.main()
