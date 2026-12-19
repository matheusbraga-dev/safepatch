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

            # Ambos falham com OSError -> retorna None
            with patch("subprocess.run", side_effect=OSError("binario ausente")):
                self.assertIsNone(descomp.descompilar(pasta, "App.class"))


if __name__ == "__main__":
    unittest.main()
