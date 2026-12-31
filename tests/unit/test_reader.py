"""Testes unitários para o leitor de pacotes (LeitorPacoteZip)."""

import os
import tempfile
import unittest
from pathlib import Path
from tests.helpers import criar_jar_temporario

from safepatch.config.configuracoes import ConfiguracoesSafePatch
from safepatch.domain.excecoes import (
    ArquivoNaoEncontradoError,
    FormatoNaoSuportadoError,
    LimiteTamanhoExcedidoError,
    PacoteCorrompidoError,
)
from safepatch.infrastructure.leitores.leitor_zip import LeitorPacoteZip


class TestLeitorPacoteZip(unittest.TestCase):
    def setUp(self):
        self.reader = LeitorPacoteZip()

    def test_mapear_ignora_diretorios_e_calcula_hash(self):
        jar_path = criar_jar_temporario({
            "dev/matheusbraga/App.class": b"conteudo_classe",
            "dev/matheusbraga/": b"",
        })
        self.addCleanup(lambda: os.path.exists(jar_path) and os.remove(jar_path))

        inventario = self.reader.mapear(jar_path)
        self.assertIn("dev/matheusbraga/App.class", inventario)
        self.assertNotIn("dev/matheusbraga/", inventario)

        item = inventario["dev/matheusbraga/App.class"]
        self.assertEqual(len(item.hash_sha256), 64)
        self.assertEqual(item.tamanho_bytes, len(b"conteudo_classe"))

    def test_arquivo_nao_encontrado_lanca_excecao(self):
        with self.assertRaises(ArquivoNaoEncontradoError):
            self.reader.mapear("pacote_inexistente_12345.jar")

    def test_formato_nao_suportado_lanca_excecao(self):
        with tempfile.NamedTemporaryFile(suffix=".tar.gz", delete=False) as f:
            temp_path = f.name
        self.addCleanup(lambda: os.path.exists(temp_path) and os.remove(temp_path))

        with self.assertRaises(FormatoNaoSuportadoError):
            self.reader.mapear(temp_path)

    def test_pacote_corrompido_lanca_excecao(self):
        with tempfile.NamedTemporaryFile(suffix=".jar", delete=False) as f:
            f.write(b"isto nao eh um arquivo zip valido")
            temp_path = f.name
        self.addCleanup(lambda: os.path.exists(temp_path) and os.remove(temp_path))

        with self.assertRaises(PacoteCorrompidoError):
            self.reader.mapear(temp_path)

    def test_protecao_zip_bomb_excede_limite_tamanho(self):
        # Configura limite de 100 bytes
        custom_settings = ConfiguracoesSafePatch(tamanho_maximo_descompactado=100)
        reader_com_limite = LeitorPacoteZip(configuracoes=custom_settings)

        jar_path = criar_jar_temporario({
            "arquivo_gigante.txt": b"A" * 500,
        })
        self.addCleanup(lambda: os.path.exists(jar_path) and os.remove(jar_path))

        with self.assertRaises(LimiteTamanhoExcedidoError):
            reader_com_limite.mapear(jar_path)


class TestLeitorDiretorio(unittest.TestCase):
    def setUp(self):
        from safepatch.infrastructure.leitores.leitor_diretorio import LeitorDiretorio
        self.reader = LeitorDiretorio()

    def test_mapear_diretorio_recursivo_com_barras_posix(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            sub = os.path.join(tmp_dir, "com", "example")
            os.makedirs(sub, exist_ok=True)
            arq1 = os.path.join(sub, "App.class")
            with open(arq1, "wb") as f:
                f.write(b"bytecode_teste")

            inventario = self.reader.mapear(tmp_dir)
            self.assertIn("com/example/App.class", inventario)
            item = inventario["com/example/App.class"]
            self.assertEqual(len(item.hash_sha256), 64)
            self.assertEqual(item.tamanho_bytes, len(b"bytecode_teste"))

    def test_diretorio_inexistente_lanca_excecao(self):
        with self.assertRaises(ArquivoNaoEncontradoError):
            self.reader.mapear("pasta_que_nao_existe_xyz_123")


class TestLeitorPacoteUniversal(unittest.TestCase):
    def setUp(self):
        from safepatch.infrastructure.leitores.leitor_universal import LeitorPacoteUniversal
        self.reader = LeitorPacoteUniversal()

    def test_roteamento_polimorfico_zip_e_diretorio(self):
        # 1. Roteia para ZIP
        jar_path = criar_jar_temporario({"file.txt": b"ola_zip"})
        self.addCleanup(lambda: os.path.exists(jar_path) and os.remove(jar_path))
        inv_zip = self.reader.mapear(jar_path)
        self.assertIn("file.txt", inv_zip)

        # 2. Roteia para Diretório
        with tempfile.TemporaryDirectory() as tmp_dir:
            arq = os.path.join(tmp_dir, "dir_file.txt")
            with open(arq, "wb") as f:
                f.write(b"ola_dir")
            inv_dir = self.reader.mapear(tmp_dir)
            self.assertIn("dir_file.txt", inv_dir)

    def test_roteamento_para_fonte_java(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            java_file = Path(tmp_dir) / "Usuario.java"
            java_file.write_text("package com.exemplo.modelo;\npublic class Usuario {}", encoding="utf-8")

            # 1. Diretório com arquivo .java
            inv_dir = self.reader.mapear(tmp_dir)
            self.assertIn("com/exemplo/modelo/Usuario.class", inv_dir)

            # 2. Arquivo individual .java
            inv_file = self.reader.mapear(java_file)
            self.assertIn("com/exemplo/modelo/Usuario.class", inv_file)


class TestLeitorFonteJava(unittest.TestCase):
    def setUp(self):
        from safepatch.infrastructure.leitores.leitor_fonte import LeitorFonteJava
        self.leitor = LeitorFonteJava()

    def test_mapear_arquivo_unico_com_pacote(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            arq_java = Path(tmp_dir) / "OrderDTO.java"
            arq_java.write_text(
                "package com.empresa.dto;\n\npublic class OrderDTO { private Long id; }",
                encoding="utf-8",
            )
            inventario = self.leitor.mapear(arq_java)
            self.assertIn("com/empresa/dto/OrderDTO.class", inventario)
            info = inventario["com/empresa/dto/OrderDTO.class"]
            self.assertEqual(info.caminho, "com/empresa/dto/OrderDTO.class")
            self.assertEqual(info.caminho_origem, "OrderDTO.java")
            self.assertTrue(info.eh_fonte_java)

    def test_mapear_workspace_com_layout_maven(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)

            # Cria estrutura Maven
            java_dir = root / "src" / "main" / "java" / "com" / "empresa" / "servico"
            java_dir.mkdir(parents=True)
            (java_dir / "MeuServico.java").write_text(
                "package com.empresa.servico;\npublic class MeuServico {}",
                encoding="utf-8",
            )

            res_dir = root / "src" / "main" / "resources"
            res_dir.mkdir(parents=True)
            (res_dir / "application.properties").write_text("app.nome=SafePatch", encoding="utf-8")

            # Arquivos que devem ser ignorados
            (root / "pom.xml").write_text("<project></project>", encoding="utf-8")
            git_dir = root / ".git"
            git_dir.mkdir()
            (git_dir / "config").write_text("[core]", encoding="utf-8")

            target_dir = root / "target"
            target_dir.mkdir()
            (target_dir / "output.log").write_text("build log", encoding="utf-8")

            inventario = self.leitor.mapear(root)

            # Classes e recursos esperados
            self.assertIn("com/empresa/servico/MeuServico.class", inventario)
            self.assertIn("application.properties", inventario)

            # Itens ignorados
            self.assertNotIn("pom.xml", inventario)
            self.assertNotIn(".git/config", inventario)
            self.assertNotIn("target/output.log", inventario)

    def test_leitor_fonte_casos_de_borda(self):
        from safepatch.config.configuracoes import ConfiguracoesSafePatch
        from safepatch.domain.excecoes import LimiteTamanhoExcedidoError
        from safepatch.infrastructure.leitores.leitor_fonte import LeitorFonteJava

        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)

            # 1. Arquivo único que não é .java
            arq_xml = root / "config.xml"
            arq_xml.write_text("<cfg/>", encoding="utf-8")
            inv_xml = self.leitor.mapear(arq_xml)
            self.assertIn("config.xml", inv_xml)

            # 2. Arquivo único .java sem package
            arq_sem_pkg = root / "Raiz.java"
            arq_sem_pkg.write_text("public class Raiz {}", encoding="utf-8")
            inv_sem_pkg = self.leitor.mapear(arq_sem_pkg)
            self.assertIn("Raiz.class", inv_sem_pkg)

            # 3. Workspace com prefixos src/main/java/, src/ e recurso fora de Maven
            (root / "src" / "main" / "java" / "pacote").mkdir(parents=True)
            (root / "src" / "main" / "java" / "pacote" / "SemPkg.java").write_text(
                "public class SemPkg {}", encoding="utf-8"
            )
            (root / "src" / "Outra.java").write_text("public class Outra {}", encoding="utf-8")
            (root / "recursos").mkdir()
            (root / "recursos" / "app.yml").write_text("k: v", encoding="utf-8")

            inv_ws = self.leitor.mapear(root)
            self.assertIn("pacote/SemPkg.class", inv_ws)
            self.assertIn("Outra.class", inv_ws)

            # 3b. Pasta sem layout Maven mapeia recursos relativos diretamente
            pasta_simples = Path(tmp_dir) / "simples"
            (pasta_simples / "recursos").mkdir(parents=True)
            (pasta_simples / "recursos" / "app.yml").write_text("k: v", encoding="utf-8")
            inv_simples = self.leitor.mapear(pasta_simples)
            self.assertIn("recursos/app.yml", inv_simples)

            # 4. Limite de tamanho excedido (workspace e arquivo único)
            leitor_limitado = LeitorFonteJava(ConfiguracoesSafePatch(tamanho_maximo_descompactado=5))
            with self.assertRaises(LimiteTamanhoExcedidoError):
                leitor_limitado.mapear(root)
            with self.assertRaises(LimiteTamanhoExcedidoError):
                leitor_limitado.mapear(arq_sem_pkg)

    def test_leitor_zip_bloqueia_symlink_traversal_e_zip_bomb_forjada(self):
        import stat as _stat
        import zipfile

        with tempfile.TemporaryDirectory() as tmp_dir:
            jar_seg = Path(tmp_dir) / "seguro.jar"
            with zipfile.ZipFile(jar_seg, "w") as zf:
                zf.writestr("ok/App.txt", b"ok")
                zf.writestr("../fora.txt", b"evil")
                zi_sym = zipfile.ZipInfo("link.txt")
                zi_sym.external_attr = (_stat.S_IFLNK | 0o777) << 16
                zf.writestr(zi_sym, b"/etc/passwd")

            inv = LeitorPacoteZip().mapear(jar_seg)
            self.assertIn("ok/App.txt", inv)
            self.assertNotIn("../fora.txt", inv)
            self.assertNotIn("link.txt", inv)

            # Simula stream que entrega mais bytes que info.file_size forjado
            reader_lim = LeitorPacoteZip(ConfiguracoesSafePatch(tamanho_maximo_descompactado=50, tamanho_bloco=16))
            with zipfile.ZipFile(jar_seg, "w") as zf:
                zf.writestr("bomba.txt", b"X" * 10)

            import io
            from unittest.mock import patch
            with patch.object(zipfile.ZipFile, "open", return_value=io.BytesIO(b"X" * 200)):
                with self.assertRaises(LimiteTamanhoExcedidoError):
                    reader_lim.mapear(jar_seg)

    def test_leitor_zip_limita_entradas_acumuladas_e_bloqueia_ads_e_reservados_windows(self):
        import zipfile
        with tempfile.TemporaryDirectory() as tmp_dir:
            jar_ads = Path(tmp_dir) / "ads.jar"
            with zipfile.ZipFile(jar_ads, "w") as zf:
                zf.writestr("ok/A.txt", b"1")
                zf.writestr("ok/fluxo:ads.txt", b"2")
                zf.writestr("ok/CON.class", b"3")
            inv = LeitorPacoteZip().mapear(jar_ads)
            self.assertIn("ok/A.txt", inv)
            self.assertNotIn("ok/fluxo:ads.txt", inv)
            self.assertNotIn("ok/CON.class", inv)

            jar_mult = Path(tmp_dir) / "mult.jar"
            with zipfile.ZipFile(jar_mult, "w") as zf:
                zf.writestr("a.txt", b"123456")
                zf.writestr("b.txt", b"123456")
            with self.assertRaises(LimiteTamanhoExcedidoError):
                LeitorPacoteZip(ConfiguracoesSafePatch(max_entradas_pacote=1)).mapear(jar_mult)
            with self.assertRaises(LimiteTamanhoExcedidoError):
                LeitorPacoteZip(ConfiguracoesSafePatch(tamanho_maximo_total_descompactado=10)).mapear(jar_mult)


if __name__ == "__main__":
    unittest.main()
