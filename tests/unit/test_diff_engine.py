"""Testes unitários para o motor de diff (MotorDiff)."""

import os
import tempfile
import unittest
from pathlib import Path
from tests.helpers import SAMPLE_BASE, SRC_PATH, criar_jar_temporario

from safepatch.infrastructure.diff.motor_diff import MotorDiff


class TestMotorDiff(unittest.TestCase):
    def setUp(self):
        self.diff_engine = MotorDiff()

    def test_diff_modificado_texto(self):
        jar_base = criar_jar_temporario({
            "config.properties": "timeout=10\nthreads=2\n",
        })
        jar_alvo = criar_jar_temporario({
            "config.properties": "timeout=20\nthreads=2\nnovachave=true\n",
        })
        self.addCleanup(lambda: os.path.exists(jar_base) and os.remove(jar_base))
        self.addCleanup(lambda: os.path.exists(jar_alvo) and os.remove(jar_alvo))

        linhas = self.diff_engine.diff_modificado(jar_base, jar_alvo, "config.properties")
        texto_diff = "".join(linhas)

        self.assertIn("diff --git a/config.properties b/config.properties", texto_diff)
        self.assertIn("-timeout=10", texto_diff)
        self.assertIn("+timeout=20", texto_diff)
        self.assertIn("+novachave=true", texto_diff)

    def test_diff_modificado_binario(self):
        jar_base = criar_jar_temporario({
            "imagem.png": b"\x00\x01\x02\x03\x04",
        })
        jar_alvo = criar_jar_temporario({
            "imagem.png": b"\x00\x01\x02\x03\x05",
        })
        self.addCleanup(lambda: os.path.exists(jar_base) and os.remove(jar_base))
        self.addCleanup(lambda: os.path.exists(jar_alvo) and os.remove(jar_alvo))

        linhas = self.diff_engine.diff_modificado(jar_base, jar_alvo, "imagem.png")
        texto_diff = "".join(linhas)

        self.assertIn("Binary files a/imagem.png and b/imagem.png differ", texto_diff)

    def test_diff_adicionado_e_removido(self):
        jar = criar_jar_temporario({
            "novo.txt": "primeira linha\n",
        })
        self.addCleanup(lambda: os.path.exists(jar) and os.remove(jar))

        diff_add = "".join(self.diff_engine.diff_adicionado(jar, "novo.txt"))
        self.assertIn("new file mode 100644", diff_add)
        self.assertIn("+primeira linha", diff_add)

        diff_rem = "".join(self.diff_engine.diff_removido(jar, "novo.txt"))
        self.assertIn("deleted file mode 100644", diff_rem)
        self.assertIn("-primeira linha", diff_rem)

    def test_diff_modificado_com_diretorios(self):
        import tempfile
        with tempfile.TemporaryDirectory() as dir_base, tempfile.TemporaryDirectory() as dir_alvo:
            f_base = os.path.join(dir_base, "app.properties")
            with open(f_base, "w", encoding="utf-8") as f:
                f.write("versao=1.0\n")

            f_alvo = os.path.join(dir_alvo, "app.properties")
            with open(f_alvo, "w", encoding="utf-8") as f:
                f.write("versao=1.1\n")

            linhas = self.diff_engine.diff_modificado(dir_base, dir_alvo, "app.properties")
            texto_diff = "".join(linhas)
            self.assertIn("-versao=1.0", texto_diff)
            self.assertIn("+versao=1.1", texto_diff)

    def test_diff_jar_contra_fonte_java_local(self):
        with tempfile.TemporaryDirectory() as dir_fonte:
            # Cria a estrutura de código-fonte Java local na pasta
            caminho_java = Path(dir_fonte) / "src" / "main" / "java" / "com" / "example" / "dto" / "UserDTO.java"
            caminho_java.parent.mkdir(parents=True)
            caminho_java.write_text(
                "package com.example.dto;\n\n"
                "public class UserDTO {\n"
                "    private Long id;\n"
                "    public String getDisplayName() {\n"
                "        return \"Novo Método na IDE\";\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )

            linhas = self.diff_engine.diff_modificado(
                SAMPLE_BASE, dir_fonte, "com/example/dto/UserDTO.class"
            )
            texto_diff = "".join(linhas)

            self.assertIn("diff --git a/com/example/dto/UserDTO.class b/com/example/dto/UserDTO.class", texto_diff)
            self.assertIn("+        return \"Novo Método na IDE\";", texto_diff)

    def test_diff_conteudo_logico_identico(self):
        jar_base = criar_jar_temporario({"app.properties": "versao=1.0\n"})
        jar_alvo = criar_jar_temporario({"app.properties": "versao=1.0\n"})
        self.addCleanup(lambda: os.path.exists(jar_base) and os.remove(jar_base))
        self.addCleanup(lambda: os.path.exists(jar_alvo) and os.remove(jar_alvo))

        linhas = self.diff_engine.diff_modificado(jar_base, jar_alvo, "app.properties")
        texto_diff = "".join(linhas)
        self.assertIn("# Conteúdo lógico idêntico ou apenas atributos de compilação alterados", texto_diff)

    def test_diff_adicionado_e_removido_binarios(self):
        jar = criar_jar_temporario({"icone.ico": b"\x00\x00\x01\x00"})
        self.addCleanup(lambda: os.path.exists(jar) and os.remove(jar))

        diff_add = "".join(self.diff_engine.diff_adicionado(jar, "icone.ico"))
        self.assertIn("Binary file b/icone.ico added", diff_add)

        diff_rem = "".join(self.diff_engine.diff_removido(jar, "icone.ico"))
        self.assertIn("Binary file a/icone.ico deleted", diff_rem)

    def test_diff_aviso_java_sem_jre(self):
        from unittest.mock import MagicMock
        descompilador_mock = MagicMock()
        descompilador_mock.java_cmd = None
        descompilador_mock.descompilar.return_value = None

        engine = MotorDiff(descompilador=descompilador_mock)
        jar = criar_jar_temporario({"Dummy.class": b"\xca\xfe\xba\xbe"})
        self.addCleanup(lambda: os.path.exists(jar) and os.remove(jar))

        diff = "".join(engine.diff_modificado(jar, jar, "Dummy.class"))
        self.assertIn("[AVISO] Java (JRE) não encontrado no PATH", diff)

    def test_obter_linhas_arquivo_java_direto(self):
        with tempfile.NamedTemporaryFile(suffix=".java", delete=False) as tmp:
            tmp.write(b"public class Direto {}\n")
            tmp_path = Path(tmp.name)

        try:
            linhas = self.diff_engine.obter_linhas(tmp_path, "Direto.java")
            self.assertIsNotNone(linhas)
            self.assertEqual(linhas[0].strip(), "public class Direto {}")
        finally:
            tmp_path.unlink(missing_ok=True)

    def test_obter_linhas_recurso_em_src_main_resources(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            res_dir = Path(tmp_dir) / "src" / "main" / "resources"
            res_dir.mkdir(parents=True)
            (res_dir / "schema.sql").write_text("CREATE TABLE t (id INT);\n", encoding="utf-8")

            linhas = self.diff_engine.obter_linhas(tmp_dir, "schema.sql")
            self.assertIsNotNone(linhas)
            self.assertIn("CREATE TABLE", linhas[0])

    def test_obter_linhas_resolve_boot_inf_classes_em_fat_jar(self):
        from unittest.mock import MagicMock

        jar = criar_jar_temporario(
            {
                "BOOT-INF/classes/application.yml": b"server:\n  port: 8080\n",
                "BOOT-INF/classes/com/app/Main.class": b"\xca\xfe\xba\xbe",
            }
        )
        self.addCleanup(lambda: os.path.exists(jar) and os.remove(jar))

        linhas_yml = self.diff_engine.obter_linhas(jar, "application.yml")
        self.assertIsNotNone(linhas_yml)
        self.assertIn("port: 8080", "".join(linhas_yml))

        descompilador_mock = MagicMock()
        descompilador_mock.descompilar.return_value = ["public class Main {}\n"]
        engine = MotorDiff(descompilador=descompilador_mock)
        linhas_cls = engine.obter_linhas(jar, "com/app/Main.class")
        self.assertEqual(linhas_cls, ["public class Main {}\n"])

    def test_obter_linhas_resolve_subdiretorios_e_subpacotes_java(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            raiz = Path(tmp_dir)
            pkg_dir = raiz / "src" / "main" / "java" / "com" / "app" / "api"
            pkg_dir.mkdir(parents=True)
            (pkg_dir / "ChapterController.java").write_text(
                "package com.app.api;\npublic class ChapterController {}\n",
                encoding="utf-8",
            )

            # 1. Passando pasta .../src
            linhas_src = self.diff_engine.obter_linhas(raiz / "src", "com/app/api/ChapterController.class")
            self.assertIsNotNone(linhas_src)
            self.assertIn("class ChapterController", "".join(linhas_src))

            # 2. Passando subpacote direto .../com/app/api
            linhas_pkg = self.diff_engine.obter_linhas(pkg_dir, "com/app/api/ChapterController.class")
            self.assertIsNotNone(linhas_pkg)
            self.assertIn("class ChapterController", "".join(linhas_pkg))

    def test_rejeita_path_traversal_em_diretorio(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            raiz = Path(tmp_dir) / "repo"
            raiz.mkdir()
            segredo = Path(tmp_dir) / "segredo.txt"
            segredo.write_text("TOP_SECRET\n", encoding="utf-8")

            self.assertIsNone(self.diff_engine.obter_linhas(raiz, "../segredo.txt"))
            self.assertIsNone(self.diff_engine.obter_linhas(raiz, str(segredo.resolve())))

    def test_zip_bomb_limite_tamanho_propagado(self):
        from safepatch.config.configuracoes import ConfiguracoesSafePatch
        from safepatch.domain.excecoes import LimiteTamanhoExcedidoError

        jar = criar_jar_temporario({"grande.txt": "A" * 512})
        self.addCleanup(lambda: os.path.exists(jar) and os.remove(jar))

        cfg = ConfiguracoesSafePatch(tamanho_maximo_descompactado=128)
        engine = MotorDiff(configuracoes=cfg)
        with self.assertRaises(LimiteTamanhoExcedidoError):
            engine.obter_linhas(jar, "grande.txt")

    def test_simetria_java_base_contra_jar_alvo_e_rglob_workspace(self):
        from unittest.mock import MagicMock

        with tempfile.TemporaryDirectory() as tmp_dir:
            raiz = Path(tmp_dir)
            # Estrutura multi-módulo para acionar rglob (passo 2.3) + classes/target (passo 2.4)
            mod_java = raiz / "backend" / "module-a" / "src" / "main" / "java" / "com" / "app" / "Demo.java"
            mod_java.parent.mkdir(parents=True)
            mod_java.write_text(
                "package com.app;\n\npublic class Demo {\n    public int ok() {\n        return 1;\n    }\n}\n",
                encoding="utf-8",
            )
            mod_cls = raiz / "target" / "classes" / "com" / "app" / "Compilado.class"
            mod_cls.parent.mkdir(parents=True)
            mod_cls.write_bytes(b"\xca\xfe\xba\xbe")

            jar_alvo = criar_jar_temporario({"BOOT-INF/classes/com/app/Demo.class": b"\xca\xfe\xba\xbe"})
            self.addCleanup(lambda: os.path.exists(jar_alvo) and os.remove(jar_alvo))

            descomp_mock = MagicMock()
            descomp_mock.java_cmd = "java"
            descomp_mock.descompilar.return_value = [
                "package com.app;\n",
                "public class Demo {\n",
                "    public int ok() {\n",
                "        return this.hashCode();\n",
                "    }\n",
                "}\n",
            ]
            descomp_mock.descompilar_lote.return_value = {}
            engine = MotorDiff(descompilador=descomp_mock)

            # Simetria: .java na base (subdiretório multi-módulo) vs .jar no alvo
            linhas_diff = engine.diff_modificado(raiz / "backend", jar_alvo, "com/app/Demo.class")
            txt = "".join(linhas_diff)
            self.assertIn("--- a/module-a/src/main/java/com/app/Demo.java", txt)
            self.assertIn("+++ b/com/app/Demo.class (descompilado)", txt)
            self.assertIn("-        return 1;", txt)
            self.assertIn("+        return hashCode();", txt)

            # Pré-aquecimento aciona descompilar_lote apenas para .class
            engine.pre_aquecer_descompilacao(jar_alvo, ["com/app/Demo.class", "app.yml"])
            descomp_mock.descompilar_lote.assert_called_once_with(jar_alvo, ["com/app/Demo.class"])

            # Resolução de .class sob target/
            linhas_cls = engine.obter_linhas(raiz / "target", "com/app/Compilado.class")
            self.assertIsNotNone(linhas_cls)

            # Resolução de .class em subdiretório qualquer via rglob (passo 2.4)
            outro_cls = raiz / "custom" / "sub" / "com" / "app" / "Avulso.class"
            outro_cls.parent.mkdir(parents=True)
            outro_cls.write_bytes(b"\xca\xfe\xba\xbe")
            self.assertIsNotNone(engine.obter_linhas(raiz / "custom", "com/app/Avulso.class"))

    def test_extrair_texto_latin1_binario_e_dir_texto(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            raiz = Path(tmp_dir)
            (raiz / "cfg.txt").write_text("config=ok\n", encoding="utf-8")
            linhas_dir = self.diff_engine.obter_linhas(raiz, "cfg.txt")
            self.assertEqual(linhas_dir, ["config=ok\n"])

            jar = criar_jar_temporario(
                {
                    "latin.txt": "coração".encode("latin-1"),
                    "bin.dat": b"\x00\x01\x02\x03",
                }
            )
            self.addCleanup(lambda: os.path.exists(jar) and os.remove(jar))
            self.assertEqual(self.diff_engine.obter_linhas(jar, "latin.txt"), ["coração\n"])
            self.assertIsNone(self.diff_engine.obter_linhas(jar, "bin.dat"))

            # Arquivo .java isolado na base vs .jar no alvo + main/resources
            java_iso = raiz / "Demo.java"
            java_iso.write_text("public class Demo { int x = 1; }\n", encoding="utf-8")
            (raiz / "main" / "resources").mkdir(parents=True)
            (raiz / "main" / "resources" / "msg.properties").write_text("k=v\n", encoding="utf-8")
            self.assertIsNotNone(self.diff_engine.obter_linhas(raiz, "msg.properties"))
            diff_iso = "".join(self.diff_engine.diff_modificado(java_iso, jar, "latin.txt"))
            self.assertIn("--- a/Demo.java", diff_iso)

    def test_obter_linhas_valida_limite_tamanho_para_java_em_disco(self):
        from safepatch.config.configuracoes import ConfiguracoesSafePatch
        from safepatch.domain.excecoes import LimiteTamanhoExcedidoError

        engine_lim = MotorDiff(configuracoes=ConfiguracoesSafePatch(tamanho_maximo_descompactado=20))
        with tempfile.TemporaryDirectory() as tmp:
            java_file = Path(tmp) / "Grande.java"
            java_file.write_text("public class Grande { int a = 1234567890; }\n", encoding="utf-8")
            with self.assertRaises(LimiteTamanhoExcedidoError):
                engine_lim.obter_linhas(java_file, "Grande.class")
            with self.assertRaises(LimiteTamanhoExcedidoError):
                engine_lim.obter_linhas(Path(tmp), "Grande.java")


    def test_diff_modificado_usa_caminho_origem_customizado_e_bloqueia_traversal(self):
        from pathlib import Path
        import tempfile
        import zipfile
        from safepatch.infrastructure.diff.motor_diff import MotorDiff

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            jar_base = root / "base.jar"
            with zipfile.ZipFile(jar_base, "w") as zf:
                zf.writestr("BOOT-INF/classes/com/acme/Custom.txt", "linha=1\n")

            dir_alvo = root / "ws"
            arq_custom = dir_alvo / "pasta_incomum" / "sub" / "Custom.txt"
            arq_custom.parent.mkdir(parents=True)
            arq_custom.write_text("linha=2\n", encoding="utf-8")

            motor = MotorDiff()
            linhas = motor.diff_modificado(
                jar_base,
                dir_alvo,
                "BOOT-INF/classes/com/acme/Custom.txt",
                caminho_interno_alvo="com/acme/Custom.txt",
                caminho_origem_alvo="pasta_incomum/sub/Custom.txt",
            )
            txt = "".join(linhas)
            self.assertIn("-linha=1", txt)
            self.assertIn("+linha=2", txt)

            # caminho_origem malicioso com traversal é ignorado com segurança
            linhas_trav = motor.obter_linhas(
                dir_alvo,
                "com/acme/Custom.txt",
                caminho_origem="../../fora.txt",
            )
            self.assertIsNone(linhas_trav)


if __name__ == "__main__":
    unittest.main()
