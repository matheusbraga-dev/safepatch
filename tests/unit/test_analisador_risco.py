"""Testes unitários para Análise de Risco e Impacto (breaking changes, configs e dependências)."""

import io
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from safepatch.domain.modelos import (
    ArquivoInfo,
    ArquivoModificadoInfo,
    RelatorioComparacao,
    normalizar_nivel_risco,
)
from safepatch.infrastructure.diff.motor_diff import MotorDiff
from safepatch.infrastructure.risco.analisador_assinaturas_java import (
    detectar_breaking_changes_java,
)
from safepatch.infrastructure.risco.analisador_configs_e_deps import (
    comparar_configs_sem_segredos,
)
from safepatch.infrastructure.risco.analisador_risco import AnalisadorRiscoPacote
from safepatch.infrastructure.sistema_arquivos.seguranca_caminhos import (
    ler_entrada_zip_para_spool,
    ler_entrada_zip_segura,
    validar_caminho_interno_zip,
)
from safepatch.shared.sanitizacao import mascarar_uri_ssh, sanitizar_texto_console


def _criar_jar_bytes(entradas: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for nome, conteudo in entradas.items():
            zf.writestr(nome, conteudo)
    return buf.getvalue()


class TestAnalisadorAssinaturasJava(unittest.TestCase):
    def test_detecta_breaking_changes_e_ignora_nomes_sinteticos_cfr(self):
        base = [
            "package com.ex;\n",
            "public class PedidoService implements Serializable {\n",
            "    public PedidoService(Long id) {}\n",
            "    public BigDecimal calcular(Long id, Map<String, Integer> itens) { return null; }\n",
            "    public String manter(Long id) { return \"ok\"; }\n",
            "    public int campoPublico;\n",
            "}\n",
        ]
        # Nome de parâmetro diferente ('l' e 'map') NÃO deve gerar falso positivo em manter()
        alvo = [
            "package com.ex;\n",
            "public class PedidoService {\n",
            "    public PedidoService(String codigo) {}\n",
            "    public Double calcular(Long l, Map<String, Integer> map) { return 0.0; }\n",
            "    public String manter(Long l) { return \"ok\"; }\n",
            "}\n",
        ]
        achados = detectar_breaking_changes_java("com/ex/PedidoService.java", base, alvo)
        titulos = [a.titulo for a in achados]
        self.assertTrue(any("Interface removida" in t and "Serializable" in t for t in titulos))
        self.assertTrue(any("Construtor public removido" in t for t in titulos))
        self.assertTrue(any("Tipo de retorno/campo alterado em calcular" in t for t in titulos))
        self.assertTrue(any("Campo public removido" in t for t in titulos))
        self.assertFalse(any("manter" in (a.detalhe + a.titulo) for a in achados))

    def test_scanner_java_linear_com_entrada_grande(self):
        # Garante desempenho O(n) mesmo com linha longa sem '{' final (sem ReDoS)
        base = ["public class Big {\n", "    public void ok() {}\n", "}\n"]
        alvo = ["public class Big {\n", "    public static final " + ("a " * 2000) + "\n", "}\n"]
        achados = detectar_breaking_changes_java("Big.java", base, alvo)
        self.assertEqual(len(achados), 1)
        self.assertEqual(achados[0].nivel, "critico")


class TestAnalisadorConfigsEDependencias(unittest.TestCase):
    def test_configs_key_only_nunca_expõem_segredos_e_bloqueiam_xxe(self):
        prop_base = "spring.datasource.url=jdbc:postgresql://u:SenhaProd123@db:5432/app\nspring.datasource.password=SegredoUltra99\nmanter=1\n"
        prop_alvo = "spring.datasource.url=jdbc:postgresql://u:SenhaProd123@db:5432/app2\nnova.chave=ValorNovoSecret\nmanter=1\n"
        achados_prop = comparar_configs_sem_segredos("application.properties", prop_base, prop_alvo)
        texto_total = " ".join(f"{a.titulo} {a.detalhe}" for a in achados_prop)
        self.assertIn("spring.datasource.password", texto_total)
        self.assertIn("spring.datasource.url", texto_total)
        self.assertIn("nova.chave", texto_total)
        self.assertNotIn("SenhaProd123", texto_total)
        self.assertNotIn("SegredoUltra99", texto_total)
        self.assertNotIn("ValorNovoSecret", texto_total)

        yml_base = "server:\n  port: 8080\nauth:\n  jwt-secret: TokenSuperSecreto\n"
        yml_alvo = "server:\n  port: 9090\n"
        achados_yml = comparar_configs_sem_segredos("application.yml", yml_base, yml_alvo)
        txt_yml = " ".join(f"{a.titulo} {a.detalhe}" for a in achados_yml)
        self.assertIn("auth.jwt-secret", txt_yml)
        self.assertIn("server.port", txt_yml)
        self.assertNotIn("TokenSuperSecreto", txt_yml)

        xml_xxe = '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><root>&xxe;</root>'
        achados_xxe = comparar_configs_sem_segredos("logback.xml", "<root/>", xml_xxe)
        self.assertEqual(achados_xxe[0].nivel, "critico")
        self.assertIn("xml_doctype_ou_entidade_bloqueado", achados_xxe[0].titulo)

    def test_mascaramento_jdbc_redis_amqp_e_sanitizacao_console_e_zip(self):
        self.assertEqual(
            mascarar_uri_ssh("jdbc:postgresql://admin:S3cr3t!@db.local:5432/prod"),
            "jdbc:postgresql://admin:***@db.local:5432/prod",
        )
        self.assertEqual(
            mascarar_uri_ssh("redis://:RedisPass@cache.local:6379/0"),
            "redis://:***@cache.local:6379/0",
        )
        self.assertEqual(sanitizar_texto_console("lib\x1b[31m-evil\n.jar"), "lib-evil .jar")
        self.assertFalse(validar_caminho_interno_zip("../../evil.jar"))
        self.assertFalse(validar_caminho_interno_zip("/etc/passwd"))
        self.assertTrue(validar_caminho_interno_zip("BOOT-INF/lib/core-1.0.jar"))

    def test_dependencias_boot_inf_lib_e_corrompido(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            jar_v1 = tmp_path / "app-v1.jar"
            jar_v2 = tmp_path / "app-v2.jar"

            dep_jackson_1 = _criar_jar_bytes({
                "META-INF/maven/com.fasterxml/jackson-core/pom.properties": "groupId=com.fasterxml\nartifactId=jackson-core\nversion=1.5.0\n"
            })
            dep_jackson_2 = _criar_jar_bytes({
                "META-INF/maven/com.fasterxml/jackson-core/pom.properties": "groupId=com.fasterxml\nartifactId=jackson-core\nversion=2.0.0\n"
            })
            dep_slf4j_1 = _criar_jar_bytes({"META-INF/MANIFEST.MF": "Implementation-Version: 2.0.1\n"})
            dep_slf4j_2 = _criar_jar_bytes({"META-INF/MANIFEST.MF": "Implementation-Version: 2.0.2\n"})

            with zipfile.ZipFile(jar_v1, "w") as z1:
                z1.writestr("BOOT-INF/lib/jackson-core-1.5.0.jar", dep_jackson_1)
                z1.writestr("BOOT-INF/lib/slf4j-api-2.0.1.jar", dep_slf4j_1)
                z1.writestr("BOOT-INF/lib/antiga-1.0.0.jar", b"corrompido")
                z1.writestr("db/migration/V1__init.sql", "CREATE TABLE a(id INT);\n")

            with zipfile.ZipFile(jar_v2, "w") as z2:
                z2.writestr("BOOT-INF/lib/jackson-core-2.0.0.jar", dep_jackson_2)
                z2.writestr("BOOT-INF/lib/slf4j-api-2.0.2.jar", dep_slf4j_2)
                z2.writestr("BOOT-INF/lib/nova-1.0.0.jar", _criar_jar_bytes({"META-INF/MANIFEST.MF": "Implementation-Version: 1.0.0\n"}))
                z2.writestr("db/migration/V1__init.sql", "CREATE TABLE a(id BIGINT);\n")

            relatorio = RelatorioComparacao(
                pacote_base="app-v1.jar",
                pacote_alvo="app-v2.jar",
                adicionados=[
                    ArquivoInfo("BOOT-INF/lib/jackson-core-2.0.0.jar", "ha1", len(dep_jackson_2)),
                    ArquivoInfo("BOOT-INF/lib/slf4j-api-2.0.2.jar", "ha2", len(dep_slf4j_2)),
                    ArquivoInfo("BOOT-INF/lib/nova-1.0.0.jar", "ha3", 100),
                ],
                removidos=[
                    ArquivoInfo("BOOT-INF/lib/jackson-core-1.5.0.jar", "hb1", len(dep_jackson_1)),
                    ArquivoInfo("BOOT-INF/lib/slf4j-api-2.0.1.jar", "hb2", len(dep_slf4j_1)),
                    ArquivoInfo("BOOT-INF/lib/antiga-1.0.0.jar", "hb3", 10),
                ],
                modificados=[
                    ArquivoModificadoInfo(
                        "db/migration/V1__init.sql",
                        ArquivoInfo("db/migration/V1__init.sql", "hs1", 25),
                        ArquivoInfo("db/migration/V1__init.sql", "hs2", 28),
                    )
                ],
            )

            analisador = AnalisadorRiscoPacote(diferenciador=MotorDiff())
            resumo = analisador.analisar(relatorio, caminho_base=jar_v1, caminho_alvo=jar_v2)

            self.assertEqual(resumo.nivel_geral, "alto")
            self.assertEqual(len(resumo.dependencias), 4)
            dep_j = next(d for d in resumo.dependencias if d.nome_artefato == "jackson-core")
            self.assertEqual(dep_j.status, "atualizada")
            self.assertEqual(dep_j.tipo_bump, "major")
            self.assertEqual(dep_j.nivel_risco, "alto")
            dep_s = next(d for d in resumo.dependencias if d.nome_artefato == "slf4j-api")
            self.assertEqual(dep_s.tipo_bump, "patch")
            self.assertEqual(dep_s.nivel_risco, "baixo")
            self.assertTrue(resumo.atinge_nivel("alto"))
            self.assertFalse(resumo.atinge_nivel("critico"))

    def test_degradacao_graciosa_sem_arquivos_em_disco(self):
        rel = RelatorioComparacao(
            pacote_base="v1.jar",
            pacote_alvo="v2.jar",
            removidos=[ArquivoInfo("com/ex/OldService.class", "h1", 50)],
        )
        res = AnalisadorRiscoPacote().analisar(rel, caminho_base="inexistente_1.jar", caminho_alvo="inexistente_2.jar", analise_profunda=True)
        self.assertEqual(res.nivel_geral, "alto")
        self.assertEqual(normalizar_nivel_risco("HIGH"), "alto")

    def test_spool_zip_compativel_python310_sem_seekable(self):
        class _FakeSpoolPy310:
            def __init__(self, max_size=0, mode="w+b"):
                self._buf = io.BytesIO()
            def write(self, data):
                return self._buf.write(data)
            def read(self, n=-1):
                return self._buf.read(n)
            def seek(self, offset, whence=0):
                return self._buf.seek(offset, whence)
            def tell(self):
                return self._buf.tell()
            def close(self):
                self._buf.close()

        jar_interno = _criar_jar_bytes({"META-INF/MANIFEST.MF": "Implementation-Version: 3.1.0\n"})
        jar_externo = _criar_jar_bytes({"BOOT-INF/lib/demo-3.1.0.jar": jar_interno})
        with zipfile.ZipFile(io.BytesIO(jar_externo), "r") as zf_outer:
            with patch(
                "safepatch.infrastructure.sistema_arquivos.seguranca_caminhos.tempfile.SpooledTemporaryFile",
                _FakeSpoolPy310,
            ):
                spool = ler_entrada_zip_para_spool(zf_outer, ["BOOT-INF/lib/demo-3.1.0.jar"], "demo.jar", 1024 * 1024)
        self.assertIsNotNone(spool)
        assert spool is not None
        try:
            self.assertTrue(spool.seekable())
            with zipfile.ZipFile(spool, "r") as zf_in:
                conteudo = ler_entrada_zip_segura(zf_in, ["META-INF/MANIFEST.MF"], "MANIFEST.MF", 65536)
                self.assertIn(b"3.1.0", conteudo)
        finally:
            spool.close()

    def test_nao_vaza_flag_analise_profunda_entre_arquivos_java(self):
        from unittest.mock import MagicMock
        from safepatch.domain.modelos import ArquivoModificadoInfo

        rel = RelatorioComparacao(
            pacote_base="v1.jar",
            pacote_alvo="v2.jar",
            modificados=[
                ArquivoModificadoInfo("com/ex/A.class", ArquivoInfo("com/ex/A.class", "1", 10), ArquivoInfo("com/ex/A.class", "2", 12)),
                ArquivoModificadoInfo("com/ex/B.class", ArquivoInfo("com/ex/B.class", "3", 10), ArquivoInfo("com/ex/B.class", "4", 12)),
            ],
        )
        diff_mock = MagicMock()
        diff_mock.obter_linhas.side_effect = [
            ["package com.ex;\npublic class A { public void ok() {} }\n"],
            ["package com.ex;\npublic class A { public void ok() {} }\n"],
            None,
            None,
        ]
        with tempfile.TemporaryDirectory() as tmp:
            j1 = Path(tmp) / "v1.jar"
            j2 = Path(tmp) / "v2.jar"
            j1.write_bytes(b"PK")
            j2.write_bytes(b"PK")
            res = AnalisadorRiscoPacote(diferenciador=diff_mock).analisar(
                rel, caminho_base=j1, caminho_alvo=j2, analise_profunda=True
            )
        achado_a = next(a for a in res.achados if a.caminho == "com/ex/A.class")
        achado_b = next(a for a in res.achados if a.caminho == "com/ex/B.class")
        self.assertIn("Alteração compatível", achado_a.titulo)
        self.assertEqual(achado_b.titulo, "Código Java modificado")


class TestNovasMetricasRiscoEGuards(unittest.TestCase):
    def test_extrair_imports_anotacoes_e_chaves_em_anotacao(self):
        from safepatch.infrastructure.risco.analisador_assinaturas_java import (
            extrair_anotacoes_java,
            extrair_contrato_java,
            extrair_imports_java,
        )

        linhas = [
            "package com.acme;\n",
            "// import fake.Comentado;\n",
            "import java.util.List;\n",
            "import static org.acme.Helper.util;\n",
            "import\n",
            "    com.terceiro.Cliente;\n",
            "@RestController\n",
            '@RequestMapping(value = {"/a", "/b"})\n',
            "public @interface IgnorarInterface {}\n",
            "public class Demo {\n",
            '    private String s = "import fake.InString; email@Autowired";\n',
            '    @org.springframework.beans.factory.annotation.Value("${db.secret}")\n',
            "    private String prop;\n",
            "    @Autowired\n",
            "    public String executar() { return s; }\n",
            "}\n",
        ]

        imports = extrair_imports_java(linhas)
        self.assertIn((False, "java.util.List"), imports)
        self.assertIn((True, "org.acme.Helper.util"), imports)
        self.assertIn((False, "com.terceiro.Cliente"), imports)
        self.assertNotIn((False, "fake.Comentado"), imports)
        self.assertNotIn((False, "fake.InString"), imports)

        anots = extrair_anotacoes_java(linhas)
        self.assertEqual(anots, {"RestController", "Value", "Autowired"})
        self.assertFalse(any("db.secret" in a for a in anots))

        contrato = extrair_contrato_java(
            linhas[:8]
            + [
                "public class Demo {\n",
                '    private String tb = """\n',
                '        aspas " isoladas e } sem quebrar contrato\n',
                '    """;\n',
                '    public String executar() { return "ok"; }\n',
                "}\n",
            ]
        )
        self.assertIsNotNone(contrato)
        self.assertTrue(any("executar" in k for k in contrato.membros))

    def test_novo_import_externo_critico_e_stdlib_medio(self):
        from pathlib import Path
        import tempfile
        from unittest.mock import MagicMock
        from safepatch.domain.modelos import ArquivoInfo, ArquivoModificadoInfo, RelatorioComparacao
        from safepatch.infrastructure.risco.analisador_risco import AnalisadorRiscoPacote

        with tempfile.TemporaryDirectory() as tmp:
            base_f = Path(tmp) / "v1.jar"
            alvo_f = Path(tmp) / "v2.jar"
            base_f.write_bytes(b"PK")
            alvo_f.write_bytes(b"PK")

            linhas_b = [
                "package com.app;\n",
                "import com.legado.*;\n",
                "public class Svc { public void run() {} }\n",
            ]
            # com.legado.Item é coberto pelo wildcard da base; com.externo.Api e static org.x.U.go são críticos
            linhas_a = [
                "package com.app;\n",
                "import com.legado.Item;\n",
                "import com.externo.Api;\n",
                "import static org.x.U.go;\n",
                "public class Svc { public void run() {} }\n",
            ]
            diff_mock = MagicMock()
            diff_mock.obter_linhas.side_effect = [linhas_b, linhas_a]

            rel = RelatorioComparacao(
                pacote_base=str(base_f),
                pacote_alvo=str(alvo_f),
                modificados=[
                    ArquivoModificadoInfo(
                        "com/app/Svc.class",
                        ArquivoInfo("com/app/Svc.class", "h1", 10),
                        ArquivoInfo("com/app/Svc.class", "h2", 20),
                    )
                ],
            )
            res = AnalisadorRiscoPacote(diferenciador=diff_mock).analisar(
                rel, caminho_base=base_f, caminho_alvo=alvo_f, analise_profunda=True
            )
            self.assertEqual(res.nivel_geral, "critico")
            ach_imp = [a for a in res.achados if a.categoria == "dependencia_codigo"]
            self.assertEqual(len(ach_imp), 1)
            self.assertEqual(ach_imp[0].nivel, "critico")
            self.assertIn("com.externo.Api", ach_imp[0].detalhe or "")
            self.assertNotIn("com.legado.Item", ach_imp[0].detalhe or "")

            # Apenas import java.* novo gera médio
            diff_std = MagicMock()
            diff_std.obter_linhas.side_effect = [
                ["package com.app;\npublic class Svc {}\n"],
                ["package com.app;\nimport java.util.List;\npublic class Svc {}\n"],
            ]
            res_std = AnalisadorRiscoPacote(diferenciador=diff_std).analisar(
                rel, caminho_base=base_f, caminho_alvo=alvo_f, analise_profunda=True
            )
            self.assertEqual(res_std.nivel_geral, "medio")
            self.assertEqual(res_std.achados[0].categoria, "dependencia_codigo")

    def test_metrica_adicoes_java_classe_adicionada_membros_di_e_linhas(self):
        from pathlib import Path
        import tempfile
        from unittest.mock import MagicMock
        from safepatch.domain.modelos import ArquivoInfo, ArquivoModificadoInfo, RelatorioComparacao
        from safepatch.infrastructure.risco.analisador_risco import AnalisadorRiscoPacote

        with tempfile.TemporaryDirectory() as tmp:
            b = Path(tmp) / "v1.jar"
            a = Path(tmp) / "v2.jar"
            b.write_bytes(b"PK")
            a.write_bytes(b"PK")

            # Classe adicionada com DI + import externo + >=15 linhas -> crítico + alto
            nova_linhas = [
                "package com.app;\n",
                "import org.springframework.stereotype.Service;\n",
                "@Service\n",
                "public class NovoSvc {\n",
            ] + [f"    int x{i} = {i};\n" for i in range(15)] + ["}\n"]
            diff_add = MagicMock()
            diff_add.obter_linhas.return_value = nova_linhas
            rel_add = RelatorioComparacao(
                pacote_base=str(b),
                pacote_alvo=str(a),
                adicionados=[ArquivoInfo("com/app/NovoSvc.class", "hx", 100)],
            )
            res_add = AnalisadorRiscoPacote(diferenciador=diff_add).analisar(
                rel_add, caminho_base=b, caminho_alvo=a, analise_profunda=True
            )
            self.assertEqual(res_add.nivel_geral, "critico")
            self.assertTrue(any(ac.nivel == "alto" and ac.categoria == "codigo" for ac in res_add.achados))

            # Modificado adicionando 18 linhas dentro do método -> alto
            linhas_mb = ["package com.app;\n", "public class Big {\n", "    public void run() {\n", "    }\n", "}\n"]
            linhas_ma = (
                ["package com.app;\n", "public class Big {\n", "    public void run() {\n"]
                + [f"        int v{i} = {i};\n" for i in range(18)]
                + ["    }\n", "}\n"]
            )
            diff_mod = MagicMock()
            diff_mod.obter_linhas.side_effect = [linhas_mb, linhas_ma]
            rel_mod = RelatorioComparacao(
                pacote_base=str(b),
                pacote_alvo=str(a),
                modificados=[
                    ArquivoModificadoInfo(
                        "com/app/Big.class",
                        ArquivoInfo("com/app/Big.class", "h1", 10),
                        ArquivoInfo("com/app/Big.class", "h2", 200),
                    )
                ],
            )
            res_mod = AnalisadorRiscoPacote(diferenciador=diff_mod).analisar(
                rel_mod, caminho_base=b, caminho_alvo=a, analise_profunda=True
            )
            self.assertEqual(res_mod.nivel_geral, "alto")

    def test_configs_yaml_multilinha_properties_e_jar_adicionado_medio(self):
        from safepatch.infrastructure.risco.analisador_configs_e_deps import (
            _parsear_nome_artefato_jar,
            analisar_dependencias_aninhadas,
            comparar_configs_sem_segredos,
            extrair_chaves_properties,
            extrair_chaves_yaml,
        )

        # .properties ignora linhas sem '=' ou ':'
        props = extrair_chaves_properties("texto solto sem separador\napp.name=ok\napp.port: 8080\n")
        self.assertNotIn("texto", props)
        self.assertIn("app.name", props)
        self.assertIn("app.port", props)

        # YAML bloco escalar '|' e escape \" mantendo sigilo
        yml_b = 'app:\n  esc: "a\\"b"\n  script: |\n    echo SEG_1\n'
        yml_a = 'app:\n  esc: "a\\"b"\n  script: |\n    echo SEG_2\n'
        chaves_y = extrair_chaves_yaml(yml_b)
        self.assertIn("app.script", chaves_y)
        self.assertNotIn("echo SEG_1", chaves_y)
        ach_yml = comparar_configs_sem_segredos("application.yml", yml_b, yml_a)
        self.assertEqual(len(ach_yml), 1)
        self.assertEqual(ach_yml[0].nivel, "medio")
        self.assertNotIn("SEG_2", (ach_yml[0].detalhe or ""))

        # JAR longo seguro
        nome, ver = _parsear_nome_artefato_jar(("a" * 600) + "-1.2.3.jar")
        self.assertEqual(len(nome), 512)
        self.assertIsNone(ver)

        # JAR adicionado agora tem nível médio
        deps, ach_deps = analisar_dependencias_aninhadas(
            ["BOOT-INF/lib/nova-1.0.0.jar"], [], [], None, None
        )
        self.assertEqual(deps[0].nivel_risco, "medio")
        self.assertEqual(ach_deps[0].nivel, "medio")

    def test_texto_geral_extenso_e_orcamento_global_classes(self):
        from pathlib import Path
        import tempfile
        from unittest.mock import MagicMock
        from safepatch.domain.modelos import ArquivoInfo, ArquivoModificadoInfo, RelatorioComparacao
        from safepatch.infrastructure.risco.analisador_risco import (
            AnalisadorRiscoPacote,
            _MAX_ARQUIVO_RISCO_JAVA,
            _MAX_CLASSES_RISCO,
        )

        with tempfile.TemporaryDirectory() as tmp:
            b = Path(tmp) / "v1.zip"
            a = Path(tmp) / "v2.zip"
            b.write_bytes(b"PK")
            a.write_bytes(b"PK")

            diff_txt = [f"+linha secreta {i}\n" for i in range(18)]
            mods = [
                ArquivoModificadoInfo(
                    f"com/app/C{i}.class",
                    ArquivoInfo(f"com/app/C{i}.class", "h1", 10),
                    ArquivoInfo(f"com/app/C{i}.class", "h2", 20),
                )
                for i in range(_MAX_CLASSES_RISCO + 2)
            ]
            mods.append(
                ArquivoModificadoInfo(
                    "docs/notas.txt",
                    ArquivoInfo("docs/notas.txt", "t1", 10),
                    ArquivoInfo("docs/notas.txt", "t2", 200),
                )
            )
            adds = [
                ArquivoInfo(f"com/app/Add{i}.class", f"ha{i}", 10)
                for i in range(3)
            ]
            adds.append(
                ArquivoInfo(
                    "com/app/Gigante.java",
                    "hg",
                    _MAX_ARQUIVO_RISCO_JAVA + 100,
                    caminho_origem="com/app/Gigante.java",
                )
            )
            diff_mock = MagicMock()
            diff_mock.obter_linhas.return_value = ["package com.app;\npublic class C {}\n"]
            rel = RelatorioComparacao(
                pacote_base=str(b),
                pacote_alvo=str(a),
                modificados=mods,
                adicionados=adds,
                diffs_precomputados={"docs/notas.txt": diff_txt},
            )
            res = AnalisadorRiscoPacote(diferenciador=diff_mock).analisar(
                rel, caminho_base=b, caminho_alvo=a, analise_profunda=True
            )
            ach_txt = [x for x in res.achados if x.caminho == "docs/notas.txt"]
            self.assertEqual(len(ach_txt), 1)
            self.assertEqual(ach_txt[0].nivel, "medio")
            self.assertNotIn("secreta", ach_txt[0].detalhe or "")
            # Todas as classes adicionadas fora do orçamento continuam recebendo achado médio (nunca 0 achados)
            for i in range(3):
                ach_add = [x for x in res.achados if x.caminho == f"com/app/Add{i}.class"]
                self.assertEqual(len(ach_add), 1)
                self.assertEqual(ach_add[0].nivel, "medio")
            # .java gigante é rejeitado antes de chamar obter_linhas
            ach_gig = [x for x in res.achados if x.caminho == "com/app/Gigante.java"]
            self.assertEqual(len(ach_gig), 1)
            self.assertEqual(ach_gig[0].nivel, "medio")
            self.assertLessEqual(diff_mock.obter_linhas.call_count, _MAX_CLASSES_RISCO * 2)

    def test_xml_profundidade_anti_dos_yaml_alias_lista_e_campo_java_com_chaves(self):
        from safepatch.infrastructure.risco.analisador_assinaturas_java import extrair_contrato_java
        from safepatch.infrastructure.risco.analisador_configs_e_deps import (
            _ConfigInvalidaError,
            extrair_chaves_yaml,
            extrair_chaves_xml,
        )
        from safepatch.infrastructure.risco.analisador_risco import _eh_seguranca

        xml_profundo = ("<a>" * 70) + "x" + ("</a>" * 70)
        with self.assertRaises(_ConfigInvalidaError):
            extrair_chaves_xml(xml_profundo)

        with self.assertRaises(_ConfigInvalidaError):
            extrair_chaves_yaml("itens:\n  - *alias_externo\n")

        self.assertTrue(_eh_seguranca("config/secrets.yml"))
        self.assertTrue(_eh_seguranca(".ssh/id_rsa"))

        contrato = extrair_contrato_java([
            "package com.acme;\n",
            "public class Holder {\n",
            "    public final Runnable task = () -> { run(); };\n",
            "    public void ok() {}\n",
            "}\n",
        ])
        self.assertIsNotNone(contrato)
        self.assertIn("field:task", contrato.membros)
        self.assertIn("method:ok()", contrato.membros)


if __name__ == "__main__":
    unittest.main()
