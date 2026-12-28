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


if __name__ == "__main__":
    unittest.main()
