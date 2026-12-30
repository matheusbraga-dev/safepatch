"""Testes unitários para o normalizador de código Java e remoção de cabeçalhos CFR."""

import unittest
from safepatch.shared.normalizador_java import (
    candidatos_caminho_interno,
    extrair_declaracao_pacote,
    normalizar_codigo_java,
    remover_cabecalho_cfr,
    remover_prefixo_container_java,
    sao_codigos_java_equivalentes,
)


class TestNormalizadorJava(unittest.TestCase):
    def test_extrair_declaracao_pacote(self):
        codigo_com_pacote = """
        /* Licença MIT */
        package com.empresa.sistema.service;

        public class MeuServico {}
        """
        self.assertEqual(extrair_declaracao_pacote(codigo_com_pacote), "com.empresa.sistema.service")

        codigo_espacado = "package   org.exemplo.dto   ; \n public class Dto {}"
        self.assertEqual(extrair_declaracao_pacote(codigo_espacado), "org.exemplo.dto")

        codigo_default = "public class DefaultPackageClass {}"
        self.assertEqual(extrair_declaracao_pacote(codigo_default), "")

    def test_normalizar_codigo_java_remove_comentarios_e_espacos(self):
        codigo = """
        package com.exemplo;

        /**
         * Javadoc da classe
         */
        public class Exemplo {
            // Comentário de linha
            private int valor = 10; /* Comentário inline */

            public void test() {
                // Outro comentário
            }
        }
        """
        normalizado = normalizar_codigo_java(codigo)
        self.assertNotIn("Javadoc da classe", normalizado)
        self.assertNotIn("Comentário de linha", normalizado)
        self.assertNotIn("Comentário inline", normalizado)
        self.assertIn("public class Exemplo {", normalizado)
        self.assertIn("private int valor = 10;", normalizado)

    def test_remover_cabecalho_cfr(self):
        linhas_cfr = [
            "/*\n",
            " * Decompiled with CFR 0.152.\n",
            " */\n",
            "\n",
            "package com.exemplo;\n",
            "\n",
            "public class A {}\n",
        ]
        limpo = remover_cabecalho_cfr(linhas_cfr)
        self.assertEqual(limpo[0], "package com.exemplo;\n")
        self.assertEqual(limpo[2], "public class A {}\n")

        linhas_sem_cfr = ["package com.exemplo;\n", "public class B {}\n"]
        self.assertEqual(remover_cabecalho_cfr(linhas_sem_cfr), linhas_sem_cfr)

    def test_sao_codigos_java_equivalentes(self):
        codigo_cfr = """
        /*
         * Decompiled with CFR.
         */
        package com.exemplo;

        public class Usuario {
            private String nome;

            public String getNome() {
                return this.nome;
            }
        }
        """
        codigo_humano = """
        package com.exemplo;

        // Classe de usuário do domínio
        public class Usuario {
            /* Nome do cliente */
            private String nome;

            public String getNome() {
                return this.nome;
            }
        }
        """
        codigo_alterado = """
        package com.exemplo;

        public class Usuario {
            private String nome;
            private String email;

            public String getNome() {
                return this.nome;
            }
        }
        """
        self.assertTrue(sao_codigos_java_equivalentes(codigo_cfr, codigo_humano))
        self.assertFalse(sao_codigos_java_equivalentes(codigo_cfr, codigo_alterado))

    def test_normalizar_com_bom_utf8(self):
        codigo_com_bom = "\ufeffpackage com.exemplo.dto;\n\npublic class TestDTO {}"
        self.assertEqual(extrair_declaracao_pacote(codigo_com_bom), "com.exemplo.dto")
        norm = normalizar_codigo_java(codigo_com_bom)
        self.assertFalse(norm.startswith("\ufeff"))
        self.assertTrue(norm.startswith("package com.exemplo.dto;"))

    def test_equivalencia_com_parametros_sinteticos_cfr(self):
        # CFR gera parâmetros l, string, string2
        codigo_descompilado = """
        package com.example.dto;
        public class UserDTO {
            private Long id;
            private String name;
            public UserDTO(Long l, String string) {
                this.id = l;
                this.name = string;
            }
            public void setId(Long l) {
                this.id = l;
            }
        }
        """
        # Humano escreve nomes reais: id, name
        codigo_humano = """
        \ufeffpackage com.example.dto;
        import java.io.Serializable;
        public class UserDTO {
            private Long id;
            private String name;
            // Construtor completo
            public UserDTO(Long id, String name) {
                this.id = id;
                this.name = name;
            }
            public void setId(Long id) {
                this.id = id;
            }
        }
        """
        self.assertTrue(sao_codigos_java_equivalentes(codigo_descompilado, codigo_humano))

    def test_equivalencia_java_record_multilinha_e_anotacao_value(self):
        codigo_cfr = """
        package com.project.dto;
        import com.fasterxml.jackson.annotation.JsonProperty;
        public record OverviewResponse(@JsonProperty(value="scope") String scope, @JsonProperty(value="window_days") int windowDays) {
        }
        """
        codigo_humano = """
        package com.project.dto;

        import com.fasterxml.jackson.annotation.JsonProperty;

        public record OverviewResponse(
                @JsonProperty("scope") String scope,
                @JsonProperty("window_days") int windowDays) {}
        """
        self.assertTrue(sao_codigos_java_equivalentes(codigo_cfr, codigo_humano))

    def test_remover_prefixo_container_e_candidatos(self):
        self.assertEqual(
            remover_prefixo_container_java("BOOT-INF/classes/com/app/Main.class"),
            "com/app/Main.class",
        )
        self.assertEqual(
            remover_prefixo_container_java("WEB-INF/classes/com/app/Main.class"),
            "com/app/Main.class",
        )
        self.assertEqual(
            candidatos_caminho_interno("com/app/Main.class"),
            [
                "com/app/Main.class",
                "BOOT-INF/classes/com/app/Main.class",
                "WEB-INF/classes/com/app/Main.class",
            ],
        )
        self.assertEqual(
            candidatos_caminho_interno("BOOT-INF/classes/com/app/Main.class"),
            ["BOOT-INF/classes/com/app/Main.class", "com/app/Main.class"],
        )

    def test_equivalencia_ruidos_cfr_unicode_anotacoes_duplicadas_encadeamento_e_if(self):
        codigo_cfr = """
        package com.app.api;
        import org.springframework.web.bind.annotation.RequestParam;
        public class DemoController {
            @GetMapping(value={"/{id}"})
            public ResponseEntity<String> get(@RequestParam(name="days", defaultValue="30") int days) {
                String msg = "campo \\u00e9 obrigat\\u00f3rio";
                if (msg == null) {
                    return null;
                }
                return ResponseEntity.status((HttpStatusCode)HttpStatus.CREATED).body((Object)msg);
            }
            public record Req(@NotNull(message="x") @JsonProperty("id") @NotNull(message="x") String id) {}
        }
        """
        codigo_humano = """
        package com.app.api;
        import org.springframework.web.bind.annotation.*;
        public class DemoController {
            @GetMapping("/{id}")
            public ResponseEntity<String> get(@RequestParam(name = "days", defaultValue = "30") int days) {
                String msg = "campo é obrigatório";
                if (msg == null) return null;
                return ResponseEntity.status(HttpStatus.CREATED)
                        .body(msg);
            }
            public record Req(@NotNull(message = "x") @JsonProperty("id") String id) {}
        }
        """
        self.assertTrue(sao_codigos_java_equivalentes(codigo_cfr, codigo_humano))

    def test_remover_prefixo_windows_e_escapes_em_anotacao(self):
        self.assertEqual(
            remover_prefixo_container_java(r"BOOT-INF\classes\com\app\Win.class"),
            "com/app/Win.class",
        )
        cfr = r'@Pattern(regexp="a\"b\\c", message="ok")' + "\npublic class Esc {}"
        human = r'@Pattern(regexp = "a\"b\\c", message = "ok")' + "\npublic class Esc {}"
        self.assertTrue(sao_codigos_java_equivalentes(cfr, human))


    def test_normalizar_linhas_para_diff_java_preserva_imports_e_urls_em_strings(self):
        from safepatch.shared.normalizador_java import (
            normalizar_codigo_java,
            normalizar_linhas_para_diff_java,
        )

        linhas = [
            "package com.acme;\n",
            "import com.acme.NovoModulo;\n",
            "// comentario real\n",
            "public class UrlDemo {\n",
            '    String endpoint = "https://api.exemplo.com//v1"; // pos-string\n',
            "}\n",
        ]

        linhas_diff = normalizar_linhas_para_diff_java(linhas)
        texto_diff = "".join(linhas_diff)
        self.assertIn("import com.acme.NovoModulo;", texto_diff)
        self.assertIn("https://api.exemplo.com//v1", texto_diff)
        self.assertNotIn("comentario real", texto_diff)
        self.assertNotIn("pos-string", texto_diff)

        semantica = normalizar_codigo_java("".join(linhas))
        self.assertNotIn("import com.acme.NovoModulo", semantica)
        self.assertIn("https://api.exemplo.com//v1", semantica)


if __name__ == "__main__":
    unittest.main()

