"""Testes unitários e de segurança para parser binário Java 17/21+ e fallback no AnalisadorRiscoPacote."""

import json
import struct
import unittest
from pathlib import Path
import tempfile

from safepatch.infrastructure.bytecode import LeitorBytecodeJava, LeitorClassFile
from safepatch.infrastructure.risco.analisador_risco import AnalisadorRiscoPacote
from tests.helpers import criar_jar_temporario


def _encode_mutf8_raw(texto: str) -> bytes:
    """Codifica ASCII/UTF-8 padrão como payload simples para fixtures CONSTANT_Utf8."""
    return texto.encode("utf-8")


class _ConstrutorClassfile:
    """Construtor determinístico de arquivos .class JVM válidos em puro-Python."""

    def __init__(
        self,
        *,
        major: int = 61,
        minor: int = 0,
        access_flags: int = 0x0021,
        this_class: str = "com/example/Demo",
        super_class: str = "java/lang/Object",
        interfaces: tuple[str, ...] = (),
        class_attrs: list[tuple[str, bytes]] | None = None,
        fields: list[tuple[int, str, str, list[tuple[str, bytes]]]] | None = None,
        methods: list[tuple[int, str, str, list[tuple[str, bytes]]]] | None = None,
        extra_classes: tuple[str, ...] = (),
    ):
        self.major = major
        self.minor = minor
        self.access_flags = access_flags
        self.cp: list[bytes] = []
        self._utf8_map: dict[str, int] = {}
        self._class_map: dict[str, int] = {}

        self.this_idx = self.add_class(this_class)
        self.super_idx = self.add_class(super_class) if super_class else 0
        self.interface_idxs = [self.add_class(i) for i in interfaces]
        for ec in extra_classes:
            self.add_class(ec)

        self.fields_encoded: list[bytes] = []
        self.methods_encoded: list[bytes] = []
        self.class_attrs: list[tuple[str, bytes]] = []
        for acc, nome, desc, attrs in fields or []:
            self.add_field(acc, nome, desc, attrs)
        for acc, nome, desc, attrs in methods or []:
            self.add_method(acc, nome, desc, attrs)
        for attr in class_attrs or []:
            self.class_attrs.append(attr)

    def add_field(self, acc: int, nome: str, desc: str, attrs: list[tuple[str, bytes]] | None = None) -> None:
        n_idx = self.add_utf8(nome)
        d_idx = self.add_utf8(desc)
        attr_bytes = self._encode_attrs(attrs or [])
        self.fields_encoded.append(struct.pack(">HHH", acc, n_idx, d_idx) + attr_bytes)

    def add_method(self, acc: int, nome: str, desc: str, attrs: list[tuple[str, bytes]] | None = None) -> None:
        n_idx = self.add_utf8(nome)
        d_idx = self.add_utf8(desc)
        attr_bytes = self._encode_attrs(attrs or [])
        self.methods_encoded.append(struct.pack(">HHH", acc, n_idx, d_idx) + attr_bytes)

    def add_class_attr(self, attr: tuple[str, bytes]) -> None:
        self.class_attrs.append(attr)

    def add_utf8(self, texto: str) -> int:
        if texto in self._utf8_map:
            return self._utf8_map[texto]
        raw = _encode_mutf8_raw(texto)
        self.cp.append(struct.pack(">BH", 1, len(raw)) + raw)
        idx = len(self.cp)
        self._utf8_map[texto] = idx
        return idx

    def add_class(self, internal_name: str) -> int:
        if internal_name in self._class_map:
            return self._class_map[internal_name]
        u_idx = self.add_utf8(internal_name)
        self.cp.append(struct.pack(">BH", 7, u_idx))
        idx = len(self.cp)
        self._class_map[internal_name] = idx
        return idx

    def _encode_attrs(self, attrs: list[tuple[str, bytes]]) -> bytes:
        partes = [struct.pack(">H", len(attrs))]
        for nome, payload in attrs:
            n_idx = self.add_utf8(nome)
            partes.append(struct.pack(">HI", n_idx, len(payload)) + payload)
        return b"".join(partes)

    def build_annotations_attr(self, descritores: list[str]) -> tuple[str, bytes]:
        body = [struct.pack(">H", len(descritores))]
        for d in descritores:
            t_idx = self.add_utf8(d)
            body.append(struct.pack(">HH", t_idx, 0))
        return ("RuntimeVisibleAnnotations", b"".join(body))

    def build_signature_attr(self, sig: str) -> tuple[str, bytes]:
        return ("Signature", struct.pack(">H", self.add_utf8(sig)))

    def build_code_attr(self, code_len: int) -> tuple[str, bytes]:
        payload = struct.pack(">HHI", 1, 1, code_len) + (b"\x00" * code_len) + struct.pack(">HH", 0, 0)
        return ("Code", payload)

    def build_record_attr(self, componentes: list[tuple[str, str]]) -> tuple[str, bytes]:
        out = [struct.pack(">H", len(componentes))]
        for nome, desc in componentes:
            out.append(struct.pack(">HHH", self.add_utf8(nome), self.add_utf8(desc), 0))
        return ("Record", b"".join(out))

    def build_permitted_subclasses_attr(self, subclasses: list[str]) -> tuple[str, bytes]:
        out = [struct.pack(">H", len(subclasses))]
        for sc in subclasses:
            out.append(struct.pack(">H", self.add_class(sc)))
        return ("PermittedSubclasses", b"".join(out))

    def to_bytes(self) -> bytes:
        class_attrs_encoded = self._encode_attrs(self.class_attrs)
        out = [
            struct.pack(">IHh", 0xCAFEBABE, self.minor, self.major),
            struct.pack(">H", len(self.cp) + 1),
            *self.cp,
            struct.pack(">HHH", self.access_flags, self.this_idx, self.super_idx),
            struct.pack(">H", len(self.interface_idxs)),
            *(struct.pack(">H", i) for i in self.interface_idxs),
            struct.pack(">H", len(self.fields_encoded)),
            *self.fields_encoded,
            struct.pack(">H", len(self.methods_encoded)),
            *self.methods_encoded,
            class_attrs_encoded,
        ]
        return b"".join(out)


class TestLeitorClassFileJava(unittest.TestCase):
    def test_java_17_21_record_sealed_e_filtro_sinteticos(self):
        # Record Java 21 (major=65) + PermittedSubclasses Java 17 (major=61)
        c_final = _ConstrutorClassfile(
            major=65,
            access_flags=0x0011,
            this_class="com/acme/UserRecord",
            super_class="java/lang/Record",
            extra_classes=("com/acme/SamePkg", "com/external/audit/AuditClient", "java/time/Instant"),
        )
        c_final.add_class_attr(c_final.build_record_attr([("id", "Ljava/lang/Long;"), ("nome", "Ljava/lang/String;")]))
        c_final.add_class_attr(c_final.build_permitted_subclasses_attr(["com/acme/UserRecordSub"]))
        c_final.add_class_attr(c_final.build_annotations_attr(["Lorg/springframework/stereotype/Service;"]))
        c_final.add_field(0x0012, "id", "Ljava/lang/Long;")
        c_final.add_field(0x0001, "ativo", "Z")
        c_final.add_field(0x1010, "$VALUES", "[Lcom/acme/UserRecord;")
        c_final.add_method(0x0001, "<init>", "(Ljava/lang/Long;Ljava/lang/String;)V")
        c_final.add_method(0x0001, "id", "()Ljava/lang/Long;", [c_final.build_code_attr(5)])
        c_final.add_method(0x0001, "nome", "()Ljava/lang/String;", [c_final.build_code_attr(5)])
        c_final.add_method(0x0001, "resumoFormatado", "()Ljava/lang/String;", [c_final.build_code_attr(7)])
        c_final.add_method(0x1001, "lambda$filter$0", "(Ljava/lang/String;)Z", [c_final.build_code_attr(4)])
        c_final.add_method(0x0041, "bridgeMethod", "()Ljava/lang/Object;")
        c_final.add_method(0x0008, "<clinit>", "()V")

        info = LeitorClassFile().parsear(c_final.to_bytes())
        self.assertIsNotNone(info)
        assert info is not None
        self.assertTrue(info.eh_record)
        self.assertEqual(len(info.componentes_record), 2)
        self.assertIn("com/acme/UserRecordSub", info.subclasses_permitidas)
        nomes_brutos = [m.nome for m in info.metodos]
        self.assertIn("id", nomes_brutos)
        self.assertIn("nome", nomes_brutos)

        resumo = LeitorBytecodeJava().extrair_de_bytes(c_final.to_bytes(), "com/acme/UserRecord.class")
        self.assertIsNotNone(resumo)
        assert resumo is not None
        self.assertEqual(resumo.versao_major, 65)
        self.assertEqual(resumo.contrato.especie_tipo, "record")
        self.assertIn("Service", resumo.anotacoes)
        nomes_metodos = [m.nome for m in resumo.contrato.membros.values()]
        self.assertIn("resumoFormatado", nomes_metodos)
        self.assertNotIn("lambda$filter$0", nomes_metodos)
        self.assertNotIn("bridgeMethod", nomes_metodos)
        self.assertNotIn("<clinit>", nomes_metodos)
        self.assertIn("com.external.audit.AuditClient", resumo.referencias_externas)
        self.assertIn("java.time.Instant", resumo.referencias_stdlib)
        self.assertNotIn("com.acme.SamePkg", resumo.referencias_externas)
        self.assertNotIn("java.lang.Record", resumo.referencias_stdlib)

    def test_java_25_e_enum_sintetico_ctor_e_assinatura_generica(self):
        c = _ConstrutorClassfile(
            major=69,  # Java 25
            access_flags=0x4011,  # public final enum
            this_class="com/acme/StatusEnum",
            super_class="java/lang/Enum",
            fields=[
                (0x4019, "ATIVO", "Lcom/acme/StatusEnum;", []),
            ],
            methods=[
                # Construtor padrão de enum tem (String, int) sintéticos no início
                (0x0002, "<init>", "(Ljava/lang/String;ILjava/lang/String;)V", []),
                (0x0001, "buscarPorId", "(Ljava/util/List;)Ljava/util/Optional;", []),
            ],
        )
        resumo = LeitorBytecodeJava().extrair_de_bytes(c.to_bytes(), "com/acme/StatusEnum.class")
        assert resumo is not None
        self.assertEqual(resumo.versao_major, 69)
        self.assertEqual(resumo.contrato.especie_tipo, "enum")
        m_buscar = next(m for m in resumo.contrato.membros.values() if m.nome == "buscarPorId")
        self.assertIn("List", m_buscar.assinatura_exibicao)
        self.assertEqual(m_buscar.tipo_retorno, "Optional")

    def test_anti_dos_malformed_classfiles_ciclos_mutf8_e_surrogates(self):
        leitor = LeitorClassFile()

        # 1. Tamanho de atributo gigantesco falso não causa OOM
        c_ok = _ConstrutorClassfile(major=61).to_bytes()
        falso_attr_bomba = c_ok[:-2] + struct.pack(">H", 1) + struct.pack(">HI", 1, 0x7FFFFFFF) + b"\x00\x00"
        self.assertIsNone(leitor.parsear(falso_attr_bomba))

        # 2. MUTF-8 NUL (\xC0\x80) e lone surrogate (\xed\xa0\x80) são neutralizados sem quebrar json.dumps
        raw_utf8 = b"\xc0\x80Hello\xed\xa0\x80World"
        # Monta classfile com CONSTANT_Utf8 #1 contendo bytes MUTF-8 maliciosos
        cp_evil = [
            struct.pack(">BH", 1, len(raw_utf8)) + raw_utf8,
            struct.pack(">BH", 7, 3),  # #2 -> this_class
            struct.pack(">BH", 1, 7) + b"pkg/Bad",  # #3
            struct.pack(">BH", 7, 5),  # #4 -> super_class
            struct.pack(">BH", 1, 16) + b"java/lang/Object",  # #5
        ]
        # Usa #1 como nome de método com assinatura válida ()V (#6)
        cp_evil.append(struct.pack(">BH", 1, 3) + b"()V")
        bytes_evil = b"".join(
            [
                struct.pack(">IHhH", 0xCAFEBABE, 0, 65, len(cp_evil) + 1),
                *cp_evil,
                struct.pack(">HHHHHH", 0x0021, 2, 4, 0, 0, 1),
                struct.pack(">HHHH", 0x0001, 1, 6, 0),  # método com nome MUTF-8 contendo NUL e lone surrogate
                struct.pack(">H", 0),
            ]
        )
        info = leitor.parsear(bytes_evil)
        self.assertIsNotNone(info)
        assert info is not None
        resumo = LeitorBytecodeJava().extrair_de_bytes(bytes_evil, "pkg/Bad.class")
        assert resumo is not None
        # json.dumps estrito UTF-8 não pode falhar por lone surrogate ou \x00
        serializado = json.dumps([m.nome for m in resumo.contrato.membros.values()])
        self.assertNotIn("\x00", serializado)

        # 3. Ciclo Class -> itself rejeitado no constant pool (index 1 Class aponta para 1)
        cp_cycle = b"".join(
            [
                struct.pack(">IHhH", 0xCAFEBABE, 0, 61, 3),
                struct.pack(">BH", 7, 1),  # Class #1 -> #1 (ciclo!)
                struct.pack(">BH", 1, 16) + b"java/lang/Object",
                struct.pack(">HHH", 0x0021, 1, 1),
                b"\x00" * 8,
            ]
        )
        self.assertIsNone(leitor.parsear(cp_cycle))

        # 4. Bomba de profundidade em Annotation nested (33 níveis -> MAX_PROFUNDIDADE_ATRIBUTO=32)
        c_deep = _ConstrutorClassfile(major=61)
        t_ann = c_deep.add_utf8("Lorg/ex/Nested;")
        nome_val = c_deep.add_utf8("v")
        nested_payload = struct.pack(">HH", t_ann, 0)
        for _ in range(34):
            nested_payload = struct.pack(">HH", t_ann, 1) + struct.pack(">HB", nome_val, ord("@")) + nested_payload
        c_deep.add_class_attr(("RuntimeVisibleAnnotations", struct.pack(">H", 1) + nested_payload))
        bomba_bytes = c_deep.to_bytes()
        self.assertIsNone(leitor.parsear(bomba_bytes))


class TestAnalisadorRiscoFallbackBinario(unittest.TestCase):
    def test_sem_cfr_e_fallback_automatico_detectam_quebra_em_bytecode_java21(self):
        from safepatch.domain.modelos import ArquivoInfo, ArquivoModificadoInfo, RelatorioComparacao

        b_v1 = _ConstrutorClassfile(
            major=65,
            this_class="com/acme/Svc",
            fields=[(0x0001, "timeout", "I", [])],
            methods=[(0x0001, "executar", "(Ljava/lang/String;)I", [])],
        ).to_bytes()
        b_v2 = _ConstrutorClassfile(
            major=65,
            this_class="com/acme/Svc",
            fields=[],
            methods=[(0x0001, "executar", "(Ljava/lang/Long;)Ljava/lang/String;", [])],
        ).to_bytes()

        with tempfile.TemporaryDirectory() as tmp:
            p1 = Path(tmp) / "v1"
            p2 = Path(tmp) / "v2"
            (p1 / "com" / "acme").mkdir(parents=True)
            (p2 / "com" / "acme").mkdir(parents=True)
            (p1 / "com" / "acme" / "Svc.class").write_bytes(b_v1)
            (p2 / "com" / "acme" / "Svc.class").write_bytes(b_v2)

            rel = RelatorioComparacao(
                pacote_base=str(p1),
                pacote_alvo=str(p2),
                modificados=[
                    ArquivoModificadoInfo(
                        "com/acme/Svc.class",
                        ArquivoInfo("com/acme/Svc.class", "h1", len(b_v1)),
                        ArquivoInfo("com/acme/Svc.class", "h2", len(b_v2)),
                    )
                ],
            )

            # Simula --sem-cfr (parser binário puro-Python sem acionar CFR/JVM)
            class _MotorSemCFR:
                def diff_modificado(self, *_args, **_kwargs):
                    raise AssertionError("Não deve acionar diferenciador quando desativar_cfr=True")

            analisador = AnalisadorRiscoPacote(
                diferenciador=_MotorSemCFR(),  # type: ignore[arg-type]
                leitor_bytecode=LeitorBytecodeJava(),
            )
            resumo = analisador.analisar(
                rel,
                p1,
                p2,
                analise_profunda=True,
                desativar_cfr=True,
            )
            self.assertEqual(resumo.nivel_geral, "critico")
            self.assertTrue(any("Svc.class" in a.caminho for a in resumo.achados))

            # Fallback automático quando CFR retorna saída nula/vazia (ex.: bytecode muito novo sem JDK)
            class _MotorCfrFalho:
                def diff_modificado(self, *_args, **_kwargs):
                    return []

            analisador_fb = AnalisadorRiscoPacote(
                diferenciador=_MotorCfrFalho(),  # type: ignore[arg-type]
                leitor_bytecode=LeitorBytecodeJava(),
            )
            resumo_fb = analisador_fb.analisar(
                rel,
                p1,
                p2,
                analise_profunda=True,
                desativar_cfr=False,
            )
            self.assertEqual(resumo_fb.nivel_geral, "critico")

            # Degradação graciosa em .class sintético minúsculo (< 24 bytes)
            jar1 = criar_jar_temporario({"com/acme/Stub.class": "tiny1"})
            jar2 = criar_jar_temporario({"com/acme/Stub.class": "tiny2"})
            rel_stub = RelatorioComparacao(
                pacote_base=str(jar1),
                pacote_alvo=str(jar2),
                modificados=[
                    ArquivoModificadoInfo(
                        "com/acme/Stub.class",
                        ArquivoInfo("com/acme/Stub.class", "h1", 5),
                        ArquivoInfo("com/acme/Stub.class", "h2", 5),
                    )
                ],
            )
            resumo_stub = analisador_fb.analisar(rel_stub, jar1, jar2, analise_profunda=True)
            self.assertIn(resumo_stub.nivel_geral, ("nenhum", "baixo"))


if __name__ == "__main__":
    unittest.main()
