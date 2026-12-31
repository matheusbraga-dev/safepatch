"""Parser binário puro-Python (struct/memoryview) para arquivos .class Java 8..25+ com proteção anti-DoS."""

from dataclasses import dataclass
import struct
from typing import Any, Dict, List, Optional, Set, Tuple

_MAGIC_CLASSFILE = 0xCAFEBABE
_MAJOR_MINIMO = 45
_MAJOR_MAXIMO = 75

_MAX_PROFUNDIDADE_ATRIBUTO = 32
_MAX_ATRIBUTOS_CLASSE = 4096
_MAX_MEMBROS_CLASSE = 8192
_MAX_BYTES_PADRAO_CLASSFILE = 8 * 1024 * 1024

ACC_PUBLIC = 0x0001
ACC_PRIVATE = 0x0002
ACC_PROTECTED = 0x0004
ACC_STATIC = 0x0008
ACC_FINAL = 0x0010
ACC_BRIDGE = 0x0040
ACC_VARARGS = 0x0080
ACC_INTERFACE = 0x0200
ACC_ABSTRACT = 0x0400
ACC_SYNTHETIC = 0x1000
ACC_ANNOTATION = 0x2000
ACC_ENUM = 0x4000
ACC_MODULE = 0x8000


class _ClassfileInvalidoError(ValueError):
    """Erro interno quando o classfile possui estrutura inválida, truncada ou fora dos limites."""


@dataclass(frozen=True)
class MembroBytecodeInfo:
    """Metadados binários de um campo ou método extraídos do classfile."""

    nome: str
    descritor: str
    access_flags: int
    assinatura_generica: Optional[str] = None
    anotacoes: Tuple[str, ...] = ()
    excecoes: Tuple[str, ...] = ()
    tamanho_codigo: int = 0
    deprecado: bool = False


@dataclass(frozen=True)
class ClassFileInfo:
    """Representação estrutural segura de um arquivo .class Java."""

    major_version: int
    minor_version: int
    access_flags: int
    this_class: str
    super_class: str = ""
    interfaces: Tuple[str, ...] = ()
    assinatura_generica: Optional[str] = None
    anotacoes: Tuple[str, ...] = ()
    campos: Tuple[MembroBytecodeInfo, ...] = ()
    metodos: Tuple[MembroBytecodeInfo, ...] = ()
    componentes_record: Tuple[Tuple[str, str, Optional[str], Tuple[str, ...]], ...] = ()
    subclasses_permitidas: Tuple[str, ...] = ()
    membros_nest: Tuple[str, ...] = ()
    referencias_classes_cp: Tuple[str, ...] = ()
    eh_record: bool = False


class _CursorBytecode:
    """Leitor sequencial sobre memoryview sem alocações baseadas em comprimentos não confiáveis."""

    def __init__(self, dados: bytes) -> None:
        self.mv = memoryview(dados)
        self.pos = 0
        self.total = len(dados)

    def restante(self) -> int:
        return self.total - self.pos

    def exigir(self, n: int) -> None:
        if n < 0 or n > self.restante():
            raise _ClassfileInvalidoError("Dados insuficientes no bytecode.")

    def u1(self) -> int:
        self.exigir(1)
        val = self.mv[self.pos]
        self.pos += 1
        return val

    def u2(self) -> int:
        self.exigir(2)
        val = struct.unpack_from(">H", self.mv, self.pos)[0]
        self.pos += 2
        return int(val)

    def u4(self) -> int:
        self.exigir(4)
        val = struct.unpack_from(">I", self.mv, self.pos)[0]
        self.pos += 4
        return int(val)

    def fatia(self, n: int) -> memoryview:
        self.exigir(n)
        inicio = self.pos
        self.pos += n
        return self.mv[inicio : self.pos]

    def pular(self, n: int) -> None:
        self.exigir(n)
        self.pos += n


def _limpar_texto_mutf8(texto: str) -> str:
    """Remove NUL e caracteres de controle preservando identificadores Java seguros."""
    if not texto:
        return ""
    limpo = "".join(
        ch
        for ch in texto
        if ch != "\x00" and (ord(ch) >= 32 or ch in ("\t", "\n")) and ord(ch) != 127
    )
    return limpo


def _decodificar_mutf8(mv: memoryview) -> str:
    """Decodifica Modified UTF-8 (JVMS §4.4.7) combinando pares CESU-8 sem emitir surrogates isolados nem NUL."""
    n = len(mv)
    if n == 0:
        return ""
    out: List[str] = []
    i = 0

    def _ler_3bytes_utf8(pos: int) -> Tuple[Optional[int], int]:
        if pos + 2 >= n:
            return None, 1
        b1, b2, b3 = mv[pos], mv[pos + 1], mv[pos + 2]
        if (b2 & 0xC0) != 0x80 or (b3 & 0xC0) != 0x80:
            return None, 1
        cp = ((b1 & 0x0F) << 12) | ((b2 & 0x3F) << 6) | (b3 & 0x3F)
        return cp, 3

    while i < n:
        b = mv[i]
        if b == 0:
            out.append("\ufffd")
            i += 1
        elif b < 0x80:
            out.append(chr(b))
            i += 1
        elif (b & 0xE0) == 0xC0:
            if i + 1 >= n:
                out.append("\ufffd")
                break
            b2 = mv[i + 1]
            if (b2 & 0xC0) != 0x80:
                out.append("\ufffd")
                i += 1
                continue
            cp = ((b & 0x1F) << 6) | (b2 & 0x3F)
            if cp == 0:
                # 0xC0 0x80 em MUTF-8 representa NUL; bloqueado por segurança
                out.append("\ufffd")
            else:
                out.append(chr(cp))
            i += 2
        elif (b & 0xF0) == 0xE0:
            cp_3, avanco = _ler_3bytes_utf8(i)
            if cp_3 is None:
                out.append("\ufffd")
                i += avanco
                continue
            if 0xD800 <= cp_3 <= 0xDBFF:
                # High surrogate: tenta combinar com low surrogate subsequente (CESU-8 6 bytes)
                if i + 3 < n and (mv[i + 3] & 0xF0) == 0xE0:
                    cp_low, _ = _ler_3bytes_utf8(i + 3)
                    if cp_low is not None and 0xDC00 <= cp_low <= 0xDFFF:
                        suplementar = 0x10000 + (((cp_3 - 0xD800) << 10) | (cp_low - 0xDC00))
                        out.append(chr(suplementar))
                        i += 6
                        continue
                out.append("\ufffd")
                i += 3
                continue
            if 0xDC00 <= cp_3 <= 0xDFFF:
                out.append("\ufffd")
                i += 3
                continue
            out.append(chr(cp_3))
            i += 3
        else:
            out.append("\ufffd")
            i += 1

    return _limpar_texto_mutf8("".join(out))


class LeitorClassFile:
    """Lê arquivos .class Java de forma segura, iterativa e resistente a classfiles malformados."""

    def __init__(self, max_bytes: int = _MAX_BYTES_PADRAO_CLASSFILE) -> None:
        self.max_bytes = max(1024, int(max_bytes))

    def parsear(self, dados: bytes, max_bytes: Optional[int] = None) -> Optional[ClassFileInfo]:
        """Analisa bytes de um arquivo .class e retorna ClassFileInfo ou None caso inválido."""
        limite = self.max_bytes if max_bytes is None else max(1024, int(max_bytes))
        if not isinstance(dados, (bytes, bytearray, memoryview)):
            return None
        if len(dados) < 24 or len(dados) > limite:
            return None

        cursor = _CursorBytecode(bytes(dados) if not isinstance(dados, bytes) else dados)
        try:
            magic = cursor.u4()
            if magic != _MAGIC_CLASSFILE:
                return None
            minor_version = cursor.u2()
            major_version = cursor.u2()
            if major_version < _MAJOR_MINIMO or major_version > _MAJOR_MAXIMO:
                return None

            cp_entries = self._ler_constant_pool(cursor)

            access_flags = cursor.u2()
            this_idx = cursor.u2()
            super_idx = cursor.u2()

            this_class = self._resolver_classe_cp(cp_entries, this_idx, permitir_zero=False)
            super_class = self._resolver_classe_cp(cp_entries, super_idx, permitir_zero=True)
            if super_class and super_class == this_class:
                return None

            interfaces_count = cursor.u2()
            if interfaces_count > cursor.restante() // 2:
                return None
            interfaces: List[str] = []
            for _ in range(interfaces_count):
                iface = self._resolver_classe_cp(cp_entries, cursor.u2(), permitir_zero=False)
                if iface and iface != this_class:
                    interfaces.append(iface)

            atributos_usados = [0]
            campos = self._ler_membros(cursor, cp_entries, eh_metodo=False, atributos_usados=atributos_usados)
            metodos = self._ler_membros(cursor, cp_entries, eh_metodo=True, atributos_usados=atributos_usados)

            attrs_classe = self._ler_atributos_classe(cursor, cp_entries, atributos_usados)
            anotacoes_cls = tuple(sorted(set(attrs_classe["anotacoes"])))
            subclasses = tuple(
                s for s in attrs_classe["subclasses_permitidas"] if s and s != this_class
            )
            refs_cp = self._coletar_classes_cp(cp_entries)
            eh_record = bool(attrs_classe["tem_record"] or super_class == "java/lang/Record")

            return ClassFileInfo(
                major_version=major_version,
                minor_version=minor_version,
                access_flags=access_flags,
                this_class=this_class,
                super_class=super_class,
                interfaces=tuple(interfaces),
                assinatura_generica=attrs_classe["assinatura"],
                anotacoes=anotacoes_cls,
                campos=tuple(campos),
                metodos=tuple(metodos),
                componentes_record=tuple(attrs_classe["componentes_record"]),
                subclasses_permitidas=subclasses,
                membros_nest=tuple(attrs_classe["membros_nest"]),
                referencias_classes_cp=refs_cp,
                eh_record=eh_record,
            )
        except (_ClassfileInvalidoError, struct.error, IndexError):
            return None

    @staticmethod
    def _ler_constant_pool(cursor: _CursorBytecode) -> List[Optional[Tuple[int, Any]]]:
        """Passe 1: lê entradas do constant pool com verificação rigorosa de bounds e slots duplos."""
        cp_count = cursor.u2()
        if cp_count < 1:
            raise _ClassfileInvalidoError("constant_pool_count inválido.")
        if cp_count - 1 > cursor.restante():
            raise _ClassfileInvalidoError("constant_pool_count excede tamanho restante.")

        entries: List[Optional[Tuple[int, Any]]] = [None] * cp_count
        idx = 1
        while idx < cp_count:
            tag = cursor.u1()
            if tag == 1:  # Utf8
                tam = cursor.u2()
                texto = _decodificar_mutf8(cursor.fatia(tam))
                entries[idx] = (tag, texto)
            elif tag in (3, 4):  # Integer / Float
                cursor.pular(4)
                entries[idx] = (tag, None)
            elif tag in (5, 6):  # Long / Double ocupam 2 slots
                if idx + 1 >= cp_count:
                    raise _ClassfileInvalidoError("Slot duplo de Long/Double estoura constant_pool.")
                cursor.pular(8)
                entries[idx] = (tag, None)
                idx += 2
                continue
            elif tag in (7, 8, 16, 19, 20):  # Class / String / MethodType / Module / Package
                ref_idx = cursor.u2()
                entries[idx] = (tag, ref_idx)
            elif tag in (9, 10, 11, 12, 17, 18):  # Fieldref..InvokeDynamic
                idx1 = cursor.u2()
                idx2 = cursor.u2()
                entries[idx] = (tag, (idx1, idx2))
            elif tag == 15:  # MethodHandle
                cursor.pular(1)
                ref_idx = cursor.u2()
                entries[idx] = (tag, ref_idx)
            else:
                raise _ClassfileInvalidoError(f"Tag de constant pool desconhecida: {tag}")
            idx += 1

        return entries

    @staticmethod
    def _obter_utf8(cp_entries: List[Optional[Tuple[int, Any]]], idx: int, obrigatorio: bool = True) -> str:
        if idx == 0 and not obrigatorio:
            return ""
        if idx <= 0 or idx >= len(cp_entries):
            raise _ClassfileInvalidoError("Índice UTF-8 fora do constant pool.")
        slot = cp_entries[idx]
        if slot is None or slot[0] != 1:
            raise _ClassfileInvalidoError("Entrada referenciada não é CONSTANT_Utf8.")
        return str(slot[1])

    @classmethod
    def _resolver_classe_cp(
        cls,
        cp_entries: List[Optional[Tuple[int, Any]]],
        idx: int,
        permitir_zero: bool = False,
    ) -> str:
        if idx == 0:
            if permitir_zero:
                return ""
            raise _ClassfileInvalidoError("Índice de classe 0 inválido.")
        if idx < 0 or idx >= len(cp_entries):
            raise _ClassfileInvalidoError("Índice de classe fora do constant pool.")
        slot = cp_entries[idx]
        if slot is None or slot[0] != 7:
            raise _ClassfileInvalidoError("Entrada referenciada não é CONSTANT_Class.")
        nome_idx = int(slot[1])
        return cls._obter_utf8(cp_entries, nome_idx, obrigatorio=True)

    @classmethod
    def _coletar_classes_cp(cls, cp_entries: List[Optional[Tuple[int, Any]]]) -> Tuple[str, ...]:
        vistas: Set[str] = set()
        for slot in cp_entries:
            if slot is None or slot[0] != 7:
                continue
            nome_idx = int(slot[1])
            if 0 < nome_idx < len(cp_entries):
                utf_slot = cp_entries[nome_idx]
                if utf_slot is not None and utf_slot[0] == 1:
                    val = str(utf_slot[1])
                    if val:
                        vistas.add(val)
        return tuple(sorted(vistas))

    @staticmethod
    def _ler_anotacoes_iterativo(
        subcursor: _CursorBytecode,
        cp_entries: List[Optional[Tuple[int, Any]]],
    ) -> List[str]:
        """Lê anotações RuntimeVisible/Invisible iterativamente usando pilha limitada."""
        anotacoes: List[str] = []
        num_anotacoes = subcursor.u2()
        if num_anotacoes > _MAX_ATRIBUTOS_CLASSE:
            raise _ClassfileInvalidoError("Quantidade excessiva de anotações.")

        # Pilha com tuplas ("annotation" | "element_value", profundidade)
        pilha: List[Tuple[str, int]] = [("annotation", 0) for _ in range(num_anotacoes)]

        while pilha:
            modo, prof = pilha.pop()
            if prof > _MAX_PROFUNDIDADE_ATRIBUTO:
                raise _ClassfileInvalidoError("Profundidade máxima de anotações excedida.")
            if len(pilha) > _MAX_ATRIBUTOS_CLASSE:
                raise _ClassfileInvalidoError("Estouro de pilha de anotações.")

            if modo == "annotation":
                type_idx = subcursor.u2()
                desc = LeitorClassFile._obter_utf8(cp_entries, type_idx, obrigatorio=True)
                if desc:
                    anotacoes.append(desc)
                num_pares = subcursor.u2()
                if num_pares > 512:
                    raise _ClassfileInvalidoError("Quantidade excessiva de pares na anotação.")
                for _ in range(num_pares):
                    subcursor.pular(2)  # element_name_index
                    pilha.append(("element_value", prof + 1))
            else:
                tag = chr(subcursor.u1())
                if tag in ("B", "C", "D", "F", "I", "J", "S", "Z", "s", "c"):
                    subcursor.pular(2)
                elif tag == "e":
                    subcursor.pular(4)
                elif tag == "@":
                    pilha.append(("annotation", prof + 1))
                elif tag == "[":
                    num_vals = subcursor.u2()
                    if num_vals > 1024:
                        raise _ClassfileInvalidoError("Array excessivo em element_value.")
                    for _ in range(num_vals):
                        pilha.append(("element_value", prof + 1))
                else:
                    raise _ClassfileInvalidoError(f"Tag inválida em element_value: {tag!r}")

        return anotacoes

    @classmethod
    def _ler_membros(
        cls,
        cursor: _CursorBytecode,
        cp_entries: List[Optional[Tuple[int, Any]]],
        eh_metodo: bool,
        atributos_usados: List[int],
    ) -> List[MembroBytecodeInfo]:
        count = cursor.u2()
        if count > _MAX_MEMBROS_CLASSE:
            raise _ClassfileInvalidoError("Quantidade de membros excede teto seguro.")
        membros: List[MembroBytecodeInfo] = []

        for _ in range(count):
            flags = cursor.u2()
            nome = cls._obter_utf8(cp_entries, cursor.u2(), obrigatorio=True)
            desc = cls._obter_utf8(cp_entries, cursor.u2(), obrigatorio=True)
            attr_count = cursor.u2()
            if atributos_usados[0] + attr_count > _MAX_ATRIBUTOS_CLASSE * 4:
                raise _ClassfileInvalidoError("Quantidade de atributos de membros excede teto.")

            assinatura: Optional[str] = None
            anots: List[str] = []
            excecoes: List[str] = []
            tam_codigo = 0
            deprecado = False

            for _a in range(attr_count):
                atributos_usados[0] += 1
                attr_nome = cls._obter_utf8(cp_entries, cursor.u2(), obrigatorio=True)
                attr_len = cursor.u4()
                cursor.exigir(attr_len)

                if attr_nome == "Signature" and attr_len == 2:
                    assinatura = cls._obter_utf8(cp_entries, cursor.u2(), obrigatorio=True)
                elif attr_nome == "Deprecated" and attr_len == 0:
                    deprecado = True
                elif attr_nome in ("RuntimeVisibleAnnotations", "RuntimeInvisibleAnnotations"):
                    fatia = cursor.fatia(attr_len)
                    sub = _CursorBytecode(bytes(fatia))
                    anots.extend(cls._ler_anotacoes_iterativo(sub, cp_entries))
                elif eh_metodo and attr_nome == "Code" and attr_len >= 12:
                    fatia = cursor.fatia(attr_len)
                    code_len = struct.unpack_from(">I", fatia, 4)[0]
                    if code_len <= attr_len - 8:
                        tam_codigo += int(code_len)
                elif eh_metodo and attr_nome == "Exceptions" and attr_len >= 2:
                    fatia = cursor.fatia(attr_len)
                    sub = _CursorBytecode(bytes(fatia))
                    num_ex = sub.u2()
                    if num_ex * 2 <= sub.restante():
                        for _e in range(num_ex):
                            ex_nome = cls._resolver_classe_cp(cp_entries, sub.u2(), permitir_zero=False)
                            if ex_nome:
                                excecoes.append(ex_nome)
                else:
                    cursor.pular(attr_len)

            membros.append(
                MembroBytecodeInfo(
                    nome=nome,
                    descritor=desc,
                    access_flags=flags,
                    assinatura_generica=assinatura,
                    anotacoes=tuple(sorted(set(anots))),
                    excecoes=tuple(excecoes),
                    tamanho_codigo=tam_codigo,
                    deprecado=deprecado,
                )
            )
        return membros

    @classmethod
    def _ler_atributos_classe(
        cls,
        cursor: _CursorBytecode,
        cp_entries: List[Optional[Tuple[int, Any]]],
        atributos_usados: List[int],
    ) -> Dict[str, Any]:
        attr_count = cursor.u2()
        if atributos_usados[0] + attr_count > _MAX_ATRIBUTOS_CLASSE * 4:
            raise _ClassfileInvalidoError("Quantidade de atributos da classe excede teto.")

        resultado: Dict[str, Any] = {
            "assinatura": None,
            "anotacoes": [],
            "tem_record": False,
            "componentes_record": [],
            "subclasses_permitidas": [],
            "membros_nest": [],
        }

        for _ in range(attr_count):
            atributos_usados[0] += 1
            attr_nome = cls._obter_utf8(cp_entries, cursor.u2(), obrigatorio=True)
            attr_len = cursor.u4()
            cursor.exigir(attr_len)

            if attr_nome == "Signature" and attr_len == 2:
                resultado["assinatura"] = cls._obter_utf8(cp_entries, cursor.u2(), obrigatorio=True)
            elif attr_nome in ("RuntimeVisibleAnnotations", "RuntimeInvisibleAnnotations"):
                sub = _CursorBytecode(bytes(cursor.fatia(attr_len)))
                resultado["anotacoes"].extend(cls._ler_anotacoes_iterativo(sub, cp_entries))
            elif attr_nome == "Record" and attr_len >= 2:
                resultado["tem_record"] = True
                sub = _CursorBytecode(bytes(cursor.fatia(attr_len)))
                comp_count = sub.u2()
                if comp_count > 1024:
                    raise _ClassfileInvalidoError("Quantidade excessiva de componentes Record.")
                for _c in range(comp_count):
                    c_nome = cls._obter_utf8(cp_entries, sub.u2(), obrigatorio=True)
                    c_desc = cls._obter_utf8(cp_entries, sub.u2(), obrigatorio=True)
                    c_attrs = sub.u2()
                    c_sig: Optional[str] = None
                    c_anots: List[str] = []
                    for _ca in range(c_attrs):
                        ca_nome = cls._obter_utf8(cp_entries, sub.u2(), obrigatorio=True)
                        ca_len = sub.u4()
                        sub.exigir(ca_len)
                        if ca_nome == "Signature" and ca_len == 2:
                            c_sig = cls._obter_utf8(cp_entries, sub.u2(), obrigatorio=True)
                        elif ca_nome in ("RuntimeVisibleAnnotations", "RuntimeInvisibleAnnotations"):
                            sub_a = _CursorBytecode(bytes(sub.fatia(ca_len)))
                            c_anots.extend(cls._ler_anotacoes_iterativo(sub_a, cp_entries))
                        else:
                            sub.pular(ca_len)
                    resultado["componentes_record"].append(
                        (c_nome, c_desc, c_sig, tuple(sorted(set(c_anots))))
                    )
            elif attr_nome == "PermittedSubclasses" and attr_len >= 2:
                sub = _CursorBytecode(bytes(cursor.fatia(attr_len)))
                num_sub = sub.u2()
                if num_sub * 2 <= sub.restante() and num_sub <= 1024:
                    for _s in range(num_sub):
                        sub_cls = cls._resolver_classe_cp(cp_entries, sub.u2(), permitir_zero=False)
                        resultado["subclasses_permitidas"].append(sub_cls)
            elif attr_nome == "NestMembers" and attr_len >= 2:
                sub = _CursorBytecode(bytes(cursor.fatia(attr_len)))
                num_m = sub.u2()
                if num_m * 2 <= sub.restante() and num_m <= 1024:
                    for _m in range(num_m):
                        m_cls = cls._resolver_classe_cp(cp_entries, sub.u2(), permitir_zero=False)
                        resultado["membros_nest"].append(m_cls)
            else:
                cursor.pular(attr_len)

        return resultado
