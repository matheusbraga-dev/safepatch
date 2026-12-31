"""Adaptador que converte ClassFileInfo em ContratoJava normalizado e referências de dependência."""

from typing import Dict, List, Optional, Set, Tuple

from safepatch.config.configuracoes import CONFIGURACOES_PADRAO, ConfiguracoesSafePatch
from safepatch.domain.modelos import ContratoJava, MembroJavaInfo, ResumoBytecodeJava
from safepatch.domain.protocolos import ProtocoloLeitorBytecodeJava
from safepatch.infrastructure.bytecode.leitor_classfile import (
    ACC_ANNOTATION,
    ACC_BRIDGE,
    ACC_ENUM,
    ACC_INTERFACE,
    ACC_PROTECTED,
    ACC_PUBLIC,
    ACC_SYNTHETIC,
    ACC_VARARGS,
    ClassFileInfo,
    LeitorClassFile,
)
from safepatch.infrastructure.risco.analisador_assinaturas_java import _ANOTACOES_DI_RUNTIME

_PRIMITIVOS_JVM = {
    "B": "byte",
    "C": "char",
    "D": "double",
    "F": "float",
    "I": "int",
    "J": "long",
    "S": "short",
    "Z": "boolean",
    "V": "void",
}

_SUPERCLASSES_IMPLICITAS = frozenset({"java/lang/Object", "java/lang/Enum", "java/lang/Record"})
_PREFIXOS_REFERENCIA_SINTETICA = (
    "java/lang/",
    "java/lang/invoke/",
    "java/lang/runtime/",
)
_MAX_PROFUNDIDADE_SIGNATURE = 32


def _nome_simples_interno(nome_interno: str) -> str:
    limpo = nome_interno.replace("/", ".").strip()
    if not limpo:
        return ""
    ultimo = limpo.rsplit(".", 1)[-1]
    if "$" in ultimo:
        partes_inner = [p for p in ultimo.split("$") if p]
        return partes_inner[-1] if partes_inner else ultimo
    return ultimo


def _parsear_tipo_jvm(sig: str, pos: int, profundidade: int = 0) -> Tuple[str, int]:
    """Interpreta descritor ou FieldTypeSignature JVM mantendo nomes simples normalizados."""
    if pos >= len(sig) or profundidade > _MAX_PROFUNDIDADE_SIGNATURE:
        return "", len(sig)

    ch = sig[pos]
    if ch in _PRIMITIVOS_JVM:
        return _PRIMITIVOS_JVM[ch], pos + 1

    if ch == "[":
        dims = 0
        while pos + dims < len(sig) and sig[pos + dims] == "[":
            dims += 1
        elem, prox = _parsear_tipo_jvm(sig, pos + dims, profundidade + 1)
        return f"{elem}{'[]' * dims}", prox

    if ch == "T":
        fim = sig.find(";", pos + 1)
        if fim == -1:
            return sig[pos + 1 :], len(sig)
        return sig[pos + 1 : fim], fim + 1

    if ch == "*":
        return "?", pos + 1

    if ch in ("+", "-"):
        alvo, prox = _parsear_tipo_jvm(sig, pos + 1, profundidade + 1)
        pref = "? extends " if ch == "+" else "? super "
        return f"{pref}{alvo}", prox

    if ch == "L":
        i = pos + 1
        n = len(sig)
        nome_partes: List[str] = []
        args_partes: List[str] = []
        while i < n:
            c = sig[i]
            if c == ";":
                i += 1
                break
            if c == "<":
                i += 1
                while i < n and sig[i] != ">":
                    arg, i = _parsear_tipo_jvm(sig, i, profundidade + 1)
                    if arg:
                        args_partes.append(arg)
                if i < n and sig[i] == ">":
                    i += 1
                continue
            if c == ".":
                # Classe interna em Signature: Lsufixo.Inner;
                base_str = _nome_simples_interno("".join(nome_partes))
                nome_partes = [base_str, "$"] if base_str else []
                i += 1
                continue
            nome_partes.append(c)
            i += 1
        simples = _nome_simples_interno("".join(nome_partes))
        if args_partes:
            return f"{simples}<{','.join(args_partes)}>", i
        return simples, i

    return sig[pos], pos + 1


def _pular_parametros_tipo_formais(sig: str) -> int:
    if not sig.startswith("<"):
        return 0
    prof = 0
    for idx, ch in enumerate(sig):
        if ch == "<":
            prof += 1
        elif ch == ">":
            prof -= 1
            if prof == 0:
                return idx + 1
    return 0


def _parsear_descritor_metodo(
    desc_ou_sig: str, eh_varargs: bool = False
) -> Tuple[Tuple[str, ...], str]:
    pos = _pular_parametros_tipo_formais(desc_ou_sig)
    if pos >= len(desc_ou_sig) or desc_ou_sig[pos] != "(":
        return (), ""
    pos += 1
    params: List[str] = []
    n = len(desc_ou_sig)
    while pos < n and desc_ou_sig[pos] != ")":
        t_param, prox = _parsear_tipo_jvm(desc_ou_sig, pos, 0)
        if prox <= pos:
            break
        if t_param:
            params.append(t_param)
        pos = prox
    if pos < n and desc_ou_sig[pos] == ")":
        pos += 1
    retorno, _ = _parsear_tipo_jvm(desc_ou_sig, pos, 0)
    if eh_varargs and params and params[-1].endswith("[]"):
        params[-1] = params[-1][:-2] + "..."
    return tuple(params), retorno


def _visibilidade_por_flags(flags: int) -> str:
    if flags & ACC_PUBLIC:
        return "public"
    if flags & ACC_PROTECTED:
        return "protected"
    return "package"


def _extrair_nomes_anotacoes(descritores: Tuple[str, ...]) -> Tuple[str, ...]:
    anots: Set[str] = set()
    for desc in descritores:
        tipo, _ = _parsear_tipo_jvm(desc, 0, 0)
        simples = tipo.split("<", 1)[0].strip()
        if simples and simples in _ANOTACOES_DI_RUNTIME:
            anots.add(simples)
    return tuple(sorted(anots))


def _extrair_referencias_filtradas(info: ClassFileInfo) -> Tuple[Tuple[str, ...], Tuple[str, ...], Tuple[str, ...]]:
    """Extrai referências de tipos externos e stdlib filtrando ruídos implícitos de compilação."""
    pacote_proprio = info.this_class.rsplit("/", 1)[0] + "/" if "/" in info.this_class else ""
    candidatos: Set[str] = set()

    for raw in info.referencias_classes_cp:
        limpo = raw.strip()
        if limpo.startswith("["):
            # Array descriptor ex: [Ljava/lang/String; ou [I
            elem = limpo.lstrip("[")
            if elem.startswith("L") and elem.endswith(";"):
                limpo = elem[1:-1]
            else:
                continue
        if not limpo or limpo == info.this_class:
            continue
        if "/" not in limpo:
            continue
        if pacote_proprio and limpo.startswith(pacote_proprio) and "/" not in limpo[len(pacote_proprio) :]:
            # Classe no mesmo pacote (sem import explícito em Java)
            continue
        if "$" in limpo:
            base_outer = limpo.split("$", 1)[0]
            if base_outer == info.this_class:
                continue
        if limpo.startswith(_PREFIXOS_REFERENCIA_SINTETICA):
            continue
        candidatos.add(limpo.replace("/", ".").replace("$", "."))

    externas = tuple(sorted(c for c in candidatos if not c.startswith("java.")))
    stdlib = tuple(sorted(c for c in candidatos if c.startswith("java.")))
    todas = tuple(sorted(candidatos))
    return todas, externas, stdlib


def converter_classfile_para_resumo(info: ClassFileInfo) -> ResumoBytecodeJava:
    """Converte ClassFileInfo binário em ContratoJava normalizado e referências filtradas."""
    if info.access_flags & ACC_ANNOTATION:
        especie = "interface"
    elif info.access_flags & ACC_INTERFACE:
        especie = "interface"
    elif info.access_flags & ACC_ENUM:
        especie = "enum"
    elif info.eh_record:
        especie = "record"
    else:
        especie = "class"

    vis_tipo = _visibilidade_por_flags(info.access_flags)
    nome_tipo = _nome_simples_interno(info.this_class)

    super_limpa = ""
    if info.super_class and info.super_class not in _SUPERCLASSES_IMPLICITAS:
        super_limpa = _nome_simples_interno(info.super_class)

    interfaces_norm = tuple(
        sorted(i for i in (_nome_simples_interno(iface) for iface in info.interfaces) if i)
    )

    membros: Dict[str, MembroJavaInfo] = {}
    anotacoes_totais: Set[str] = set(_extrair_nomes_anotacoes(info.anotacoes))
    contagem_campos = 0
    contagem_metodos = 0
    tamanho_codigo_bytes = 0

    for campo in info.campos:
        if campo.access_flags & ACC_SYNTHETIC:
            continue
        contagem_campos += 1
        anotacoes_totais.update(_extrair_nomes_anotacoes(campo.anotacoes))
        vis = _visibilidade_por_flags(campo.access_flags)
        if vis not in ("public", "protected"):
            continue
        tipo_fonte = campo.assinatura_generica or campo.descritor
        tipo_campo, _ = _parsear_tipo_jvm(tipo_fonte, 0, 0)
        chave = f"field:{campo.nome}"
        membros[chave] = MembroJavaInfo(
            chave=chave,
            especie="campo",
            visibilidade=vis,
            nome=campo.nome,
            tipo_retorno=tipo_campo,
            assinatura_exibicao=f"{vis} {tipo_campo} {campo.nome}",
        )

    componentes_record_nomes = {comp[0] for comp in info.componentes_record}

    for metodo in info.metodos:
        if metodo.access_flags & (ACC_SYNTHETIC | ACC_BRIDGE):
            continue
        if metodo.nome == "<clinit>" or metodo.nome.startswith("lambda$"):
            continue
        if especie == "enum" and metodo.nome in ("values", "valueOf"):
            continue

        contagem_metodos += 1
        tamanho_codigo_bytes += metodo.tamanho_codigo
        anotacoes_totais.update(_extrair_nomes_anotacoes(metodo.anotacoes))

        vis = _visibilidade_por_flags(metodo.access_flags)
        if vis not in ("public", "protected"):
            continue

        sig_usada = metodo.assinatura_generica or metodo.descritor
        params, retorno = _parsear_descritor_metodo(
            sig_usada,
            eh_varargs=bool(metodo.access_flags & ACC_VARARGS),
        )

        # Em enum bytecode, construtor adiciona (String, int) sintéticos quando não há Signature genérica
        if metodo.nome == "<init>" and especie == "enum" and not metodo.assinatura_generica:
            if len(params) >= 2 and params[0] == "String" and params[1] == "int":
                params = params[2:]

        if especie == "record":
            # Records possuem cabeçalho e métodos gerados implícitos (equals/hashCode/toString e acessores)
            if metodo.nome in ("equals", "hashCode", "toString") and len(params) <= 1:
                continue
            if metodo.nome in componentes_record_nomes and not params:
                continue

        assinatura_params = ", ".join(params)
        if metodo.nome == "<init>":
            chave = f"ctor:{nome_tipo}({assinatura_params})"
            membros[chave] = MembroJavaInfo(
                chave=chave,
                especie="construtor",
                visibilidade=vis,
                nome=nome_tipo,
                assinatura_exibicao=f"{vis} {nome_tipo}({assinatura_params})",
            )
        else:
            chave = f"method:{metodo.nome}({assinatura_params})"
            membros[chave] = MembroJavaInfo(
                chave=chave,
                especie="metodo",
                visibilidade=vis,
                nome=metodo.nome,
                tipo_retorno=retorno,
                assinatura_exibicao=f"{vis} {retorno} {metodo.nome}({assinatura_params})",
            )

    for _comp_nome, _comp_desc, _comp_sig, comp_anots in info.componentes_record:
        anotacoes_totais.update(_extrair_nomes_anotacoes(comp_anots))

    contrato = ContratoJava(
        nome_tipo=nome_tipo,
        especie_tipo=especie,
        visibilidade=vis_tipo,
        superclasse=super_limpa,
        interfaces=interfaces_norm,
        membros=membros,
    )
    todas, externas, stdlib = _extrair_referencias_filtradas(info)

    return ResumoBytecodeJava(
        contrato=contrato,
        anotacoes=tuple(sorted(anotacoes_totais)),
        referencias_classes=todas,
        referencias_externas=externas,
        referencias_stdlib=stdlib,
        contagem_metodos=contagem_metodos,
        contagem_campos=contagem_campos,
        tamanho_codigo_bytes=tamanho_codigo_bytes,
        versao_major=info.major_version,
    )


class LeitorBytecodeJava(ProtocoloLeitorBytecodeJava):
    """Implementa leitura estrutural pura em Python para arquivos .class Java."""

    def __init__(self, configuracoes: ConfiguracoesSafePatch = CONFIGURACOES_PADRAO) -> None:
        self.configuracoes = configuracoes
        self._parser = LeitorClassFile(max_bytes=configuracoes.max_bytes_classfile_leitor)

    def extrair_de_bytes(self, dados: bytes, caminho_logico: str = "") -> Optional[ResumoBytecodeJava]:
        info = self._parser.parsear(dados, max_bytes=self.configuracoes.max_bytes_classfile_leitor)
        if info is None:
            return None
        return converter_classfile_para_resumo(info)
