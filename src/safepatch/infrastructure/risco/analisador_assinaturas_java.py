"""Scanner léxico O(n) de contratos e assinaturas públicas Java para detecção de breaking changes."""

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Set, Tuple

from safepatch.domain.modelos import AchadoRisco

_MAX_BYTES_JAVA = 2 * 1024 * 1024
_MAX_CHARS_LINHA = 16384
_ANOTACOES_DI_RUNTIME = frozenset(
    {
        "Autowired",
        "Inject",
        "Resource",
        "Value",
        "Bean",
        "Transactional",
        "Scheduled",
        "Schedules",
        "EventListener",
        "TransactionalEventListener",
        "FeignClient",
        "KafkaListener",
        "RabbitListener",
        "JmsListener",
        "RestController",
        "Controller",
        "Service",
        "Repository",
        "Component",
        "Configuration",
        "Aspect",
        "PreAuthorize",
        "PostAuthorize",
        "Secured",
        "RolesAllowed",
        "PostConstruct",
        "PreDestroy",
    }
)


def _limitar_linhas_java_incremental(linhas: Sequence[str]) -> str:
    """Concatena linhas truncadas por linha respeitando o teto global de bytes Java."""
    partes: List[str] = []
    acumulado = 0
    for linha in linhas:
        trecho = linha[:_MAX_CHARS_LINHA]
        restante = _MAX_BYTES_JAVA - acumulado
        if restante <= 0:
            break
        if len(trecho) > restante:
            partes.append(trecho[:restante])
            break
        partes.append(trecho)
        acumulado += len(trecho)
    return "".join(partes)
_MODIFICADORES_JAVA = {
    "public",
    "protected",
    "private",
    "static",
    "final",
    "abstract",
    "synchronized",
    "native",
    "strictfp",
    "default",
    "transient",
    "volatile",
    "sealed",
    "non-sealed",
}
_TIPOS_DECLARACAO = {"class", "interface", "enum", "record"}


@dataclass(frozen=True)
class MembroJavaInfo:
    """Representa um método, construtor ou campo público/protegido de uma classe Java."""

    chave: str
    especie: str  # "metodo", "construtor", "campo"
    visibilidade: str  # "public" | "protected"
    nome: str
    assinatura_exibicao: str
    tipo_retorno: str = ""


@dataclass(frozen=True)
class ContratoJava:
    """Contrato público/protegido extraído de um tipo Java."""

    nome_tipo: str = ""
    especie_tipo: str = "class"
    visibilidade: str = "package"
    superclasse: str = ""
    interfaces: Tuple[str, ...] = ()
    membros: Dict[str, MembroJavaInfo] = field(default_factory=dict)


def _remover_comentarios_e_mascarar_strings_linear(codigo: str) -> str:
    """Remove comentários /* */ e // e mascara strings em passagem única O(n)."""
    if len(codigo) > _MAX_BYTES_JAVA:
        codigo = codigo[:_MAX_BYTES_JAVA]

    saida: List[str] = []
    n = len(codigo)
    i = 0
    while i < n:
        ch = codigo[i]
        # Comentário de linha //
        if ch == "/" and i + 1 < n and codigo[i + 1] == "/":
            i += 2
            while i < n and codigo[i] not in ("\n", "\r"):
                i += 1
            continue
        # Comentário de bloco /* ... */
        if ch == "/" and i + 1 < n and codigo[i + 1] == "*":
            i += 2
            while i + 1 < n and not (codigo[i] == "*" and codigo[i + 1] == "/"):
                if codigo[i] == "\n":
                    saida.append("\n")
                i += 1
            i += 2 if i + 1 < n else 1
            continue
        # Bloco de texto Java 15+ (""" ... """)
        if codigo[i : i + 3] == '"""':
            i += 3
            while i < n:
                if codigo[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if codigo[i : i + 3] == '"""':
                    i += 3
                    break
                if codigo[i] == "\n":
                    saida.append("\n")
                i += 1
            saida.append(" __STR__ ")
            continue
        # Literal de string ou char
        if ch in ('"', "'"):
            delim = ch
            i += 1
            while i < n:
                c = codigo[i]
                if c == "\\" and i + 1 < n:
                    i += 2
                    continue
                if c == delim:
                    i += 1
                    break
                if c == "\n":
                    saida.append("\n")
                i += 1
            saida.append(" __STR__ ")
            continue
        saida.append(ch)
        i += 1
    return "".join(saida)


def _limpar_anotacoes_prefixo(texto: str) -> str:
    """Remove anotações @Anno(...) do início de uma declaração em passagem linear."""
    i = 0
    n = len(texto)
    while i < n:
        while i < n and texto[i].isspace():
            i += 1
        if i >= n or texto[i] != "@":
            break
        i += 1
        while i < n and (texto[i].isalnum() or texto[i] in ("_", ".")):
            i += 1
        while i < n and texto[i].isspace():
            i += 1
        if i < n and texto[i] == "(":
            prof = 1
            i += 1
            while i < n and prof > 0:
                if texto[i] == "(":
                    prof += 1
                elif texto[i] == ")":
                    prof -= 1
                i += 1
    return texto[i:].strip()


def _dividir_topo_por_virgula(texto: str) -> List[str]:
    """Divide uma lista de parâmetros/interfaces por vírgula fora de <> e ()."""
    partes: List[str] = []
    atual: List[str] = []
    ang = 0
    par = 0
    col = 0
    for ch in texto:
        if ch == "<":
            ang += 1
        elif ch == ">" and ang > 0:
            ang -= 1
        elif ch == "(":
            par += 1
        elif ch == ")" and par > 0:
            par -= 1
        elif ch == "[":
            col += 1
        elif ch == "]" and col > 0:
            col -= 1
        elif ch == "," and ang == 0 and par == 0 and col == 0:
            item = "".join(atual).strip()
            if item:
                partes.append(item)
            atual = []
            continue
        atual.append(ch)
    ultimo = "".join(atual).strip()
    if ultimo:
        partes.append(ultimo)
    return partes


def _normalizar_tipo_java(tipo_bruto: str) -> str:
    """Normaliza espaços internos de um tipo Java (ex: 'Map<String, Integer>' -> 'Map<String,Integer>')."""
    limpo = _limpar_anotacoes_prefixo(tipo_bruto)
    tokens = limpo.split()
    junto = " ".join(tokens)
    junto = junto.replace(" <", "<").replace("< ", "<").replace(" >", ">").replace(", ", ",")
    junto = junto.replace(" []", "[]").replace(" ...", "...")
    return junto


def _extrair_tipos_parametros(params_bruto: str) -> Tuple[str, ...]:
    """Extrai apenas os tipos normalizados dos parâmetros, descartando nomes locais/sintéticos."""
    conteudo = params_bruto.strip()
    if not conteudo:
        return ()
    tipos: List[str] = []
    for param in _dividir_topo_por_virgula(conteudo):
        sem_anno = _limpar_anotacoes_prefixo(param)
        # Remove modificador final de parâmetro
        partes = [p for p in sem_anno.split() if p != "final"]
        if not partes:
            continue
        if len(partes) == 1:
            tipos.append(_normalizar_tipo_java(partes[0]))
            continue
        # Reconstrói mantendo generics juntos para separar tipo do último identificador (nome)
        ultimo = partes[-1]
        if ultimo.endswith("]") and "[" in ultimo:
            # Caso raro: 'String args[]'
            sufixo_arr = ultimo[ultimo.find("[") :]
            tipo_str = _normalizar_tipo_java(" ".join(partes[:-1]) + sufixo_arr)
        else:
            tipo_str = _normalizar_tipo_java(" ".join(partes[:-1]))
        tipos.append(tipo_str)
    return tuple(tipos)


def _extrair_visibilidade(tokens: Sequence[str]) -> Tuple[str, List[str]]:
    """Extrai visibilidade e retorna tokens restantes sem modificadores."""
    vis = "package"
    restantes: List[str] = []
    for tok in tokens:
        if tok in ("public", "protected", "private"):
            vis = tok
        elif tok in _MODIFICADORES_JAVA:
            continue
        else:
            restantes.append(tok)
    return vis, restantes


def _parsear_cabecalho_tipo(cabecalho: str) -> Optional[Tuple[str, str, str, str, Tuple[str, ...]]]:
    """Interpreta cabeçalho de classe/interface/enum/record retornando (nome, especie, vis, super, ifaces)."""
    limpo = _limpar_anotacoes_prefixo(cabecalho)
    # Remove record(...) mantendo nome
    idx_paren = limpo.find("(")
    if idx_paren != -1:
        idx_fim_paren = limpo.rfind(")")
        if idx_fim_paren > idx_paren:
            limpo = limpo[:idx_paren] + " " + limpo[idx_fim_paren + 1 :]

    tokens = limpo.replace(",", " , ").split()
    vis = "package"
    idx_tipo = -1
    especie = "class"
    for idx, tok in enumerate(tokens):
        if tok in ("public", "protected", "private"):
            vis = tok
        elif tok in _TIPOS_DECLARACAO:
            especie = tok
            idx_tipo = idx
            break
    if idx_tipo == -1 or idx_tipo + 1 >= len(tokens):
        return None

    nome_tipo = tokens[idx_tipo + 1].split("<", 1)[0].strip()
    cauda = " ".join(tokens[idx_tipo + 2 :])

    superclasse = ""
    interfaces: List[str] = []

    def _ler_clausula(texto: str, palavra: str) -> str:
        pos = texto.find(f" {palavra} ")
        if pos == -1 and texto.startswith(f"{palavra} "):
            pos = 0
            inicio = len(palavra) + 1
        elif pos != -1:
            inicio = pos + len(palavra) + 2
        else:
            return ""
        fim = len(texto)
        for parada in (" implements ", " extends ", " permits "):
            if parada.strip() == palavra:
                continue
            p_idx = texto.find(parada, inicio)
            if p_idx != -1 and p_idx < fim:
                fim = p_idx
        return texto[inicio:fim].strip()

    ext_raw = _ler_clausula(cauda, "extends")
    imp_raw = _ler_clausula(cauda, "implements")
    if ext_raw:
        if especie == "interface":
            interfaces.extend(_normalizar_tipo_java(i) for i in _dividir_topo_por_virgula(ext_raw))
        else:
            superclasse = _normalizar_tipo_java(ext_raw)
    if imp_raw:
        interfaces.extend(_normalizar_tipo_java(i) for i in _dividir_topo_por_virgula(imp_raw))

    return nome_tipo, especie, vis, superclasse, tuple(sorted(i for i in interfaces if i))


def _parsear_membro(
    declaracao: str, nome_tipo: str, tem_corpo: bool
) -> Optional[MembroJavaInfo]:
    """Interpreta declaração de método, construtor ou campo no nível 1 da classe."""
    limpo = _limpar_anotacoes_prefixo(declaracao)
    if not limpo or limpo == "static" or limpo.startswith(("package ", "import ")):
        return None

    # Verifica se há lista de parâmetros (...)
    idx_abre = limpo.find("(")
    if idx_abre != -1:
        prof = 1
        j = idx_abre + 1
        n = len(limpo)
        while j < n and prof > 0:
            if limpo[j] == "(":
                prof += 1
            elif limpo[j] == ")":
                prof -= 1
            j += 1
        if prof == 0:
            antes_paren = limpo[:idx_abre].strip()
            params_str = limpo[idx_abre + 1 : j - 1]
            # Verifica se é método/construtor (não chamada com '=' antes de '(')
            if "=" not in antes_paren:
                tokens_antes = antes_paren.split()
                vis, sem_mods = _extrair_visibilidade(tokens_antes)
                if vis not in ("public", "protected") or not sem_mods:
                    return None
                # Remove possível <T> genérico do início do método
                if sem_mods[0].startswith("<"):
                    # Pula tokens até fechar '>'
                    ang = 0
                    idx_fim_gen = 0
                    for k, tk in enumerate(sem_mods):
                        ang += tk.count("<") - tk.count(">")
                        idx_fim_gen = k + 1
                        if ang <= 0:
                            break
                    sem_mods = sem_mods[idx_fim_gen:]
                if not sem_mods:
                    return None

                nome_membro = sem_mods[-1]
                tipos_params = _extrair_tipos_parametros(params_str)
                assinatura_params = ", ".join(tipos_params)

                if len(sem_mods) == 1 and nome_membro == nome_tipo:
                    chave = f"ctor:{nome_membro}({assinatura_params})"
                    return MembroJavaInfo(
                        chave=chave,
                        especie="construtor",
                        visibilidade=vis,
                        nome=nome_membro,
                        assinatura_exibicao=f"{vis} {nome_membro}({assinatura_params})",
                    )
                if len(sem_mods) >= 2:
                    retorno = _normalizar_tipo_java(" ".join(sem_mods[:-1]))
                    chave = f"method:{nome_membro}({assinatura_params})"
                    return MembroJavaInfo(
                        chave=chave,
                        especie="metodo",
                        visibilidade=vis,
                        nome=nome_membro,
                        tipo_retorno=retorno,
                        assinatura_exibicao=f"{vis} {retorno} {nome_membro}({assinatura_params})",
                    )

    if not tem_corpo or "=" in limpo:
        # Campo público/protegido (inclusive inicializado com expressão lambda/classe anônima contendo '{')
        parte_esq = limpo.split("=", 1)[0].strip()
        tokens = parte_esq.split()
        vis, sem_mods = _extrair_visibilidade(tokens)
        if vis in ("public", "protected") and len(sem_mods) >= 2:
            nome_campo = sem_mods[-1]
            tipo_campo = _normalizar_tipo_java(" ".join(sem_mods[:-1]))
            chave = f"field:{nome_campo}"
            return MembroJavaInfo(
                chave=chave,
                especie="campo",
                visibilidade=vis,
                nome=nome_campo,
                tipo_retorno=tipo_campo,
                assinatura_exibicao=f"{vis} {tipo_campo} {nome_campo}",
            )

    return None


def extrair_contrato_java(linhas: Sequence[str]) -> Optional[ContratoJava]:
    """Extrai o contrato público/protegido do tipo Java principal em O(n)."""
    codigo = _remover_comentarios_e_mascarar_strings_linear(
        _limitar_linhas_java_incremental(linhas)
    )
    if not codigo.strip():
        return None

    profundidade = 0
    paren_prof = 0
    buffer_stmt: List[str] = []
    nome_tipo = ""
    especie_tipo = "class"
    vis_tipo = "package"
    superclasse = ""
    interfaces: Tuple[str, ...] = ()
    membros: Dict[str, MembroJavaInfo] = {}
    tipo_encontrado = False

    for ch in codigo:
        if ch == "(":
            if profundidade <= 1:
                paren_prof += 1
                buffer_stmt.append(ch)
            continue
        if ch == ")":
            if profundidade <= 1:
                if paren_prof > 0:
                    paren_prof -= 1
                buffer_stmt.append(ch)
            continue

        if paren_prof > 0 and profundidade <= 1:
            buffer_stmt.append(ch)
            continue

        if ch == "{":
            decl = " ".join("".join(buffer_stmt).split())
            buffer_stmt = []
            if profundidade == 0 and not tipo_encontrado and decl:
                parsed_tipo = _parsear_cabecalho_tipo(decl)
                if parsed_tipo:
                    nome_tipo, especie_tipo, vis_tipo, superclasse, interfaces = parsed_tipo
                    tipo_encontrado = True
            elif profundidade == 1 and tipo_encontrado and decl:
                membro = _parsear_membro(decl, nome_tipo, tem_corpo=True)
                if membro is not None:
                    membros[membro.chave] = membro
            profundidade += 1
        elif ch == "}":
            buffer_stmt = []
            if profundidade > 0:
                profundidade -= 1
        elif ch == ";":
            decl = " ".join("".join(buffer_stmt).split())
            buffer_stmt = []
            if profundidade == 1 and tipo_encontrado and decl:
                membro = _parsear_membro(decl, nome_tipo, tem_corpo=False)
                if membro is not None:
                    membros[membro.chave] = membro
        else:
            if profundidade <= 1:
                buffer_stmt.append(ch)

    if not tipo_encontrado:
        return None

    return ContratoJava(
        nome_tipo=nome_tipo,
        especie_tipo=especie_tipo,
        visibilidade=vis_tipo,
        superclasse=superclasse,
        interfaces=interfaces,
        membros=membros,
    )


def _eh_segmento_identificador_java(seg: str) -> bool:
    if not seg:
        return False
    primeiro = seg[0]
    if not (primeiro.isalpha() or primeiro in ("_", "$")):
        return False
    return all(ch.isalnum() or ch in ("_", "$") for ch in seg[1:])


def extrair_imports_java(linhas: Sequence[str]) -> Set[Tuple[bool, str]]:
    """Extrai conjunto de (eh_static, alvo) de declarações `import` antes do primeiro bloco `{`."""
    codigo = _remover_comentarios_e_mascarar_strings_linear(
        _limitar_linhas_java_incremental(linhas)
    )
    if not codigo.strip():
        return set()

    pos_chave = codigo.find("{")
    cabecalho = codigo if pos_chave == -1 else codigo[:pos_chave]
    imports: Set[Tuple[bool, str]] = set()

    for stmt_raw in cabecalho.split(";"):
        stmt = " ".join(stmt_raw.split())
        if not stmt.startswith("import"):
            continue
        while " ." in stmt or ". " in stmt:
            stmt = stmt.replace(" .", ".").replace(". ", ".")
        tokens = stmt.split()
        if not tokens or tokens[0] != "import":
            continue
        if len(tokens) >= 2 and tokens[1] == "static":
            eh_static = True
            resto = tokens[2:]
        else:
            eh_static = False
            resto = tokens[1:]
        if len(resto) != 1:
            continue
        alvo = resto[0].strip(".")
        partes = alvo.split(".")
        if not partes:
            continue
        valido = True
        for idx, seg in enumerate(partes):
            if idx == len(partes) - 1 and seg == "*" and len(partes) >= 2:
                continue
            if not _eh_segmento_identificador_java(seg):
                valido = False
                break
        if valido:
            imports.add((eh_static, alvo))

    return imports


def extrair_anotacoes_java(linhas: Sequence[str], apenas_relevantes: bool = True) -> Set[str]:
    """Extrai apenas nomes simples de anotações Java (ex.: Autowired, Value) sem expor literais."""
    codigo = _remover_comentarios_e_mascarar_strings_linear(
        _limitar_linhas_java_incremental(linhas)
    )
    if not codigo:
        return set()

    anotacoes: Set[str] = set()
    n = len(codigo)
    i = 0
    while i < n:
        if codigo[i] != "@":
            i += 1
            continue
        if i > 0 and (codigo[i - 1].isalnum() or codigo[i - 1] in ("_", "$", ".")):
            i += 1
            continue
        j = i + 1
        while j < n and codigo[j].isspace():
            j += 1
        inicio = j
        while j < n and (codigo[j].isalnum() or codigo[j] in ("_", "$", ".")):
            j += 1
        token = codigo[inicio:j].strip(".")
        i = j if j > i + 1 else i + 1
        if not token:
            continue
        nome = token.rsplit(".", 1)[-1]
        if nome == "interface" or not _eh_segmento_identificador_java(nome):
            continue
        if not apenas_relevantes or nome in _ANOTACOES_DI_RUNTIME:
            anotacoes.add(nome)

    return anotacoes


def detectar_breaking_changes_contratos(
    caminho: str,
    contrato_base: Optional[ContratoJava],
    contrato_alvo: Optional[ContratoJava],
) -> List[AchadoRisco]:
    """Compara dois contratos Java já extraídos para detectar quebras de compatibilidade."""
    if contrato_base is None or contrato_alvo is None:
        return []

    achados: List[AchadoRisco] = []

    # 1. Redução de visibilidade da classe/interface
    if contrato_base.visibilidade == "public" and contrato_alvo.visibilidade != "public":
        achados.append(
            AchadoRisco(
                caminho=caminho,
                nivel="critico",
                categoria="breaking_change",
                titulo=f"Visibilidade pública removida do tipo {contrato_base.nome_tipo}",
                detalhe=f"Tipo passou de public para {contrato_alvo.visibilidade}",
            )
        )

    # 2. Alteração de superclasse ou remoção de interfaces implementadas
    if contrato_base.superclasse and contrato_base.superclasse != contrato_alvo.superclasse:
        achados.append(
            AchadoRisco(
                caminho=caminho,
                nivel="critico",
                categoria="breaking_change",
                titulo=f"Superclasse alterada em {contrato_base.nome_tipo}",
                detalhe=f"{contrato_base.superclasse} -> {contrato_alvo.superclasse or 'nenhuma'}",
            )
        )
    ifaces_removidas = set(contrato_base.interfaces) - set(contrato_alvo.interfaces)
    for iface in sorted(ifaces_removidas):
        achados.append(
            AchadoRisco(
                caminho=caminho,
                nivel="critico",
                categoria="breaking_change",
                titulo=f"Interface removida de {contrato_base.nome_tipo}: {iface}",
            )
        )

    # 3. Membros removidos ou alterados
    for chave, membro_base in contrato_base.membros.items():
        membro_alvo = contrato_alvo.membros.get(chave)
        if membro_alvo is None:
            nivel_membro = "critico" if membro_base.visibilidade == "public" else "alto"
            rotulo = {
                "metodo": "Método",
                "construtor": "Construtor",
                "campo": "Campo",
            }.get(membro_base.especie, "Membro")
            achados.append(
                AchadoRisco(
                    caminho=caminho,
                    nivel=nivel_membro,
                    categoria="breaking_change",
                    titulo=f"{rotulo} {membro_base.visibilidade} removido ou assinatura alterada",
                    detalhe=membro_base.assinatura_exibicao,
                )
            )
            continue

        if membro_base.visibilidade == "public" and membro_alvo.visibilidade == "protected":
            achados.append(
                AchadoRisco(
                    caminho=caminho,
                    nivel="critico",
                    categoria="breaking_change",
                    titulo=f"Visibilidade reduzida em {membro_base.nome}",
                    detalhe=f"{membro_base.assinatura_exibicao} -> {membro_alvo.assinatura_exibicao}",
                )
            )
        elif membro_base.tipo_retorno != membro_alvo.tipo_retorno:
            nivel_ret = "critico" if membro_base.visibilidade == "public" else "alto"
            achados.append(
                AchadoRisco(
                    caminho=caminho,
                    nivel=nivel_ret,
                    categoria="breaking_change",
                    titulo=f"Tipo de retorno/campo alterado em {membro_base.nome}",
                    detalhe=f"{membro_base.tipo_retorno} -> {membro_alvo.tipo_retorno}",
                )
            )

    return achados


def detectar_adicoes_contrato_java(
    contrato_base: Optional[ContratoJava],
    contrato_alvo: Optional[ContratoJava],
) -> Tuple[List[str], int, int]:
    """Identifica novos membros public/protected adicionados ao contrato alvo."""
    if contrato_base is None or contrato_alvo is None:
        return [], 0, 0

    novos_membros: List[str] = []
    qtd_construtores = 0
    for chave in sorted(contrato_alvo.membros.keys()):
        if chave not in contrato_base.membros:
            membro = contrato_alvo.membros[chave]
            novos_membros.append(membro.assinatura_exibicao)
            if membro.especie == "construtor":
                qtd_construtores += 1

    return novos_membros, len(novos_membros), qtd_construtores


def detectar_breaking_changes_java(
    caminho: str,
    linhas_base: Sequence[str],
    linhas_alvo: Sequence[str],
) -> List[AchadoRisco]:
    """Compara contratos Java base vs alvo e retorna achados de quebra de compatibilidade."""
    contrato_base = extrair_contrato_java(linhas_base)
    contrato_alvo = extrair_contrato_java(linhas_alvo)
    return detectar_breaking_changes_contratos(caminho, contrato_base, contrato_alvo)
