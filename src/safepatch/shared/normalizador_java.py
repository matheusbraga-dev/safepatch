"""Utilitários de normalização e extração semântica para código-fonte Java."""

import re
from typing import List, Optional, Tuple

PREFIXOS_CONTAINER_JAVA: Tuple[str, ...] = ("BOOT-INF/classes/", "WEB-INF/classes/")


def remover_prefixo_container_java(caminho: str) -> str:
    """Remove prefixos padrão de containers Java (BOOT-INF/classes/, WEB-INF/classes/)."""
    limpo = caminho.replace("\\", "/").lstrip("/")
    for prefixo in PREFIXOS_CONTAINER_JAVA:
        if limpo.startswith(prefixo):
            return limpo[len(prefixo) :]
    return limpo


def candidatos_caminho_interno(caminho_interno: str) -> List[str]:
    """Gera candidatos de caminho interno considerando prefixos de fat JAR/WAR."""
    limpo = caminho_interno.replace("\\", "/").lstrip("/")
    candidatos = [limpo]
    sem_prefixo = remover_prefixo_container_java(limpo)
    if sem_prefixo != limpo:
        candidatos.append(sem_prefixo)
    else:
        for prefixo in PREFIXOS_CONTAINER_JAVA:
            candidatos.append(f"{prefixo}{sem_prefixo}")
    return candidatos


def _decodificar_escapes_unicode(codigo: str) -> str:
    """Converte escapes Unicode \\uXXXX emitidos pelo CFR para caracteres equivalentes."""
    return re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), codigo)


def _normalizar_espacos_anotacao(match: re.Match) -> str:
    """Remove espaços ao redor de '=' fora de strings nos atributos de uma anotação."""
    nome = match.group(1)
    corpo = match.group(2)
    partes: List[str] = []
    em_str: Optional[str] = None
    i = 0
    while i < len(corpo):
        ch = corpo[i]
        if em_str:
            partes.append(ch)
            if ch == "\\" and i + 1 < len(corpo):
                partes.append(corpo[i + 1])
                i += 2
                continue
            if ch == em_str:
                em_str = None
            i += 1
            continue
        if ch in ('"', "'"):
            em_str = ch
            partes.append(ch)
            i += 1
            continue
        if ch == "=":
            while partes and partes[-1] == " ":
                partes.pop()
            partes.append("=")
            i += 1
            while i < len(corpo) and corpo[i] == " ":
                i += 1
            continue
        partes.append(ch)
        i += 1
    return f"@{nome}({''.join(partes)})"


def _normalizar_anotacoes_valor_unico(codigo: str) -> str:
    """Padroniza @Anotacao(value=...), @Anotacao(value={...}) e espaços em atributos."""
    codigo = re.sub(r'@(\w+)\(\s*(?:value\s*=\s*)?\{\s*("[^"]*")\s*\}\s*\)', r"@\1(\2)", codigo)
    codigo = re.sub(r"@(\w+)\(\s*value\s*=\s*", r"@\1(", codigo)
    return re.sub(r"@(\w+)\(([^()]*)\)", _normalizar_espacos_anotacao, codigo)


def _remover_anotacoes_duplicadas_cfr(codigo: str) -> str:
    """Remove anotações idênticas repetidas pelo CFR em componentes de record."""
    padrao_seq = re.compile(r"((?:@\w+(?:\([^)]*\))?[ \t]+){2,})")

    def dedup(m: re.Match) -> str:
        tokens = re.findall(r"@\w+(?:\([^)]*\))?", m.group(1))
        vistos = set()
        unicos: List[str] = []
        for tok in tokens:
            if tok not in vistos:
                vistos.add(tok)
                unicos.append(tok)
        return " ".join(unicos) + " "

    return padrao_seq.sub(dedup, codigo)


def _unir_chamadas_encadeadas(codigo: str) -> str:
    """Une chamadas encadeadas quebradas em múltiplas linhas (ex: '\\n    .orElse(null)')."""
    return re.sub(r"\r?\n[ \t]*(\.)", r"\1", codigo)


def _normalizar_if_instrucao_unica(codigo: str) -> str:
    """Padroniza 'if (cond) { stmt; }' de linha única para 'if (cond) stmt;'."""
    return re.sub(
        r"\bif\s*\(([^()\n]+)\)\s*\{\s*\r?\n?\s*([^\n{};]+;)\s*\r?\n?\s*\}",
        r"if (\1) \2",
        codigo,
    )


def _compactar_cabecalhos_multilinhas(codigo: str) -> str:
    """Compacta declarações de record/métodos com parênteses balanceados em múltiplas linhas."""
    resultado: List[str] = []
    i = 0
    tamanho = len(codigo)
    em_string: Optional[str] = None

    while i < tamanho:
        ch = codigo[i]
        if em_string:
            resultado.append(ch)
            if ch == "\\" and i + 1 < tamanho:
                resultado.append(codigo[i + 1])
                i += 2
                continue
            if ch == em_string:
                em_string = None
            i += 1
            continue

        if ch in ('"', "'"):
            em_string = ch
            resultado.append(ch)
            i += 1
            continue

        if ch == "(":
            # Verifica se há quebra de linha dentro deste grupo de parênteses balanceados
            profundidade = 1
            j = i + 1
            str_interna: Optional[str] = None
            tem_quebra = False
            while j < tamanho and profundidade > 0:
                c = codigo[j]
                if str_interna:
                    if c == "\\" and j + 1 < tamanho:
                        j += 2
                        continue
                    if c == str_interna:
                        str_interna = None
                else:
                    if c in ('"', "'"):
                        str_interna = c
                    elif c == "(":
                        profundidade += 1
                    elif c == ")":
                        profundidade -= 1
                    elif c in ("\n", "\r"):
                        tem_quebra = True
                j += 1

            if profundidade == 0 and tem_quebra:
                conteudo_interno = codigo[i + 1 : j - 1]
                # Compacta apenas fora de literais de string
                compactado = " ".join(conteudo_interno.split())
                compactado = re.sub(r"\(\s+", "(", compactado)
                compactado = re.sub(r"\s+\)", ")", compactado)
                resultado.append(f"({compactado})")
                i = j
                continue

        resultado.append(ch)
        i += 1

    return "".join(resultado)


def extrair_declaracao_pacote(conteudo: str) -> str:
    """Extrai o nome do pacote declarado em um arquivo de código-fonte Java.

    Exemplo:
        'package com.empresa.service;' -> 'com.empresa.service'
    """
    if not conteudo:
        return ""
    conteudo_limpo = conteudo.replace("\ufeff", "")
    match = re.search(r"^\s*package\s+([\w\.]+)\s*;", conteudo_limpo, re.MULTILINE)
    if match:
        return match.group(1).strip()
    return ""


def _normalizar_parametros_metodos(codigo: str) -> str:
    """Substitui nomes de parâmetros em métodos/construtores e seus corpos por marcadores canônicos.

    Isso neutraliza a divergência entre nomes sintéticos gerados pelo descompilador
    (ex: 'Long l, String string') e nomes originais da IDE (ex: 'Long id, String name').
    """
    # 1. Mascara literais de strings temporariamente para evitar chaves e variáveis falsas
    strings: List[str] = []

    def mascarar_str(m: re.Match) -> str:
        idx = len(strings)
        strings.append(m.group(0))
        return f"___LIT_STR_{idx}___"

    codigo_mascarado = re.sub(r'"(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\'', mascarar_str, codigo)

    # 2. Padrão para cabeçalho de método ou construtor Java (sem quantificadores \s sobrepostos)
    padrao_cabecalho = re.compile(
        r"((?:(?:public|protected|private|static|final|synchronized|abstract)\s+)*"
        r"[\w<>\[\],]+(?:\s+[\w<>\[\],]+)*\s+(\w+)\s*\(([^)]*)\)\s*(?:throws\s+[\w\s,]+)?\s*\{)",
        re.MULTILINE,
    )

    partes: List[str] = []
    ultimo_indice = 0

    for match in padrao_cabecalho.finditer(codigo_mascarado):
        inicio_bloco = match.start()
        if inicio_bloco < ultimo_indice:
            continue

        abertura_chaves = match.end() - 1
        params_str = match.group(3).strip()

        # Encontra o fechamento da chave correspondente por profundidade
        profundidade = 1
        atual = abertura_chaves + 1
        tamanho_total = len(codigo_mascarado)
        while atual < tamanho_total and profundidade > 0:
            char = codigo_mascarado[atual]
            if char == "{":
                profundidade += 1
            elif char == "}":
                profundidade -= 1
            atual += 1

        if profundidade != 0:
            continue

        corpo = codigo_mascarado[abertura_chaves + 1 : atual - 1]

        if params_str:
            lista_params = [p.strip() for p in params_str.split(",") if p.strip()]
            novos_params: List[str] = []
            corpo_norm = corpo
            for idx, p in enumerate(lista_params):
                tokens = p.split()
                if len(tokens) >= 2:
                    tipo_param = " ".join(tokens[:-1])
                    nome_param = tokens[-1]
                    marcador = f"__p_{idx}__"
                    novos_params.append(f"{tipo_param} {marcador}")
                    # Substitui apenas ocorrências do parâmetro NÃO precedidas por ponto
                    corpo_norm = re.sub(r"(?<!\.)\b" + re.escape(nome_param) + r"\b", marcador, corpo_norm)
                else:
                    novos_params.append(p)

            cabecalho_antigo = match.group(1)
            inicio_paren = cabecalho_antigo.find("(")
            fim_paren = cabecalho_antigo.rfind(")")
            novo_cabecalho = (
                cabecalho_antigo[: inicio_paren + 1]
                + ", ".join(novos_params)
                + cabecalho_antigo[fim_paren:]
            )

            partes.append(codigo_mascarado[ultimo_indice:inicio_bloco])
            partes.append(f"{novo_cabecalho}{corpo_norm}}}")
            ultimo_indice = atual
        else:
            partes.append(codigo_mascarado[ultimo_indice:atual])
            ultimo_indice = atual

    partes.append(codigo_mascarado[ultimo_indice:])
    resultado = "".join(partes)

    # Restaura literais de string
    for idx, s in enumerate(strings):
        resultado = resultado.replace(f"___LIT_STR_{idx}___", s)

    return resultado


def _remover_comentarios_preservando_strings(
    codigo: str, preservar_quebras_bloco: bool = False
) -> str:
    """Remove comentários /* */ e // em O(n) sem corromper literais de string/char."""
    saida: List[str] = []
    n = len(codigo)
    i = 0
    while i < n:
        ch = codigo[i]
        if ch in ('"', "'"):
            delim = ch
            saida.append(ch)
            i += 1
            while i < n:
                c = codigo[i]
                saida.append(c)
                if c == "\\" and i + 1 < n:
                    saida.append(codigo[i + 1])
                    i += 2
                    continue
                i += 1
                if c == delim:
                    break
            continue
        if ch == "/" and i + 1 < n and codigo[i + 1] == "/":
            i += 2
            while i < n and codigo[i] not in ("\n", "\r"):
                i += 1
            continue
        if ch == "/" and i + 1 < n and codigo[i + 1] == "*":
            i += 2
            while i + 1 < n and not (codigo[i] == "*" and codigo[i + 1] == "/"):
                if preservar_quebras_bloco and codigo[i] == "\n":
                    saida.append("\n")
                i += 1
            i += 2 if i + 1 < n else 1
            continue
        saida.append(ch)
        i += 1
    return "".join(saida)


def normalizar_codigo_java(codigo: str) -> str:
    """Normaliza o código-fonte Java removendo comentários e padronizando semântica.

    Permite confrontar semântica e lógica entre o código-fonte escrito por humanos
    e o código descompilado gerado a partir de bytecode .class.
    """
    if not codigo:
        return ""

    # 1. Remove UTF-8 BOM em qualquer posição
    codigo = codigo.replace("\ufeff", "")

    # 2 e 3. Remove comentários /* ... */ e // ... preservando strings (ex: URLs)
    codigo = _remover_comentarios_preservando_strings(codigo, preservar_quebras_bloco=False)

    # 4. Remove anotações exclusivas de tempo de compilação sem efeito no bytecode
    codigo = re.sub(r"^\s*@Override\b\s*", "", codigo, flags=re.MULTILINE)

    # 5. Remove imports (o compilador javac descarta imports não utilizados no bytecode;
    # os tipos reais utilizados continuam validados nas declarações e corpos de métodos)
    codigo = re.sub(r"^\s*import\s+[\w\.\*]+;\s*$", "", codigo, flags=re.MULTILINE)

    # 6. Padroniza escapes Unicode, anotações, cabeçalhos multilinhas e chamadas encadeadas
    codigo = _decodificar_escapes_unicode(codigo)
    codigo = _normalizar_anotacoes_valor_unico(codigo)
    codigo = _compactar_cabecalhos_multilinhas(codigo)
    codigo = _remover_anotacoes_duplicadas_cfr(codigo)
    codigo = _unir_chamadas_encadeadas(codigo)
    codigo = _normalizar_if_instrucao_unica(codigo)

    # 7. Normaliza nomes de parâmetros de métodos/construtores
    codigo = _normalizar_parametros_metodos(codigo)

    # 8. Normaliza uso do qualificador 'this.', casts sintéticos do CFR e chaves vazias
    codigo = re.sub(r"\bthis\.", "", codigo)
    codigo = re.sub(r"\((?:Object|HttpStatusCode|CharSequence|Serializable)\)\s*", "", codigo)
    codigo = re.sub(r"\{\s*\}", "{}", codigo)

    # 9. Normaliza espaçamento linha a linha
    linhas_normalizadas: List[str] = []
    for linha in codigo.splitlines():
        linha_limpa = " ".join(linha.strip().split())
        if linha_limpa:
            linhas_normalizadas.append(linha_limpa)

    return "\n".join(linhas_normalizadas)


def normalizar_linhas_para_diff_java(linhas: List[str]) -> List[str]:
    """Normaliza ruídos de descompilação CFR preservando imports e indentação para diff legível."""
    codigo = "".join(linhas).replace("\ufeff", "")
    codigo = _remover_comentarios_preservando_strings(codigo, preservar_quebras_bloco=True)
    codigo = re.sub(r"^\s*@Override\b\s*", "", codigo, flags=re.MULTILINE)
    codigo = _decodificar_escapes_unicode(codigo)
    codigo = _normalizar_anotacoes_valor_unico(codigo)
    codigo = _compactar_cabecalhos_multilinhas(codigo)
    codigo = _remover_anotacoes_duplicadas_cfr(codigo)
    codigo = _unir_chamadas_encadeadas(codigo)
    codigo = _normalizar_if_instrucao_unica(codigo)
    codigo = re.sub(r"\bthis\.", "", codigo)
    codigo = re.sub(r"\((?:Object|HttpStatusCode|CharSequence|Serializable)\)\s*", "", codigo)

    resultado: List[str] = []
    for linha in codigo.splitlines():
        conteudo = " ".join(linha.strip().split())
        if not conteudo:
            continue
        indent = linha[: len(linha) - len(linha.lstrip(" \t"))]
        resultado.append(f"{indent}{conteudo}\n")
    return resultado


def remover_cabecalho_cfr(linhas: List[str]) -> List[str]:
    """Remove o bloco inicial de comentários gerado pelo descompilador CFR."""
    if not linhas:
        return []

    # Procura se as primeiras linhas contêm a assinatura do CFR
    primeiras_linhas = "".join(linhas[:10])
    if "Decompiled with CFR" in primeiras_linhas or "/*\n * Decompiled with CFR" in primeiras_linhas:
        idx_fim_comentario = 0
        for i, linha in enumerate(linhas):
            if "*/" in linha:
                idx_fim_comentario = i + 1
                break
        # Pula eventuais linhas em branco após o cabeçalho
        while idx_fim_comentario < len(linhas) and not linhas[idx_fim_comentario].strip():
            idx_fim_comentario += 1
        return [linha.replace("\ufeff", "") for linha in linhas[idx_fim_comentario:]]

    return [linha.replace("\ufeff", "") for linha in linhas]


def sao_codigos_java_equivalentes(codigo_a: str, codigo_b: str) -> bool:
    """Verifica se dois trechos de código Java possuem equivalência lógica, desconsiderando comentários e estilo."""
    return normalizar_codigo_java(codigo_a) == normalizar_codigo_java(codigo_b)

