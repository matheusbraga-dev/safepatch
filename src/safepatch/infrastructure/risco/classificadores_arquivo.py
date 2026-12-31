"""Classificadores de arquivos e constantes de orçamento para análise de risco."""

from typing import Sequence, Set, Tuple

_EXTS_SEGURANCA = (".jks", ".p12", ".pfx", ".pem", ".key", ".crt", ".cer", ".keystore", ".truststore")
_EXTS_SCRIPTS = (".sh", ".bat", ".cmd", ".ps1")
_EXTS_CONFIG = (".properties", ".yml", ".yaml", ".xml")
_EXTS_TEXTO_GERAL = (
    ".kt",
    ".kts",
    ".groovy",
    ".scala",
    ".json",
    ".txt",
    ".csv",
    ".ini",
    ".toml",
    ".conf",
    ".env",
    ".jsp",
    ".html",
    ".htm",
    ".css",
    ".js",
    ".ts",
)

MAX_CONFIG_RISCO_BYTES = 1 * 1024 * 1024
MAX_ARQUIVO_RISCO_JAVA = 2 * 1024 * 1024
MAX_CLASSES_RISCO = 250
MAX_ORCAMENTO_JAVA = 32 * 1024 * 1024
MAX_TEXTO_GERAL_RISCO = 1 * 1024 * 1024
MAX_ORCAMENTO_TEXTO_GERAL = 8 * 1024 * 1024


def eh_sql(caminho: str) -> bool:
    norm = caminho.replace("\\", "/").lower()
    return norm.endswith(".sql") or "/db/migration/" in f"/{norm}"


def eh_seguranca(caminho: str) -> bool:
    norm = caminho.replace("\\", "/").lower()
    nome = norm.rsplit("/", 1)[-1]
    if norm.endswith(_EXTS_SEGURANCA):
        return True
    if "security" in nome and norm.endswith(_EXTS_CONFIG):
        return True
    if nome in ("id_rsa", "id_ed25519", "id_ecdsa") or nome.startswith(("secrets.", "credentials.")):
        return True
    return False


def eh_script(caminho: str) -> bool:
    return caminho.lower().endswith(_EXTS_SCRIPTS)


def eh_config(caminho: str) -> bool:
    norm = caminho.replace("\\", "/").lower()
    nome = norm.rsplit("/", 1)[-1]
    return norm.endswith(_EXTS_CONFIG) or nome == "manifest.mf"


def eh_codigo_java(caminho: str) -> bool:
    return caminho.lower().endswith((".class", ".java"))


def eh_texto_geral(caminho: str) -> bool:
    return caminho.lower().endswith(_EXTS_TEXTO_GERAL)


def eh_stdlib_java(alvo: str) -> bool:
    return alvo.startswith("java.")


def import_coberto_na_base(
    imp: Tuple[bool, str],
    imports_base: Set[Tuple[bool, str]],
) -> bool:
    if imp in imports_base:
        return True
    eh_static, alvo = imp
    if not eh_static and "." in alvo:
        pacote = alvo.rsplit(".", 1)[0]
        if (False, f"{pacote}.*") in imports_base:
            return True
    return False


def formatar_lista_resumida(itens: Sequence[str], limite: int = 6) -> str:
    exibidos = list(itens[:limite])
    sufixo = f" (+{len(itens) - limite})" if len(itens) > limite else ""
    return ", ".join(exibidos) + sufixo


def contar_linhas_adicionadas_diff(linhas_diff: Sequence[str], ignorar_imports_java: bool = False) -> int:
    total = 0
    for linha in linhas_diff:
        if not linha.startswith("+") or linha.startswith("+++"):
            continue
        conteudo = linha[1:].strip()
        if not conteudo:
            continue
        if ignorar_imports_java and conteudo.startswith("import "):
            continue
        total += 1
    return total


def medir_bytes_linhas(linhas: Sequence[str], teto_bytes: int) -> Tuple[int, bool]:
    acum = 0
    for linha in linhas:
        acum += len(linha.encode("utf-8", errors="replace"))
        if acum > teto_bytes:
            return acum, True
    return acum, False
