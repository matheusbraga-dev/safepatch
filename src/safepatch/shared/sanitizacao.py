"""Funções de sanitização e proteção contra XSS / injeção de código."""

import html
import re
from typing import Any, Optional, Sequence
from urllib.parse import urlparse

_REGEX_URI_CREDENCIAIS = re.compile(
    r"((?:(?:jdbc:[a-z0-9_+.-]+)|ssh|sftp|http|https|git|amqps?|rediss?|mongodb(?:\+srv)?)://[^:/@\s]*:)([^/\s]+)(@)",
    re.IGNORECASE,
)
_REGEX_HTTP_TOKEN_SOLO = re.compile(
    r"((?:https?|git)://)([^:/@\s]+)(@)",
    re.IGNORECASE,
)
_REGEX_ANSI_ESCAPE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_REGEX_SHA_GIT = re.compile(r"^[0-9a-fA-F]{7,64}$")


def mascarar_uri_ssh(texto: str) -> str:
    """Mascara senhas e tokens embutidos em URIs (SSH, SFTP, HTTP/HTTPS, Git, JDBC, Redis, AMQP, Mongo)."""
    if not texto:
        return texto
    resultado = _REGEX_URI_CREDENCIAIS.sub(r"\1***\3", str(texto))
    return _REGEX_HTTP_TOKEN_SOLO.sub(r"\1***\3", resultado)


def sanitizar_texto_console(texto: str) -> str:
    """Remove sequências ANSI e caracteres de controle para prevenir injeção de escape no terminal."""
    if not texto:
        return ""
    sem_ansi = _REGEX_ANSI_ESCAPE.sub("", str(texto))
    return "".join(" " if (ord(ch) < 32 or ord(ch) == 127) else ch for ch in sem_ansi)


def validar_sha_git(sha: Optional[str]) -> bool:
    """Valida se o identificador Git é um hash hexadecimal válido e não-nulo."""
    if not sha or not isinstance(sha, str):
        return False
    limpo = sha.strip()
    if not _REGEX_SHA_GIT.fullmatch(limpo):
        return False
    return limpo != ("0" * len(limpo))


def sanitizar_url_http(url: Optional[str]) -> Optional[str]:
    """Valida e sanitiza URL para links externos seguros (apenas http/https sem credenciais)."""
    if not url or not isinstance(url, str):
        return None
    candidata = url.strip()
    if not candidata:
        return None
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in candidata):
        return None
    try:
        parsed = urlparse(candidata)
    except ValueError:
        return None
    if parsed.scheme.lower() not in ("http", "https"):
        return None
    if not parsed.hostname:
        return None
    if parsed.username is not None or parsed.password is not None:
        return None
    return candidata


def escapar_json_para_html(texto_json: str) -> str:
    """Escapa caracteres perigosos ao embutir JSON dentro de <script type='application/json'>."""
    return (
        texto_json.replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def mascarar_credenciais_em_objeto(valor: Any) -> Any:
    """Percorre recursivamente estruturas Python mascarando senhas de URIs SSH."""
    if isinstance(valor, str):
        return mascarar_uri_ssh(valor)
    if isinstance(valor, dict):
        return {k: mascarar_credenciais_em_objeto(v) for k, v in valor.items()}
    if isinstance(valor, list):
        return [mascarar_credenciais_em_objeto(item) for item in valor]
    if isinstance(valor, tuple):
        return tuple(mascarar_credenciais_em_objeto(item) for item in valor)
    return valor


def escapar_html(texto: str) -> str:
    """Escapa caracteres HTML para exibição segura em relatórios web."""
    return html.escape(texto, quote=True)


def formatar_diff_html(linhas_diff: Sequence[str]) -> str:
    """Converte linhas de unified diff em blocos HTML sanitizados e com classes semânticas."""
    html_linhas = []
    for linha in linhas_diff:
        linha_limpa = linha.rstrip("\r\n")
        linha_escapada = escapar_html(linha_limpa)

        if (
            linha_limpa.startswith("diff --git")
            or linha_limpa.startswith("new file")
            or linha_limpa.startswith("deleted file")
            or linha_limpa.startswith("Binary file")
            or linha_limpa.startswith("---")
            or linha_limpa.startswith("+++")
        ):
            classe = "diff-meta"
        elif linha_limpa.startswith("@@"):
            classe = "diff-hunk"
        elif linha_limpa.startswith("+"):
            classe = "diff-add"
        elif linha_limpa.startswith("-"):
            classe = "diff-del"
        else:
            classe = "diff-ctx"

        html_linhas.append(f'<div class="diff-line {classe}">{linha_escapada}</div>')

    return "\n".join(html_linhas)
