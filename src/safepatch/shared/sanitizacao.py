"""Funções de sanitização e proteção contra XSS / injeção de código."""

import html
import re
from typing import Any, Sequence

_REGEX_URI_SSH_SENHA = re.compile(r"((?:ssh|sftp)://[^:/@\s]+:)([^@/\s]+)(@)", re.IGNORECASE)


def mascarar_uri_ssh(texto: str) -> str:
    """Mascara senhas embutidas em URIs SSH/SFTP (ex: ssh://user:pass@host -> ssh://user:***@host)."""
    if not texto:
        return texto
    return _REGEX_URI_SSH_SENHA.sub(r"\1***\3", str(texto))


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
