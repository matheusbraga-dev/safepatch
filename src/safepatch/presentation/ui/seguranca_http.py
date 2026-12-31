"""Controles de segurança HTTP, CSP, validação anti-CSRF e leitura JSON limitada da Web UI."""

import hashlib
import hmac
import json
import os
import urllib.parse
from http import HTTPStatus
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Tuple

from safepatch.domain.excecoes import PacoteInvalidoError
from safepatch.infrastructure.remoto.uri_ssh import eh_destino_ssh
from safepatch.infrastructure.sistema_arquivos.seguranca_caminhos import caminho_dentro_da_raiz
from safepatch.shared.sanitizacao import mascarar_uri_ssh

MAX_CORPO_JSON_BYTES = 1_048_576  # 1 MB

ASSETS_PERMITIDOS_UI: Dict[str, Tuple[str, str]] = {
    "/assets/app.css": ("app.css", "text/css; charset=utf-8"),
    "/assets/i18n.js": ("i18n.js", "application/javascript; charset=utf-8"),
    "/assets/arvore.js": ("arvore.js", "application/javascript; charset=utf-8"),
    "/assets/app.js": ("app.js", "application/javascript; charset=utf-8"),
}


def parsear_porta_opcional(valor: Any) -> Optional[int]:
    """Valida porta SSH opcional dentro do intervalo TCP padrão 1..65535."""
    if valor is None or str(valor).strip() == "":
        return None
    if isinstance(valor, bool):
        raise PacoteInvalidoError("Porta SSH inválida.")
    try:
        porta = int(valor)
    except (TypeError, ValueError) as err:
        raise PacoteInvalidoError("Porta SSH inválida.") from err
    if porta < 1 or porta > 65535:
        raise PacoteInvalidoError("Porta SSH deve estar entre 1 e 65535.")
    return porta


def validar_caminho_local_confinado(
    raiz_local: Optional[Path],
    caminho: str,
    permitir_ssh: bool = True,
) -> str:
    """Valida caminho local (com confinamento opcional a raiz_local) e bloqueia URIs SSH quando local-only."""
    if not caminho:
        return caminho
    if "\x00" in caminho:
        raise PacoteInvalidoError("Caminho inválido (caractere nulo).")
    if eh_destino_ssh(caminho):
        if not permitir_ssh:
            raise PacoteInvalidoError(
                f"Destino SSH não permitido para este campo local: '{mascarar_uri_ssh(caminho)}'."
            )
        return caminho
    if raiz_local is None:
        return caminho
    p = Path(caminho).expanduser()
    candidato = p if p.is_absolute() else (raiz_local / p)
    if not caminho_dentro_da_raiz(raiz_local, candidato):
        raise PacoteInvalidoError(f"Caminho fora da raiz permitida: '{caminho}'.")
    return str(candidato.resolve())


def calcular_sha256_streaming(caminho: Path) -> Tuple[str, int]:
    """Calcula SHA-256 em C (`hashlib.file_digest` Python 3.11+) e tamanho de arquivo local."""
    with open(caminho, "rb") as f:
        digest = hashlib.file_digest(f, "sha256").hexdigest()
        f.seek(0, os.SEEK_END)
        total = f.tell()
    return digest, total


def aplicar_headers_seguranca(
    handler: Any,
    content_type: str,
    content_length: Optional[int] = None,
) -> None:
    """Aplica cabeçalhos estritos anti-XSS, anti-clickjacking e CSP offline."""
    handler.send_header("Content-Type", content_type)
    handler.send_header("X-Content-Type-Options", "nosniff")
    handler.send_header("X-Frame-Options", "DENY")
    handler.send_header("Referrer-Policy", "no-referrer")
    handler.send_header("Cache-Control", "no-store")
    handler.send_header(
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self'; style-src 'self'; "
        "img-src 'self' data:; connect-src 'self'; object-src 'none'; "
        "base-uri 'none'; frame-ancestors 'none'",
    )
    if content_length is not None:
        handler.send_header("Content-Length", str(content_length))


def validar_host_e_origem(
    headers: Any,
    hosts_permitidos: Tuple[str, ...],
    origens_permitidas: Tuple[str, ...],
    token_esperado: str,
    exigir_token: bool,
    enviar_erro_fn: Callable[[HTTPStatus, str, str], None],
) -> bool:
    """Valida Host, Origin, Referer, Sec-Fetch-Site e token de sessão CSRF."""
    host = (headers.get("Host") or "").strip().lower()
    if host not in hosts_permitidos:
        enviar_erro_fn(HTTPStatus.FORBIDDEN, "AcessoNegado", "Cabeçalho Host não autorizado.")
        return False

    origin = (headers.get("Origin") or "").strip().lower()
    if origin and origin not in origens_permitidas:
        enviar_erro_fn(HTTPStatus.FORBIDDEN, "OrigemNaoPermitida", "Origem cross-origin bloqueada.")
        return False

    referer = (headers.get("Referer") or "").strip()
    if referer:
        parsed_ref = urllib.parse.urlparse(referer)
        if parsed_ref.netloc.lower() not in hosts_permitidos:
            enviar_erro_fn(HTTPStatus.FORBIDDEN, "OrigemNaoPermitida", "Referer não autorizado.")
            return False

    sec_fetch_site = (headers.get("Sec-Fetch-Site") or "").strip().lower()
    if sec_fetch_site and sec_fetch_site not in ("same-origin", "none"):
        enviar_erro_fn(
            HTTPStatus.FORBIDDEN,
            "OrigemNaoPermitida",
            "Cabeçalho Sec-Fetch-Site não autorizado.",
        )
        return False

    if exigir_token:
        token_req = (headers.get("X-SafePatch-Token") or "").strip()
        if not token_req or not hmac.compare_digest(token_req, token_esperado):
            enviar_erro_fn(HTTPStatus.FORBIDDEN, "TokenInvalido", "Token de sessão inválido ou ausente.")
            return False

    return True


def ler_json_corpo(
    headers: Any,
    rfile: Any,
    max_bytes: int = MAX_CORPO_JSON_BYTES,
) -> Dict[str, Any]:
    """Lê e valida corpo JSON delimitado por Content-Length (sem chunked e até max_bytes)."""
    if "chunked" in (headers.get("Transfer-Encoding") or "").lower():
        raise PacoteInvalidoError("Transfer-Encoding chunked não suportado; informe Content-Length.")
    raw_len = headers.get("Content-Length")
    if raw_len is None:
        return {}
    try:
        tamanho = int(raw_len)
    except ValueError as err:
        raise PacoteInvalidoError("Cabeçalho Content-Length inválido.") from err
    if tamanho < 0:
        raise PacoteInvalidoError("Cabeçalho Content-Length não pode ser negativo.")
    if tamanho > max_bytes:
        raise ValueError("CORPO_EXCEDIDO")
    if tamanho == 0:
        return {}
    bruto = rfile.read(tamanho)
    try:
        obj = json.loads(bruto.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as err:
        raise PacoteInvalidoError("Corpo JSON malformado.") from err
    if not isinstance(obj, dict):
        raise PacoteInvalidoError("O payload JSON deve ser um objeto.")
    return obj
