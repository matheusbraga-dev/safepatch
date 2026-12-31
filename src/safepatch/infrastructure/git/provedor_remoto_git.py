"""Resolução de URLs remotas e extração de metadados de Merge/Pull Requests no Git."""

import re
from pathlib import Path
from typing import Callable, Dict, Optional, Tuple
from urllib.parse import urlparse

from safepatch.domain.modelos import CommitGitInfo
from safepatch.shared.sanitizacao import (
    mascarar_uri_ssh,
    sanitizar_url_http,
    validar_sha_git,
)

MAX_CONSULTAS_ANCESTRY = 25

_REGEX_SCP_GIT = re.compile(r"^[^@\s]+@([^:/\s]+):([^?\s#]+)$")
_REGEX_MR_GITLAB_SEE = re.compile(r"See merge request\s+[^\s!]*!(\d+)", re.IGNORECASE)
_REGEX_MR_GITLAB_INLINE = re.compile(r"\(!(\d+)\)")
_REGEX_PR_GITHUB_MERGE = re.compile(r"Merge pull request #(\d+)\b", re.IGNORECASE)
_REGEX_PR_INLINE = re.compile(r"\(#(\d+)\)")
_REGEX_PR_AZURE = re.compile(r"Merged PR\s+(\d+)\s*:", re.IGNORECASE)
_REGEX_PR_BITBUCKET = re.compile(r"Merged in\s+\S+\s+\(pull request #(\d+)\)", re.IGNORECASE)


def extrair_mr_de_texto(mensagem: str, corpo: str = "") -> Optional[Tuple[str, Optional[str], str]]:
    """Extrai (mr_id, mr_titulo, origem_provedor) de mensagens de commit/merge."""
    texto_completo = f"{mensagem}\n{corpo}".strip()
    if not texto_completo:
        return None

    m = _REGEX_MR_GITLAB_SEE.search(texto_completo)
    if m:
        return f"!{m.group(1)}", mensagem.strip() or None, "gitlab"

    m = _REGEX_MR_GITLAB_INLINE.search(mensagem)
    if m:
        return f"!{m.group(1)}", mensagem.strip() or None, "gitlab"

    m = _REGEX_PR_BITBUCKET.search(texto_completo)
    if m:
        return f"#{m.group(1)}", mensagem.strip() or None, "bitbucket"

    m = _REGEX_PR_AZURE.search(mensagem)
    if m:
        return f"PR {m.group(1)}", mensagem.strip() or None, "azure"

    m = _REGEX_PR_GITHUB_MERGE.search(mensagem)
    if m:
        return f"#{m.group(1)}", mensagem.strip() or None, "github"

    m = _REGEX_PR_INLINE.search(mensagem)
    if m:
        return f"#{m.group(1)}", mensagem.strip() or None, "github"

    return None


def normalizar_url_remota(url_bruta: Optional[str]) -> Optional[Tuple[str, str]]:
    """Normaliza URL de remote Git para (url_base_https_limpa, provedor), removendo credenciais."""
    if not url_bruta or not isinstance(url_bruta, str):
        return None
    bruta = url_bruta.strip()
    if not bruta or any(ord(ch) < 32 or ord(ch) == 127 for ch in bruta):
        return None

    scheme = "https"
    host_limpo = ""
    caminho_limpo = ""

    if "://" in bruta:
        try:
            parsed = urlparse(bruta)
        except ValueError:
            return None
        scheme_orig = parsed.scheme.lower()
        if scheme_orig not in ("http", "https", "ssh", "git"):
            return None
        scheme = scheme_orig if scheme_orig in ("http", "https") else "https"
        if not parsed.hostname:
            return None
        host_limpo = parsed.hostname
        if parsed.port and scheme_orig in ("http", "https"):
            host_limpo = f"{host_limpo}:{parsed.port}"
        caminho_limpo = parsed.path or ""
    else:
        scp_match = _REGEX_SCP_GIT.match(bruta)
        if not scp_match:
            return None
        host_limpo = scp_match.group(1)
        caminho_limpo = "/" + scp_match.group(2).lstrip("/")

    caminho_limpo = caminho_limpo.strip("/")
    if caminho_limpo.endswith(".git"):
        caminho_limpo = caminho_limpo[:-4]
    caminho_limpo = caminho_limpo.strip("/")
    if not caminho_limpo:
        return None

    url_base = sanitizar_url_http(f"{scheme}://{host_limpo}/{caminho_limpo}")
    if not url_base:
        return None

    host_lower = host_limpo.lower()
    if "github" in host_lower:
        provedor = "github"
    elif "gitlab" in host_lower:
        provedor = "gitlab"
    elif "bitbucket" in host_lower:
        provedor = "bitbucket"
    elif "dev.azure.com" in host_lower or "visualstudio.com" in host_lower:
        provedor = "azure"
    else:
        provedor = "generic"

    return url_base, provedor


def resolver_info_remota(
    raiz: Path,
    url_repo_override: Optional[str],
    executar_git_fn: Callable[[Path, list[str]], Optional[str]],
    notificador: Callable[[str], None],
) -> Optional[Tuple[str, str]]:
    """Resolve (url_base_sanitizada, provedor) a partir do override ou do remote origin."""
    if url_repo_override:
        normalizada = normalizar_url_remota(url_repo_override)
        if normalizada:
            return normalizada
        notificador(
            f"[AVISO GIT] URL de repositório ignorada por formato inválido: {mascarar_uri_ssh(url_repo_override)}"
        )
        return None

    saida = executar_git_fn(raiz, ["remote", "get-url", "origin"])
    if not saida:
        return None
    return normalizar_url_remota(saida.strip())


def montar_urls_commit_mr(
    hash_completo: Optional[str],
    mr_id: Optional[str],
    provedor_mr: Optional[str],
    info_remota: Optional[Tuple[str, str]],
) -> Tuple[Optional[str], Optional[str]]:
    """Monta URLs sanitizadas para o commit e para o Merge/Pull Request."""
    if not info_remota:
        return None, None
    url_base, provedor_repo = info_remota

    url_commit: Optional[str] = None
    if hash_completo and validar_sha_git(hash_completo):
        if provedor_repo == "bitbucket":
            url_commit = sanitizar_url_http(f"{url_base}/commits/{hash_completo}")
        elif provedor_repo == "gitlab":
            url_commit = sanitizar_url_http(f"{url_base}/-/commit/{hash_completo}")
        else:
            url_commit = sanitizar_url_http(f"{url_base}/commit/{hash_completo}")

    url_mr: Optional[str] = None
    if mr_id:
        num_match = re.search(r"(\d+)$", mr_id.strip())
        if num_match:
            num = num_match.group(1)
            if mr_id.startswith("!"):
                url_mr = sanitizar_url_http(f"{url_base}/-/merge_requests/{num}")
            elif mr_id.startswith("PR "):
                url_mr = sanitizar_url_http(f"{url_base}/pullrequest/{num}")
            elif provedor_repo == "bitbucket" or provedor_mr == "bitbucket":
                url_mr = sanitizar_url_http(f"{url_base}/pull-requests/{num}")
            elif provedor_repo == "gitlab" and provedor_mr == "gitlab":
                url_mr = sanitizar_url_http(f"{url_base}/-/merge_requests/{num}")
            else:
                url_mr = sanitizar_url_http(f"{url_base}/pull/{num}")

    return url_commit, url_mr


def enriquecer_commit(
    commit: CommitGitInfo,
    raiz: Path,
    info_remota: Optional[Tuple[str, str]],
    cache_enriquecido: Dict[str, CommitGitInfo],
    cache_ancestry: Dict[str, Optional[Tuple[str, Optional[str], str]]],
    executar_git_fn: Callable[[Path, list[str]], Optional[str]],
) -> CommitGitInfo:
    """Adiciona URLs de commit/MR e resolve merge commit via --ancestry-path com cache."""
    sha_chave = commit.hash_completo or commit.hash_curto
    if sha_chave in cache_enriquecido:
        base = cache_enriquecido[sha_chave]
        return CommitGitInfo(
            hash_curto=base.hash_curto,
            autor=base.autor,
            data_iso=base.data_iso,
            mensagem=base.mensagem,
            origem_diff=commit.origem_diff or base.origem_diff,
            linhas_no_diff=commit.linhas_no_diff or base.linhas_no_diff,
            hash_completo=base.hash_completo,
            url_commit=base.url_commit,
            mr_id=base.mr_id,
            mr_titulo=base.mr_titulo,
            url_mr=base.url_mr,
        )

    mr_id = commit.mr_id
    mr_titulo = commit.mr_titulo
    provedor_mr: Optional[str] = None

    if not mr_id:
        extraido = extrair_mr_de_texto(commit.mensagem)
        if extraido:
            mr_id, mr_titulo, provedor_mr = extraido

    if (
        not mr_id
        and commit.hash_completo
        and validar_sha_git(commit.hash_completo)
    ):
        sha_full = commit.hash_completo
        if sha_full in cache_ancestry:
            res_anc = cache_ancestry[sha_full]
            if res_anc:
                mr_id, mr_titulo, provedor_mr = res_anc
        elif len(cache_ancestry) < MAX_CONSULTAS_ANCESTRY:
            saida_anc = executar_git_fn(
                raiz,
                [
                    "-c",
                    "core.fsmonitor=false",
                    "--no-pager",
                    "log",
                    f"{sha_full}..HEAD",
                    "--ancestry-path",
                    "--merges",
                    "-n",
                    "1",
                    "--pretty=format:%H%x1f%s%x1f%b",
                ],
            )
            encontrado_anc: Optional[Tuple[str, Optional[str], str]] = None
            if saida_anc:
                partes_anc = saida_anc.split("\x1f", 2)
                subj = partes_anc[1] if len(partes_anc) > 1 else ""
                body = partes_anc[2] if len(partes_anc) > 2 else ""
                encontrado_anc = extrair_mr_de_texto(subj, body)
            cache_ancestry[sha_full] = encontrado_anc
            if encontrado_anc:
                mr_id, mr_titulo, provedor_mr = encontrado_anc

    url_commit, url_mr = montar_urls_commit_mr(
        commit.hash_completo, mr_id, provedor_mr, info_remota
    )

    enriquecido = CommitGitInfo(
        hash_curto=commit.hash_curto,
        autor=commit.autor,
        data_iso=commit.data_iso,
        mensagem=commit.mensagem,
        origem_diff=commit.origem_diff,
        linhas_no_diff=commit.linhas_no_diff,
        hash_completo=commit.hash_completo,
        url_commit=url_commit,
        mr_id=mr_id,
        mr_titulo=mr_titulo,
        url_mr=url_mr,
    )
    cache_enriquecido[sha_chave] = enriquecido
    return enriquecido
