"""Cliente seguro de subprocesso Git, resolução de repositório confinado e listagem de arquivos."""

import os
import re
import subprocess
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, Union

from safepatch.domain.excecoes import PacoteInvalidoError
from safepatch.domain.modelos import CommitGitInfo
from safepatch.infrastructure.sistema_arquivos.seguranca_caminhos import (
    caminho_dentro_da_raiz,
    ler_arquivo_local_limitado,
)
from safepatch.shared.normalizador_java import remover_prefixo_container_java
from safepatch.shared.sanitizacao import validar_sha_git

CaminhoPath = Union[str, Path]

_MAX_BYTES_ALTERNATES = 64 * 1024
_REGEX_DRIVE_WINDOWS = re.compile(r"^[A-Za-z]:")


def normalizar_caminho_para_busca(caminho: str) -> str:
    """Remove prefixos de WAR/Spring Boot e sufixos de classes internas ($...) para mapear .java."""
    limpo = remover_prefixo_container_java(caminho)

    if limpo.endswith(".class"):
        sem_ext = limpo[:-6]
        sem_inner = re.sub(r"\$.*$", "", sem_ext)
        return f"{sem_inner}.java"
    return limpo


def validar_revisao_git(revisao: Optional[str]) -> bool:
    """Valida se uma revisão para git blame é segura (HEAD, SHA ou SHA^)."""
    if revisao is None or revisao == "HEAD":
        return True
    if revisao.endswith("^"):
        return validar_sha_git(revisao[:-1])
    return validar_sha_git(revisao)


def validar_caminho_origem_repo(caminho_origem: str) -> Optional[str]:
    """Valida caminho lógico de origem contra traversal, absolutos e metacaracteres inseguros."""
    texto = (caminho_origem or "").strip()
    if not texto:
        return None
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in texto):
        return None
    if texto.startswith(("/", "\\")) or _REGEX_DRIVE_WINDOWS.match(texto) or ":" in texto:
        return None
    norm = texto.replace("\\", "/")
    if norm.startswith("-"):
        return None
    segmentos = [seg for seg in norm.split("/") if seg != ""]
    if not segmentos or any(seg in (".", "..") for seg in segmentos):
        return None
    return "/".join(segmentos)


def executar_git(
    binario_git: Optional[str],
    diretorio: Path,
    args: Sequence[str],
    timeout: int = 10,
    run_fn: Optional[Callable[..., Any]] = None,
) -> Optional[str]:
    """Executa comando git de forma segura com UTF-8, sem shell e blindagem contra pathspecs/NUL."""
    if not binario_git:
        return None
    for arg in args:
        if "\x00" in arg:
            return None

    null_hooks = "NUL" if os.name == "nt" else "/dev/null"
    prefixo_seguro = [
        "-c", "core.fsmonitor=false",
        "-c", "protocol.file.allow=never",
        "-c", "core.alternateRefsCommand=",
        "-c", "diff.external=",
        "-c", "core.quotePath=false",
        "-c", "core.pager=",
        "-c", f"core.hooksPath={null_hooks}",
    ]
    cmd_args = list(args)
    if len(cmd_args) >= 2 and cmd_args[0] == "-c" and cmd_args[1] == "core.fsmonitor=false":
        cmd_args = cmd_args[2:]

    kwargs_sub: Dict[str, Any] = {
        "capture_output": True,
        "stdin": subprocess.DEVNULL,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
        "check": False,
        "timeout": timeout,
    }
    if os.name == "nt":
        kwargs_sub["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

    executor = run_fn or subprocess.run
    try:
        res = executor(
            [binario_git, "--literal-pathspecs", "-C", str(diretorio), *prefixo_seguro, *cmd_args],
            **kwargs_sub,
        )
        if res.returncode != 0:
            return None
        return str(res.stdout)
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return None


def _validar_alternates_git(p_git: Path, raiz_conf_path: Path, eh_explicito: bool) -> bool:
    """Valida que objects/info/alternates não escapa da raiz confinada nem usa symlinks."""
    alternates = p_git / "objects" / "info" / "alternates"
    if not (alternates.exists() or alternates.is_symlink()):
        return True

    if alternates.is_symlink() or not caminho_dentro_da_raiz(raiz_conf_path, alternates):
        if eh_explicito:
            raise PacoteInvalidoError("Arquivo objects/info/alternates escapa da raiz permitida.")
        return False

    try:
        raw = ler_arquivo_local_limitado(alternates, _MAX_BYTES_ALTERNATES)
    except (OSError, PacoteInvalidoError) as exc:
        if eh_explicito:
            raise PacoteInvalidoError("Arquivo objects/info/alternates inválido ou excessivo.") from exc
        return False

    if raw is None:
        if eh_explicito:
            raise PacoteInvalidoError("Arquivo objects/info/alternates inválido ou excessivo.")
        return False

    conteudo = raw.decode("utf-8", errors="replace")

    dir_objects = p_git / "objects"
    for linha in conteudo.splitlines():
        bruta = linha.strip()
        if not bruta or bruta.startswith("#"):
            continue
        if len(bruta) >= 2 and bruta.startswith('"') and bruta.endswith('"'):
            bruta = bruta[1:-1]
        cand = Path(bruta)
        if not cand.is_absolute():
            cand = dir_objects / cand
        if cand.is_symlink() or not caminho_dentro_da_raiz(raiz_conf_path, cand):
            if eh_explicito:
                raise PacoteInvalidoError("Alternate de objetos Git escapa da raiz permitida.")
            return False

    return True


def resolver_raiz_git(
    executar_git_fn: Callable[[Path, Sequence[str]], Optional[str]],
    caminho_repo: Optional[CaminhoPath],
    caminhos_referencia: Sequence[CaminhoPath],
    raiz_confinada: Optional[CaminhoPath] = None,
) -> Optional[Path]:
    """Localiza a raiz do repositório Git respeitando eventual confinamento local e alternates."""
    raiz_conf_path: Optional[Path] = None
    if raiz_confinada is not None:
        raiz_conf_path = Path(raiz_confinada).expanduser().resolve()

    if caminho_repo is not None and raiz_conf_path is not None:
        cand_explicit = Path(caminho_repo).expanduser()
        if not cand_explicit.is_absolute():
            cand_explicit = raiz_conf_path / cand_explicit
        if not caminho_dentro_da_raiz(raiz_conf_path, cand_explicit):
            raise PacoteInvalidoError("Repositório Git fora da raiz permitida.")

    candidatos: List[Tuple[bool, Path]] = []
    if caminho_repo is not None:
        p_repo = Path(caminho_repo).expanduser()
        if raiz_conf_path is not None and not p_repo.is_absolute():
            p_repo = raiz_conf_path / p_repo
        candidatos.append((True, p_repo))
    for ref in caminhos_referencia:
        if ref is not None:
            candidatos.append((False, Path(ref)))
    if caminho_repo is None and raiz_conf_path is None:
        candidatos.append((False, Path.cwd()))

    for eh_explicito, cand in candidatos:
        try:
            resolvido = cand.expanduser().resolve()
        except OSError:
            continue
        diretorio = resolvido.parent if resolvido.is_file() else resolvido
        if not diretorio.is_dir():
            continue
        if raiz_conf_path is not None and not caminho_dentro_da_raiz(raiz_conf_path, diretorio):
            if eh_explicito:
                raise PacoteInvalidoError("Repositório Git fora da raiz permitida.")
            continue
        saida = executar_git_fn(diretorio, ["rev-parse", "--show-toplevel"])
        if saida:
            raiz: Optional[Path] = Path(saida.strip())
            if raiz is not None and raiz.is_dir():
                if raiz_conf_path is not None and not caminho_dentro_da_raiz(raiz_conf_path, raiz):
                    if eh_explicito:
                        raise PacoteInvalidoError("A raiz do repositório Git escapa do diretório permitido.")
                    continue
                if raiz_conf_path is not None:
                    for flag_git_dir in ("--git-common-dir", "--git-dir"):
                        git_dir_out = executar_git_fn(raiz, ["rev-parse", flag_git_dir])
                        if git_dir_out and git_dir_out.strip():
                            p_git = Path(git_dir_out.strip())
                            if not p_git.is_absolute():
                                p_git = raiz / p_git
                            if (p_git.exists() or p_git.is_symlink()) and not caminho_dentro_da_raiz(raiz_conf_path, p_git):
                                if eh_explicito:
                                    raise PacoteInvalidoError("Diretório interno Git escapa da raiz permitida.")
                                raiz = None
                                break
                            if (p_git.exists() or p_git.is_symlink()) and not _validar_alternates_git(
                                p_git, raiz_conf_path, eh_explicito
                            ):
                                raiz = None
                                break
                    if raiz is None:
                        continue
                return raiz
    return None


def listar_arquivos_rastreados(
    raiz: Path,
    executar_git_fn: Callable[[Path, Sequence[str]], Optional[str]],
) -> List[str]:
    """Lista caminhos relativos POSIX rastreados no repositório."""
    saida = executar_git_fn(raiz, ["ls-files"])
    if not saida:
        return []
    return [linha.strip().replace("\\", "/") for linha in saida.splitlines() if linha.strip()]


def listar_arquivos_removidos_recentes(
    raiz: Path,
    executar_git_fn: Callable[[Path, Sequence[str]], Optional[str]],
) -> List[str]:
    """Lista caminhos históricos removidos recentemente para correlacionar arquivos excluídos."""
    saida = executar_git_fn(
        raiz,
        [
            "-c",
            "core.fsmonitor=false",
            "--no-pager",
            "log",
            "--diff-filter=D",
            "--name-only",
            "-n",
            "200",
            "--pretty=format:",
        ],
    )
    if not saida:
        return []
    vistos = set()
    lista: List[str] = []
    for linha in saida.splitlines():
        limpo = linha.strip().replace("\\", "/")
        if limpo and limpo not in vistos:
            vistos.add(limpo)
            lista.append(limpo)
    return lista


def resolver_arquivo_no_repo(
    caminho: str,
    arquivos_rastreados: Sequence[str],
    caminho_origem: Optional[str] = None,
) -> Optional[str]:
    """Mapeia um caminho de pacote (.class ou recurso) para o arquivo rastreado no Git."""
    set_rastreados = set(arquivos_rastreados)

    if caminho_origem is not None and str(caminho_origem).strip():
        orig_norm = validar_caminho_origem_repo(str(caminho_origem))
        if orig_norm is None:
            return None
        if orig_norm in set_rastreados:
            return orig_norm
        if "/" in orig_norm:
            sufixo_orig = "/" + orig_norm
            corresp_orig = [r for r in arquivos_rastreados if r.endswith(sufixo_orig)]
            if corresp_orig:
                for cand in corresp_orig:
                    if "/src/main/java/" in f"/{cand}":
                        return cand
                return corresp_orig[0]

    alvo = normalizar_caminho_para_busca(caminho)
    if alvo in set_rastreados:
        return alvo

    sufixo = "/" + alvo
    correspondencias = [r for r in arquivos_rastreados if r.endswith(sufixo)]
    if correspondencias:
        for cand in correspondencias:
            if "/src/main/java/" in f"/{cand}":
                return cand
        return correspondencias[0]

    nome_arquivo = alvo.rsplit("/", 1)[-1]
    por_nome = [r for r in arquivos_rastreados if r.rsplit("/", 1)[-1] == nome_arquivo]
    if len(por_nome) == 1:
        return por_nome[0]

    return None


def consultar_log_arquivo(
    raiz: Path,
    caminho_relativo: str,
    limite: int,
    executar_git_fn: Callable[[Path, Sequence[str]], Optional[str]],
) -> List[CommitGitInfo]:
    """Consulta os últimos N commits que alteraram um arquivo específico (seguindo renomeações)."""
    saida = executar_git_fn(
        raiz,
        [
            "-c",
            "core.fsmonitor=false",
            "--no-pager",
            "log",
            "-n",
            str(limite),
            "--follow",
            "-M30%",
            "--date=iso-strict",
            "--pretty=format:%H%x1f%an%x1f%ad%x1f%s",
            "--",
            caminho_relativo,
        ],
    )
    if not saida:
        return []

    commits: List[CommitGitInfo] = []
    for linha in saida.splitlines():
        partes = linha.split("\x1f", 3)
        if len(partes) == 4:
            sha_full = partes[0].strip()
            commits.append(
                CommitGitInfo(
                    hash_curto=sha_full[:7],
                    autor=partes[1].strip(),
                    data_iso=partes[2].strip(),
                    mensagem=partes[3].strip(),
                    hash_completo=sha_full if validar_sha_git(sha_full) else None,
                )
            )
    return commits
