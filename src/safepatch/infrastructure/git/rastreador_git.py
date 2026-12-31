"""Rastreador de commits Git locais para correlação de arquivos e trechos de diff."""

import os
import re
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, Union
from urllib.parse import urlparse

from safepatch.domain.excecoes import PacoteInvalidoError
from safepatch.domain.modelos import (
    CommitGitInfo,
    LinhaDiffRastreada,
    RastreabilidadeArquivo,
)
from safepatch.domain.protocolos import ProtocoloRastreadorGit
from safepatch.infrastructure.sistema_arquivos.seguranca_caminhos import caminho_dentro_da_raiz
from safepatch.shared.normalizador_java import remover_prefixo_container_java
from safepatch.shared.sanitizacao import (
    mascarar_uri_ssh,
    sanitizar_url_http,
    validar_sha_git,
)

CaminhoPath = Union[str, Path]

_JANELA_LOG_PATCH = 50
_MAX_CONSULTAS_PICKAXE = 15
_MAX_CONSULTAS_ANCESTRY = 25
_TAMANHO_MIN_PICKAXE = 8
_MARCADOR_COMMIT = "__SP_COMMIT__"

_REGEX_HUNK = re.compile(r"^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@")
_REGEX_SCP_GIT = re.compile(r"^[^@\s]+@([^:/\s]+):([^?\s#]+)$")
_REGEX_MR_GITLAB_SEE = re.compile(r"See merge request\s+[^\s!]*!(\d+)", re.IGNORECASE)
_REGEX_MR_GITLAB_INLINE = re.compile(r"\(!(\d+)\)")
_REGEX_PR_GITHUB_MERGE = re.compile(r"Merge pull request #(\d+)\b", re.IGNORECASE)
_REGEX_PR_INLINE = re.compile(r"\(#(\d+)\)")
_REGEX_PR_AZURE = re.compile(r"Merged PR\s+(\d+)\s*:", re.IGNORECASE)
_REGEX_PR_BITBUCKET = re.compile(r"Merged in\s+\S+\s+\(pull request #(\d+)\)", re.IGNORECASE)


def _normalizar_caminho_para_busca(caminho: str) -> str:
    """Remove prefixos de WAR/Spring Boot e sufixos de classes internas ($...) para mapear .java."""
    limpo = remover_prefixo_container_java(caminho)

    if limpo.endswith(".class"):
        sem_ext = limpo[:-6]
        sem_inner = re.sub(r"\$.*$", "", sem_ext)
        return f"{sem_inner}.java"
    return limpo


def _norm_cmp(texto: str) -> str:
    """Normaliza linha de código para tolerar variações de espaçamento e 'this.'."""
    limpo = re.sub(r"\bthis\.", "", texto)
    return " ".join(limpo.strip().split())


def _eh_linha_significativa(texto_limpo: str) -> bool:
    """Indica se o conteúdo normalizado não é apenas delimitador estrutural trivial."""
    return bool(texto_limpo) and texto_limpo not in ("{", "}", "};", ");", "(", ");", "*/", "/*")


def _validar_revisao_git(revisao: Optional[str]) -> bool:
    """Valida se uma revisão para git blame é segura (HEAD, SHA ou SHA^)."""
    if revisao is None or revisao == "HEAD":
        return True
    if revisao.endswith("^"):
        return validar_sha_git(revisao[:-1])
    return validar_sha_git(revisao)


def _extrair_mr_de_texto(mensagem: str, corpo: str = "") -> Optional[Tuple[str, Optional[str], str]]:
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


def _normalizar_url_remota(url_bruta: Optional[str]) -> Optional[Tuple[str, str]]:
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


class RastreadorGit(ProtocoloRastreadorGit):
    """Consulta histórico recente e blame de commits via CLI do Git (somente leitura, zero dependências)."""

    def __init__(
        self,
        binario_git: Optional[str] = None,
        notificador: Optional[Callable[[str], None]] = None,
        timeout: int = 10,
    ):
        self.binario_git = binario_git or shutil.which("git")
        self.notificador = notificador or (lambda msg: None)
        self.timeout = timeout

    def _executar_git(self, diretorio: Path, args: Sequence[str]) -> Optional[str]:
        """Executa comando git de forma segura com UTF-8, sem shell e com proteção contra NUL."""
        if not self.binario_git:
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
            "-c", f"core.hooksPath={null_hooks}",
        ]
        cmd_args = list(args)
        if len(cmd_args) >= 2 and cmd_args[0] == "-c" and cmd_args[1] == "core.fsmonitor=false":
            cmd_args = cmd_args[2:]
        cmd_args = [*prefixo_seguro, *cmd_args]
        kwargs_sub: Dict[str, Any] = {
            "capture_output": True,
            "stdin": subprocess.DEVNULL,
            "text": True,
            "encoding": "utf-8",
            "errors": "replace",
            "check": False,
            "timeout": self.timeout,
        }
        if os.name == "nt":
            kwargs_sub["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
        try:
            res = subprocess.run(
                [self.binario_git, "-C", str(diretorio), *cmd_args],
                **kwargs_sub,
            )
            if res.returncode != 0:
                return None
            return res.stdout
        except (OSError, subprocess.TimeoutExpired, ValueError):
            return None

    def _resolver_raiz_git(
        self,
        caminho_repo: Optional[CaminhoPath],
        caminhos_referencia: Sequence[CaminhoPath],
        raiz_confinada: Optional[CaminhoPath] = None,
    ) -> Optional[Path]:
        """Localiza a raiz do repositório Git respeitando eventual confinamento local."""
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
            saida = self._executar_git(diretorio, ["rev-parse", "--show-toplevel"])
            if saida:
                raiz: Optional[Path] = Path(saida.strip())
                if raiz is not None and raiz.is_dir():
                    if raiz_conf_path is not None and not caminho_dentro_da_raiz(raiz_conf_path, raiz):
                        if eh_explicito:
                            raise PacoteInvalidoError("A raiz do repositório Git escapa do diretório permitido.")
                        continue
                    if raiz_conf_path is not None:
                        for flag_git_dir in ("--git-common-dir", "--git-dir"):
                            git_dir_out = self._executar_git(raiz, ["rev-parse", flag_git_dir])
                            if git_dir_out and git_dir_out.strip():
                                p_git = Path(git_dir_out.strip())
                                if not p_git.is_absolute():
                                    p_git = raiz / p_git
                                if (p_git.exists() or p_git.is_symlink()) and not caminho_dentro_da_raiz(raiz_conf_path, p_git):
                                    if eh_explicito:
                                        raise PacoteInvalidoError("Diretório interno Git escapa da raiz permitida.")
                                    raiz = None
                                    break
                        if raiz is None:
                            continue
                    return raiz
        return None

    def _listar_arquivos_rastreados(self, raiz: Path) -> List[str]:
        """Lista caminhos relativos POSIX rastreados no repositório."""
        saida = self._executar_git(raiz, ["ls-files"])
        if not saida:
            return []
        return [linha.strip().replace("\\", "/") for linha in saida.splitlines() if linha.strip()]

    def _listar_arquivos_removidos_recentes(self, raiz: Path) -> List[str]:
        """Lista caminhos históricos removidos recentemente para correlacionar arquivos excluídos."""
        saida = self._executar_git(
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

    def _resolver_arquivo_no_repo(
        self,
        caminho: str,
        arquivos_rastreados: Sequence[str],
        caminho_origem: Optional[str] = None,
    ) -> Optional[str]:
        """Mapeia um caminho de pacote (.class ou recurso) para o arquivo rastreado no Git."""
        set_rastreados = set(arquivos_rastreados)

        if caminho_origem:
            orig_norm = caminho_origem.replace("\\", "/").lstrip("/")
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

        alvo = _normalizar_caminho_para_busca(caminho)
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

    def _resolver_info_remota(
        self, raiz: Path, url_repo_override: Optional[str]
    ) -> Optional[Tuple[str, str]]:
        """Resolve (url_base_sanitizada, provedor) a partir do override ou do remote origin."""
        if url_repo_override:
            normalizada = _normalizar_url_remota(url_repo_override)
            if normalizada:
                return normalizada
            self.notificador(
                f"[AVISO GIT] URL de repositório ignorada por formato inválido: {mascarar_uri_ssh(url_repo_override)}"
            )
            return None

        saida = self._executar_git(raiz, ["remote", "get-url", "origin"])
        if not saida:
            return None
        return _normalizar_url_remota(saida.strip())

    def _montar_urls_commit_mr(
        self,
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

    def _enriquecer_commit(
        self,
        commit: CommitGitInfo,
        raiz: Path,
        info_remota: Optional[Tuple[str, str]],
        cache_enriquecido: Dict[str, CommitGitInfo],
        cache_ancestry: Dict[str, Optional[Tuple[str, Optional[str], str]]],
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
            extraido = _extrair_mr_de_texto(commit.mensagem)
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
            elif len(cache_ancestry) < _MAX_CONSULTAS_ANCESTRY:
                saida_anc = self._executar_git(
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
                    encontrado_anc = _extrair_mr_de_texto(subj, body)
                cache_ancestry[sha_full] = encontrado_anc
                if encontrado_anc:
                    mr_id, mr_titulo, provedor_mr = encontrado_anc

        url_commit, url_mr = self._montar_urls_commit_mr(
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

    def _consultar_log_arquivo(self, raiz: Path, caminho_relativo: str, limite: int) -> List[CommitGitInfo]:
        """Consulta os últimos N commits que alteraram um arquivo específico (seguindo renomeações)."""
        saida = self._executar_git(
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

    def _executar_blame_arquivo(
        self,
        raiz: Path,
        caminho_relativo: str,
        revisao: Optional[str] = None,
    ) -> Tuple[Dict[str, CommitGitInfo], List[Tuple[int, str, str]]]:
        """Executa git blame --porcelain e retorna metadados por SHA e linhas [(num_1based, sha, texto)]."""
        if not _validar_revisao_git(revisao):
            return {}, []

        cmd: List[str] = ["-c", "core.fsmonitor=false", "blame", "--porcelain"]
        if revisao is not None:
            cmd.append(revisao)
        cmd.extend(["--", caminho_relativo])

        saida = self._executar_git(raiz, cmd)
        if not saida:
            return {}, []

        meta_por_sha: Dict[str, Dict[str, str]] = {}
        linhas_blamed: List[Tuple[int, str, str]] = []
        sha_atual: Optional[str] = None
        num_linha_atual = 0

        for linha in saida.splitlines():
            if linha.startswith("\t"):
                if sha_atual is not None:
                    linhas_blamed.append((num_linha_atual, sha_atual, linha[1:]))
                    sha_atual = None
                continue

            if sha_atual is None:
                partes = linha.split()
                if len(partes) >= 3 and validar_sha_git(partes[0]) or (
                    len(partes) >= 3 and partes[0] == "0" * len(partes[0]) and len(partes[0]) >= 40
                ):
                    sha_atual = partes[0]
                    try:
                        num_linha_atual = int(partes[2])
                    except ValueError:
                        num_linha_atual = len(linhas_blamed) + 1
                    meta_por_sha.setdefault(sha_atual, {})
            else:
                if " " in linha:
                    chave, valor = linha.split(" ", 1)
                    if chave in ("author", "author-time", "summary"):
                        meta_por_sha[sha_atual][chave] = valor

        commits_meta: Dict[str, CommitGitInfo] = {}
        for sha, meta in meta_por_sha.items():
            if sha == "0" * len(sha):
                commits_meta[sha] = CommitGitInfo(
                    hash_curto="WORKING",
                    autor="Local",
                    data_iso=datetime.now().astimezone().isoformat(timespec="seconds"),
                    mensagem="Alteração local não commitada (working tree)",
                    origem_diff=True,
                )
            else:
                ts_str = meta.get("author-time", "")
                try:
                    data_iso = datetime.fromtimestamp(int(ts_str), tz=timezone.utc).astimezone().isoformat(timespec="seconds")
                except ValueError:
                    data_iso = ""
                commits_meta[sha] = CommitGitInfo(
                    hash_curto=sha[:7],
                    autor=meta.get("author", "Desconhecido").strip(),
                    data_iso=data_iso,
                    mensagem=meta.get("summary", "").strip(),
                    origem_diff=True,
                    hash_completo=sha if validar_sha_git(sha) else None,
                )

        return commits_meta, linhas_blamed

    def _parsear_saida_log_patches(
        self, saida: str, caminho_padrao: str
    ) -> List[Dict[str, Any]]:
        """Parseia a saída de git log -p --follow em registros estruturados por commit."""
        registros: List[Dict[str, Any]] = []
        atual: Optional[Dict[str, Any]] = None
        caminho_corrente = caminho_padrao

        for linha in saida.splitlines():
            if linha.startswith(_MARCADOR_COMMIT):
                if atual is not None:
                    registros.append(atual)
                corpo = linha[len(_MARCADOR_COMMIT) :]
                partes = corpo.split("\x1f", 3)
                if len(partes) == 4:
                    sha_full = partes[0].strip()
                    commit_obj = CommitGitInfo(
                        hash_curto=sha_full[:7],
                        autor=partes[1].strip(),
                        data_iso=partes[2].strip(),
                        mensagem=partes[3].strip(),
                        origem_diff=True,
                        hash_completo=sha_full if validar_sha_git(sha_full) else None,
                    )
                    atual = {
                        "commit": commit_obj,
                        "caminho_antes": caminho_corrente,
                        "removidas": [],
                        "adicionadas": [],
                    }
                else:
                    atual = None
                continue

            if atual is None:
                continue

            if linha.startswith("rename from "):
                antigo = linha[len("rename from ") :].strip().replace("\\", "/")
                if antigo:
                    atual["caminho_antes"] = antigo
                    caminho_corrente = antigo
                continue
            if linha.startswith("--- "):
                if linha.startswith("--- a/"):
                    antigo = linha[len("--- a/") :].strip().replace("\\", "/")
                    if antigo:
                        atual["caminho_antes"] = antigo
                        caminho_corrente = antigo
                continue
            if (
                linha.startswith("+++ ")
                or linha.startswith("diff --git ")
                or linha.startswith("@@")
                or linha.startswith("rename to ")
                or linha.startswith("index ")
                or linha.startswith("similarity index ")
                or linha.startswith("new file mode")
                or linha.startswith("deleted file mode")
            ):
                continue
            if linha.startswith("-"):
                norm = _norm_cmp(linha[1:])
                if _eh_linha_significativa(norm):
                    atual["removidas"].append(norm)
            elif linha.startswith("+"):
                norm = _norm_cmp(linha[1:])
                if _eh_linha_significativa(norm):
                    atual["adicionadas"].append(norm)

        if atual is not None:
            registros.append(atual)
        return registros

    def _carregar_patches_arquivo(
        self, raiz: Path, caminho_relativo: str, limite: int = _JANELA_LOG_PATCH
    ) -> List[Dict[str, Any]]:
        """Executa git log -p --follow em passagem única para indexar remoções e adições."""
        saida = self._executar_git(
            raiz,
            [
                "-c",
                "core.fsmonitor=false",
                "--no-pager",
                "log",
                "-n",
                str(limite),
                "--no-ext-diff",
                "--no-textconv",
                "--follow",
                "-M30%",
                "-p",
                "--date=iso-strict",
                f"--pretty=format:{_MARCADOR_COMMIT}%H%x1f%an%x1f%ad%x1f%s",
                "--",
                caminho_relativo,
            ],
        )
        if not saida:
            return []
        return self._parsear_saida_log_patches(saida, caminho_relativo)

    def _consultar_commit_exclusao_arquivo(
        self, raiz: Path, caminho_relativo: str
    ) -> Optional[Tuple[CommitGitInfo, str]]:
        """Localiza o commit que excluiu um arquivo completo no Git."""
        saida = self._executar_git(
            raiz,
            [
                "-c",
                "core.fsmonitor=false",
                "--no-pager",
                "log",
                "-n",
                "1",
                "--diff-filter=D",
                "--date=iso-strict",
                f"--pretty=format:{_MARCADOR_COMMIT}%H%x1f%an%x1f%ad%x1f%s",
                "--name-only",
                "--",
                caminho_relativo,
            ],
        )
        if not saida:
            return None
        commit_info: Optional[CommitGitInfo] = None
        caminho_antes = caminho_relativo
        for linha in saida.splitlines():
            if linha.startswith(_MARCADOR_COMMIT):
                partes = linha[len(_MARCADOR_COMMIT) :].split("\x1f", 3)
                if len(partes) == 4:
                    sha_full = partes[0].strip()
                    commit_info = CommitGitInfo(
                        hash_curto=sha_full[:7],
                        autor=partes[1].strip(),
                        data_iso=partes[2].strip(),
                        mensagem=partes[3].strip(),
                        origem_diff=True,
                        hash_completo=sha_full if validar_sha_git(sha_full) else None,
                    )
            elif linha.strip():
                caminho_antes = linha.strip().replace("\\", "/")
        if commit_info is None:
            return None
        return commit_info, caminho_antes

    def _casar_linha_em_blame(
        self,
        alvo_bruto: str,
        numero_linha_alvo: Optional[int],
        linhas_norm_repo: Sequence[Tuple[int, str, str]],
        commits_meta: Dict[str, CommitGitInfo],
        ultimo_idx: int,
    ) -> Tuple[Optional[CommitGitInfo], int]:
        """Correlaciona uma linha de texto contra a saída do git blame com tolerância a drift."""
        alvo_norm = _norm_cmp(alvo_bruto)
        if not _eh_linha_significativa(alvo_norm):
            return None, ultimo_idx

        # 1. Tenta casamento exato pelo número da linha quando alinhado (.java direto)
        if numero_linha_alvo is not None and 1 <= numero_linha_alvo <= len(linhas_norm_repo):
            idx_cand = numero_linha_alvo - 1
            _, sha_cand, repo_norm = linhas_norm_repo[idx_cand]
            if repo_norm and (
                repo_norm == alvo_norm
                or (len(repo_norm) >= 12 and repo_norm in alvo_norm)
                or (len(alvo_norm) >= 12 and alvo_norm in repo_norm)
            ):
                return commits_meta.get(sha_cand), idx_cand

        # 2. Fallback sequencial por texto normalizado (suporta .class descompilado)
        ocorrencias: List[Tuple[int, str]] = []
        for idx, (_, sha, repo_norm) in enumerate(linhas_norm_repo):
            if not repo_norm:
                continue
            if (
                repo_norm == alvo_norm
                or (len(repo_norm) >= 12 and repo_norm in alvo_norm)
                or (len(alvo_norm) >= 12 and alvo_norm in repo_norm)
            ):
                ocorrencias.append((idx, sha))

        if not ocorrencias:
            return None, ultimo_idx

        escolhida = next((par for par in ocorrencias if par[0] > ultimo_idx), ocorrencias[0])
        return commits_meta.get(escolhida[1]), escolhida[0]

    def _buscar_remocao_pickaxe(
        self, raiz: Path, caminho_relativo: str, texto_bruto: str
    ) -> Optional[Tuple[CommitGitInfo, str]]:
        """Busca pontual e segura com git log -S literal (sem regex) para linhas fora da janela."""
        texto_limpo = texto_bruto.strip()
        if len(texto_limpo) < _TAMANHO_MIN_PICKAXE:
            return None
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in texto_limpo):
            return None

        saida = self._executar_git(
            raiz,
            [
                "-c",
                "core.fsmonitor=false",
                "--no-pager",
                "log",
                "--no-ext-diff",
                "--no-textconv",
                "--follow",
                "-n",
                "5",
                "-p",
                "--date=iso-strict",
                f"--pretty=format:{_MARCADOR_COMMIT}%H%x1f%an%x1f%ad%x1f%s",
                f"-S{texto_limpo}",
                "--",
                caminho_relativo,
            ],
        )
        if not saida:
            return None

        alvo_norm = _norm_cmp(texto_bruto)
        for reg in self._parsear_saida_log_patches(saida, caminho_relativo):
            if any(
                rem == alvo_norm or (len(rem) >= 12 and rem in alvo_norm) or (len(alvo_norm) >= 12 and alvo_norm in rem)
                for rem in reg["removidas"]
            ):
                return reg["commit"], reg["caminho_antes"]
        return None

    def _estruturar_diff_e_rastrear(
        self,
        raiz: Path,
        caminho_pacote: str,
        arquivo_repo: str,
        diff_linhas: Sequence[str],
        info_remota: Optional[Tuple[str, str]],
        cache_enriquecido: Dict[str, CommitGitInfo],
        cache_ancestry: Dict[str, Optional[Tuple[str, Optional[str], str]]],
        cache_blame_rev: Dict[Tuple[str, str], Tuple[Dict[str, CommitGitInfo], List[Tuple[int, str, str]]]],
        incluir_linhas: bool,
    ) -> Tuple[List[CommitGitInfo], Optional[RastreabilidadeArquivo]]:
        """Correlaciona linhas +, - e modificadas de um diff com os commits introdutores/removedores."""
        # 1. Pré-parseia todas as linhas do unified diff e classifica adições/modificações/remoções
        entradas_raw: List[Dict[str, Any]] = []
        linha_base = 0
        linha_alvo = 0
        eh_arquivo_deletado = False

        for idx, linha in enumerate(diff_linhas):
            limpa = linha.rstrip("\r\n")
            if limpa.startswith("deleted file mode"):
                eh_arquivo_deletado = True
            if (
                limpa.startswith("diff --git")
                or limpa.startswith("new file")
                or limpa.startswith("deleted file")
                or limpa.startswith("Binary file")
                or limpa.startswith("---")
                or limpa.startswith("+++")
                or limpa.startswith("# ")
            ):
                entradas_raw.append(
                    {"idx": idx, "kind": "meta", "op": "meta", "conteudo": limpa, "base": None, "alvo": None}
                )
            elif limpa.startswith("@@"):
                m_hunk = _REGEX_HUNK.match(limpa)
                if m_hunk:
                    linha_base = int(m_hunk.group(1))
                    linha_alvo = int(m_hunk.group(2))
                entradas_raw.append(
                    {"idx": idx, "kind": "hunk", "op": "hunk", "conteudo": limpa, "base": None, "alvo": None}
                )
            elif limpa.startswith("-"):
                entradas_raw.append(
                    {
                        "idx": idx,
                        "kind": "del",
                        "op": "removido",
                        "conteudo": limpa,
                        "texto": limpa[1:],
                        "base": linha_base if linha_base > 0 else None,
                        "alvo": None,
                        "pair_idx": None,
                    }
                )
                if linha_base > 0:
                    linha_base += 1
            elif limpa.startswith("+"):
                entradas_raw.append(
                    {
                        "idx": idx,
                        "kind": "add",
                        "op": "adicionado",
                        "conteudo": limpa,
                        "texto": limpa[1:],
                        "base": None,
                        "alvo": linha_alvo if linha_alvo > 0 else None,
                        "pair_idx": None,
                    }
                )
                if linha_alvo > 0:
                    linha_alvo += 1
            else:
                entradas_raw.append(
                    {
                        "idx": idx,
                        "kind": "ctx",
                        "op": "contexto",
                        "conteudo": limpa,
                        "base": linha_base if linha_base > 0 else None,
                        "alvo": linha_alvo if linha_alvo > 0 else None,
                    }
                )
                if linha_base > 0:
                    linha_base += 1
                if linha_alvo > 0:
                    linha_alvo += 1

        # Agrupa blocos contíguos de - e + para identificar substituições ('modificado')
        i = 0
        total_raw = len(entradas_raw)
        while i < total_raw:
            if entradas_raw[i]["kind"] not in ("del", "add"):
                i += 1
                continue
            j = i
            dels: List[int] = []
            adds: List[int] = []
            while j < total_raw and entradas_raw[j]["kind"] in ("del", "add"):
                if entradas_raw[j]["kind"] == "del":
                    dels.append(j)
                else:
                    adds.append(j)
                j += 1
            if dels and adds:
                for pos in dels:
                    entradas_raw[pos]["op"] = "modificado"
                for pos in adds:
                    entradas_raw[pos]["op"] = "modificado"
                pares = min(len(dels), len(adds))
                for k in range(pares):
                    entradas_raw[dels[k]]["pair_idx"] = adds[k]
                    entradas_raw[adds[k]]["pair_idx"] = dels[k]
            i = j

        # 2. Carrega blame do working tree para linhas '+'
        def _obter_blame_cache(rev_key: str, cam_key: str):
            par_chave = (rev_key, cam_key)
            if par_chave not in cache_blame_rev:
                rev_arg = None if rev_key == "WORK" else rev_key
                meta, lines = self._executar_blame_arquivo(raiz, cam_key, revisao=rev_arg)
                norm_lines = [(num, sha, _norm_cmp(txt)) for num, sha, txt in lines]
                cache_blame_rev[par_chave] = (meta, norm_lines)
            return cache_blame_rev[par_chave]

        tem_adds = any(e["kind"] == "add" for e in entradas_raw)
        tem_dels = any(e["kind"] == "del" for e in entradas_raw)

        blame_work_meta, blame_work_norm = (
            _obter_blame_cache("WORK", arquivo_repo) if tem_adds else ({}, [])
        )

        # 3. Correlaciona linhas '+' com blame atual
        ultimo_idx_add = -1
        for ent in entradas_raw:
            if ent["kind"] != "add":
                continue
            commit_add, ultimo_idx_add = self._casar_linha_em_blame(
                ent["texto"], ent["alvo"], blame_work_norm, blame_work_meta, ultimo_idx_add
            )
            ent["commit_principal"] = commit_add

        # 4. Correlaciona linhas '-' (removidas/modificadas) com commit de remoção e origem original
        if tem_dels and incluir_linhas:
            if eh_arquivo_deletado:
                exc_info = self._consultar_commit_exclusao_arquivo(raiz, arquivo_repo)
                if exc_info:
                    commit_del, cam_antes = exc_info
                    sha_del = commit_del.hash_completo
                    meta_pai, norm_pai = (
                        _obter_blame_cache(f"{sha_del}^", cam_antes)
                        if sha_del and validar_sha_git(sha_del)
                        else ({}, [])
                    )
                    ultimo_idx_del = -1
                    for ent in entradas_raw:
                        if ent["kind"] != "del":
                            continue
                        ent["commit_principal"] = commit_del
                        if norm_pai:
                            orig_c, ultimo_idx_del = self._casar_linha_em_blame(
                                ent["texto"], ent["base"], norm_pai, meta_pai, ultimo_idx_del
                            )
                            ent["commit_origem"] = orig_c
            else:
                meta_head, norm_head = _obter_blame_cache("HEAD", arquivo_repo)
                patches_cache: Optional[List[Dict[str, Any]]] = None
                consultas_pickaxe = 0
                ultimo_idx_head = -1
                commit_working = CommitGitInfo(
                    hash_curto="WORKING",
                    autor="Local",
                    data_iso=datetime.now().astimezone().isoformat(timespec="seconds"),
                    mensagem="Alteração local não commitada (working tree)",
                    origem_diff=True,
                )

                for ent in entradas_raw:
                    if ent["kind"] != "del":
                        continue
                    alvo_norm = _norm_cmp(ent["texto"])
                    if not _eh_linha_significativa(alvo_norm):
                        continue

                    # 4a. Verifica se a linha ainda existe no HEAD (removida apenas no working tree)
                    orig_head, ultimo_idx_head = self._casar_linha_em_blame(
                        ent["texto"], ent["base"], norm_head, meta_head, ultimo_idx_head
                    )
                    if orig_head is not None:
                        ent["commit_principal"] = commit_working
                        ent["commit_origem"] = orig_head
                        continue

                    # 4b. Procura nos patches recentes (git log -p --follow)
                    if patches_cache is None:
                        patches_cache = self._carregar_patches_arquivo(raiz, arquivo_repo)

                    reg_encontrado: Optional[Dict[str, Any]] = None
                    for reg in patches_cache:
                        if any(
                            rem == alvo_norm
                            or (len(rem) >= 12 and rem in alvo_norm)
                            or (len(alvo_norm) >= 12 and alvo_norm in rem)
                            for rem in reg["removidas"]
                        ):
                            reg_encontrado = reg
                            break

                    commit_rem: Optional[CommitGitInfo] = None
                    cam_antes = arquivo_repo
                    if reg_encontrado is not None:
                        commit_rem = reg_encontrado["commit"]
                        cam_antes = reg_encontrado["caminho_antes"]
                    elif consultas_pickaxe < _MAX_CONSULTAS_PICKAXE:
                        consultas_pickaxe += 1
                        res_pick = self._buscar_remocao_pickaxe(raiz, arquivo_repo, ent["texto"])
                        if res_pick is not None:
                            commit_rem, cam_antes = res_pick

                    if commit_rem is not None:
                        ent["commit_principal"] = commit_rem
                        sha_rem = commit_rem.hash_completo
                        if sha_rem and validar_sha_git(sha_rem):
                            meta_pai, norm_pai = _obter_blame_cache(f"{sha_rem}^", cam_antes)
                            if norm_pai:
                                orig_c, _ = self._casar_linha_em_blame(
                                    ent["texto"], ent["base"], norm_pai, meta_pai, -1
                                )
                                ent["commit_origem"] = orig_c

                # 4c. Propaga a origem anterior do par '-' para a linha '+' substituta em modificações
                for ent in entradas_raw:
                    if ent["kind"] == "add" and ent.get("pair_idx") is not None:
                        par = entradas_raw[ent["pair_idx"]]
                        if par.get("commit_origem") is not None:
                            ent["commit_origem"] = par["commit_origem"]

        # 5. Enriquece todos os commits encontrados com URLs e MRs e consolida contagem do diff
        contagem_por_chave: Dict[str, int] = {}
        commits_por_chave: Dict[str, CommitGitInfo] = {}
        linhas_rastreadas: List[LinhaDiffRastreada] = []

        def _enriquecer_opt(c: Optional[CommitGitInfo]) -> Optional[CommitGitInfo]:
            if c is None:
                return None
            return self._enriquecer_commit(c, raiz, info_remota, cache_enriquecido, cache_ancestry)

        for ent in entradas_raw:
            cp = _enriquecer_opt(ent.get("commit_principal"))
            co = _enriquecer_opt(ent.get("commit_origem"))

            for c_ref in (cp, co):
                if c_ref is not None:
                    chave_c = c_ref.hash_completo or c_ref.hash_curto
                    commits_por_chave[chave_c] = c_ref

            if cp is not None:
                chave_cp = cp.hash_completo or cp.hash_curto
                contagem_por_chave[chave_cp] = contagem_por_chave.get(chave_cp, 0) + 1

            if incluir_linhas:
                linhas_rastreadas.append(
                    LinhaDiffRastreada(
                        indice_linha=ent["idx"],
                        operacao=ent["op"],
                        conteudo=ent["conteudo"],
                        numero_linha_base=ent["base"],
                        numero_linha_alvo=ent["alvo"],
                        commit_principal=cp,
                        commit_origem_anterior=co,
                    )
                )

        commits_diff: List[CommitGitInfo] = []
        for chave, qtd in sorted(contagem_por_chave.items(), key=lambda item: item[1], reverse=True):
            base_c = commits_por_chave[chave]
            commits_diff.append(
                CommitGitInfo(
                    hash_curto=base_c.hash_curto,
                    autor=base_c.autor,
                    data_iso=base_c.data_iso,
                    mensagem=base_c.mensagem,
                    origem_diff=True,
                    linhas_no_diff=qtd,
                    hash_completo=base_c.hash_completo,
                    url_commit=base_c.url_commit,
                    mr_id=base_c.mr_id,
                    mr_titulo=base_c.mr_titulo,
                    url_mr=base_c.url_mr,
                )
            )

        rastreabilidade_arq: Optional[RastreabilidadeArquivo] = None
        if incluir_linhas and linhas_rastreadas:
            rastreabilidade_arq = RastreabilidadeArquivo(
                caminho=caminho_pacote,
                caminho_repo=arquivo_repo,
                linhas=tuple(linhas_rastreadas),
                commits_detalhes=commits_por_chave,
            )

        return commits_diff, rastreabilidade_arq

    def obter_commits_arquivos(
        self,
        caminhos: Sequence[str],
        caminho_repo: Optional[CaminhoPath] = None,
        caminhos_referencia: Sequence[CaminhoPath] = (),
        limite_commits: int = 5,
        mapa_origens: Optional[Dict[str, str]] = None,
        diffs_por_arquivo: Optional[Dict[str, Sequence[str]]] = None,
        rastreabilidade_saida: Optional[Dict[str, RastreabilidadeArquivo]] = None,
        url_repo: Optional[str] = None,
        incluir_linhas: bool = False,
        raiz_confinada: Optional[CaminhoPath] = None,
    ) -> Dict[str, List[CommitGitInfo]]:
        """Retorna commits por arquivo e opcionalmente preenche rastreabilidade linha a linha."""
        if not caminhos:
            return {}

        if not self.binario_git:
            self.notificador("[AVISO GIT] Binário 'git' não encontrado no PATH; correlação de commits ignorada.")
            return {}

        raiz = self._resolver_raiz_git(caminho_repo, caminhos_referencia, raiz_confinada=raiz_confinada)
        if not raiz:
            self.notificador("[AVISO GIT] Nenhum repositório Git válido encontrado; informe --repo-git para correlacionar commits.")
            return {}

        limite_efetivo = max(1, int(limite_commits))
        arquivos_rastreados = self._listar_arquivos_rastreados(raiz)
        arquivos_removidos_cache: Optional[List[str]] = None

        info_remota = self._resolver_info_remota(raiz, url_repo)
        cache_enriquecido: Dict[str, CommitGitInfo] = {}
        cache_ancestry: Dict[str, Optional[Tuple[str, Optional[str], str]]] = {}
        cache_blame_rev: Dict[Tuple[str, str], Tuple[Dict[str, CommitGitInfo], List[Tuple[int, str, str]]]] = {}
        cache_log_por_arquivo: Dict[str, List[CommitGitInfo]] = {}

        resultado: Dict[str, List[CommitGitInfo]] = {}
        origens = mapa_origens or {}
        diffs = diffs_por_arquivo or {}
        ativar_linhas = incluir_linhas or (rastreabilidade_saida is not None)

        for caminho in caminhos:
            arquivo_repo = self._resolver_arquivo_no_repo(
                caminho=caminho,
                arquivos_rastreados=arquivos_rastreados,
                caminho_origem=origens.get(caminho),
            )
            if not arquivo_repo:
                if arquivos_removidos_cache is None:
                    arquivos_removidos_cache = self._listar_arquivos_removidos_recentes(raiz)
                if arquivos_removidos_cache:
                    arquivo_repo = self._resolver_arquivo_no_repo(
                        caminho=caminho,
                        arquivos_rastreados=arquivos_removidos_cache,
                        caminho_origem=origens.get(caminho),
                    )
            if not arquivo_repo:
                continue

            if arquivo_repo not in cache_log_por_arquivo:
                logs_crus = self._consultar_log_arquivo(raiz, arquivo_repo, limite_efetivo)
                cache_log_por_arquivo[arquivo_repo] = [
                    self._enriquecer_commit(c, raiz, info_remota, cache_enriquecido, cache_ancestry)
                    for c in logs_crus
                ]

            commits_log = cache_log_por_arquivo[arquivo_repo]
            commits_diff: List[CommitGitInfo] = []

            if caminho in diffs:
                commits_diff, rastr_arq = self._estruturar_diff_e_rastrear(
                    raiz=raiz,
                    caminho_pacote=caminho,
                    arquivo_repo=arquivo_repo,
                    diff_linhas=diffs[caminho],
                    info_remota=info_remota,
                    cache_enriquecido=cache_enriquecido,
                    cache_ancestry=cache_ancestry,
                    cache_blame_rev=cache_blame_rev,
                    incluir_linhas=ativar_linhas,
                )
                if rastr_arq is not None and rastreabilidade_saida is not None:
                    rastreabilidade_saida[caminho] = rastr_arq

            if commits_diff:
                hashes_diff = {c.hash_curto for c in commits_diff}
                combinados = list(commits_diff)
                for c in commits_log:
                    if c.hash_curto not in hashes_diff and len(combinados) < limite_efetivo:
                        combinados.append(c)
                resultado[caminho] = combinados
            elif commits_log:
                resultado[caminho] = commits_log

        return resultado
