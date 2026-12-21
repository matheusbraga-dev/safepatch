"""Rastreador de commits Git locais para correlação com arquivos divergentes de pacotes."""

import re
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence, Tuple, Union

from safepatch.domain.modelos import CommitGitInfo
from safepatch.domain.protocolos import ProtocoloRastreadorGit
from safepatch.shared.normalizador_java import remover_prefixo_container_java

CaminhoPath = Union[str, Path]


def _normalizar_caminho_para_busca(caminho: str) -> str:
    """Remove prefixos de WAR/Spring Boot e sufixos de classes internas ($...) para mapear .java."""
    limpo = remover_prefixo_container_java(caminho)

    if limpo.endswith(".class"):
        sem_ext = limpo[:-6]
        sem_inner = re.sub(r"\$.*$", "", sem_ext)
        return f"{sem_inner}.java"
    return limpo


class RastreadorGit(ProtocoloRastreadorGit):
    """Consulta histórico recente de commits via CLI do Git (somente leitura, zero dependências)."""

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
        """Executa comando git de forma segura com UTF-8 e timeout."""
        if not self.binario_git:
            return None
        try:
            res = subprocess.run(
                [self.binario_git, "-C", str(diretorio), *args],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
                timeout=self.timeout,
            )
            if res.returncode != 0:
                return None
            return res.stdout
        except (OSError, subprocess.TimeoutExpired):
            return None

    def _resolver_raiz_git(
        self,
        caminho_repo: Optional[CaminhoPath],
        caminhos_referencia: Sequence[CaminhoPath],
    ) -> Optional[Path]:
        """Localiza a raiz do repositório Git a partir dos candidatos fornecidos."""
        candidatos: List[Path] = []
        if caminho_repo is not None:
            candidatos.append(Path(caminho_repo))
        for ref in caminhos_referencia:
            if ref is not None:
                candidatos.append(Path(ref))
        if caminho_repo is None:
            candidatos.append(Path.cwd())

        for cand in candidatos:
            try:
                resolvido = cand.expanduser().resolve()
            except OSError:
                continue
            diretorio = resolvido.parent if resolvido.is_file() else resolvido
            if not diretorio.is_dir():
                continue
            saida = self._executar_git(diretorio, ["rev-parse", "--show-toplevel"])
            if saida:
                raiz = Path(saida.strip())
                if raiz.is_dir():
                    return raiz
        return None

    def _listar_arquivos_rastreados(self, raiz: Path) -> List[str]:
        """Lista caminhos relativos POSIX rastreados no repositório."""
        saida = self._executar_git(raiz, ["ls-files"])
        if not saida:
            return []
        return [linha.strip().replace("\\", "/") for linha in saida.splitlines() if linha.strip()]

    def _resolver_arquivo_no_repo(
        self,
        caminho: str,
        arquivos_rastreados: Sequence[str],
        caminho_origem: Optional[str] = None,
    ) -> Optional[str]:
        """Mapeia um caminho de pacote (.class ou recurso) para o arquivo rastreado no Git."""
        set_rastreados = set(arquivos_rastreados)

        # 1. Tenta o caminho_origem explícito quando qualificado com caminho/pacote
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

        # 2. Normaliza caminho (BOOT-INF/WEB-INF, inner classes, .class -> .java)
        alvo = _normalizar_caminho_para_busca(caminho)
        if alvo in set_rastreados:
            return alvo

        sufixo = "/" + alvo
        correspondencias = [r for r in arquivos_rastreados if r.endswith(sufixo)]
        if correspondencias:
            # Prefere src/main/java quando houver múltiplas ocorrências
            for cand in correspondencias:
                if "/src/main/java/" in f"/{cand}":
                    return cand
            return correspondencias[0]

        # 3. Fallback pelo nome do arquivo quando único no repositório
        nome_arquivo = alvo.rsplit("/", 1)[-1]
        por_nome = [r for r in arquivos_rastreados if r.rsplit("/", 1)[-1] == nome_arquivo]
        if len(por_nome) == 1:
            return por_nome[0]

        return None

    def _consultar_log_arquivo(self, raiz: Path, caminho_relativo: str, limite: int) -> List[CommitGitInfo]:
        """Consulta os últimos N commits que alteraram um arquivo específico."""
        saida = self._executar_git(
            raiz,
            [
                "log",
                "-n",
                str(limite),
                "--date=iso-strict",
                "--pretty=format:%h%x1f%an%x1f%ad%x1f%s",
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
                commits.append(
                    CommitGitInfo(
                        hash_curto=partes[0].strip(),
                        autor=partes[1].strip(),
                        data_iso=partes[2].strip(),
                        mensagem=partes[3].strip(),
                    )
                )
        return commits

    def _executar_blame_arquivo(
        self, raiz: Path, caminho_relativo: str
    ) -> Tuple[Dict[str, CommitGitInfo], List[Tuple[str, str]]]:
        """Executa git blame --porcelain e retorna metadados por SHA e linhas [(sha, texto)]."""
        saida = self._executar_git(raiz, ["blame", "--porcelain", "--", caminho_relativo])
        if not saida:
            return {}, []

        meta_por_sha: Dict[str, Dict[str, str]] = {}
        linhas_blamed: List[Tuple[str, str]] = []
        sha_atual: Optional[str] = None

        for linha in saida.splitlines():
            if linha.startswith("\t"):
                if sha_atual is not None:
                    linhas_blamed.append((sha_atual, linha[1:]))
                    sha_atual = None
                continue

            if sha_atual is None:
                partes = linha.split()
                if len(partes) >= 3 and len(partes[0]) == 40:
                    sha_atual = partes[0]
                    meta_por_sha.setdefault(sha_atual, {})
            else:
                if " " in linha:
                    chave, valor = linha.split(" ", 1)
                    if chave in ("author", "author-time", "summary"):
                        meta_por_sha[sha_atual][chave] = valor

        commits_meta: Dict[str, CommitGitInfo] = {}
        for sha, meta in meta_por_sha.items():
            if sha == "0" * 40:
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
                )

        return commits_meta, linhas_blamed

    def _identificar_commits_do_diff(
        self,
        raiz: Path,
        caminho_relativo: str,
        diff_linhas: Sequence[str],
    ) -> List[CommitGitInfo]:
        """Atribui as linhas '+' do diff aos commits exatos via git blame."""
        linhas_adicionadas: List[str] = []
        for linha in diff_linhas:
            if not linha.startswith("+") or linha.startswith("+++ "):
                continue
            limpa = " ".join(linha[1:].strip().split())
            if limpa and limpa not in ("{", "}", "};", ");"):
                linhas_adicionadas.append(limpa)

        if not linhas_adicionadas:
            return []

        commits_meta, linhas_blamed = self._executar_blame_arquivo(raiz, caminho_relativo)
        if not linhas_blamed:
            return []

        def _norm_cmp(texto: str) -> str:
            limpo = re.sub(r"\bthis\.", "", texto)
            return " ".join(limpo.strip().split())

        linhas_norm_repo = [(sha, _norm_cmp(txt)) for sha, txt in linhas_blamed]
        contagem_por_sha: Dict[str, int] = {}
        ultimo_idx = -1

        for alvo_bruto in linhas_adicionadas:
            alvo_linha = _norm_cmp(alvo_bruto)
            ocorrencias: List[Tuple[int, str]] = []
            for idx, (sha, repo_linha) in enumerate(linhas_norm_repo):
                if not repo_linha:
                    continue
                if repo_linha == alvo_linha or (
                    len(repo_linha) >= 12 and repo_linha in alvo_linha
                ) or (
                    len(alvo_linha) >= 12 and alvo_linha in repo_linha
                ):
                    ocorrencias.append((idx, sha))
            if ocorrencias:
                # Preserva contexto sequencial do hunk: prefere ocorrência >= ultimo_idx
                escolhida = next((par for par in ocorrencias if par[0] > ultimo_idx), ocorrencias[0])
                ultimo_idx, sha_escolhido = escolhida
                contagem_por_sha[sha_escolhido] = contagem_por_sha.get(sha_escolhido, 0) + 1

        culpados: List[CommitGitInfo] = []
        for sha, qtd in sorted(contagem_por_sha.items(), key=lambda item: item[1], reverse=True):
            base = commits_meta[sha]
            culpados.append(
                CommitGitInfo(
                    hash_curto=base.hash_curto,
                    autor=base.autor,
                    data_iso=base.data_iso,
                    mensagem=base.mensagem,
                    origem_diff=True,
                    linhas_no_diff=qtd,
                )
            )
        return culpados

    def obter_commits_arquivos(
        self,
        caminhos: Sequence[str],
        caminho_repo: Optional[CaminhoPath] = None,
        caminhos_referencia: Sequence[CaminhoPath] = (),
        limite_commits: int = 5,
        mapa_origens: Optional[Dict[str, str]] = None,
        diffs_por_arquivo: Optional[Dict[str, Sequence[str]]] = None,
    ) -> Dict[str, List[CommitGitInfo]]:
        """Retorna os commits associados a cada caminho, destacando os que alteraram o diff."""
        if not caminhos:
            return {}

        if not self.binario_git:
            self.notificador("[AVISO GIT] Binário 'git' não encontrado no PATH; correlação de commits ignorada.")
            return {}

        raiz = self._resolver_raiz_git(caminho_repo, caminhos_referencia)
        if not raiz:
            self.notificador("[AVISO GIT] Nenhum repositório Git válido encontrado; informe --repo-git para correlacionar commits.")
            return {}

        limite_efetivo = max(1, int(limite_commits))
        arquivos_rastreados = self._listar_arquivos_rastreados(raiz)
        if not arquivos_rastreados:
            return {}

        cache_log_por_arquivo: Dict[str, List[CommitGitInfo]] = {}
        resultado: Dict[str, List[CommitGitInfo]] = {}
        origens = mapa_origens or {}
        diffs = diffs_por_arquivo or {}

        for caminho in caminhos:
            arquivo_repo = self._resolver_arquivo_no_repo(
                caminho=caminho,
                arquivos_rastreados=arquivos_rastreados,
                caminho_origem=origens.get(caminho),
            )
            if not arquivo_repo:
                continue

            if arquivo_repo not in cache_log_por_arquivo:
                cache_log_por_arquivo[arquivo_repo] = self._consultar_log_arquivo(
                    raiz, arquivo_repo, limite_efetivo
                )

            commits_log = cache_log_por_arquivo[arquivo_repo]
            commits_diff = (
                self._identificar_commits_do_diff(raiz, arquivo_repo, diffs[caminho])
                if caminho in diffs
                else []
            )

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
