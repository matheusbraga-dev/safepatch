"""Rastreador de commits Git locais para correlação de arquivos e trechos de diff (fachada)."""

import shutil
import subprocess
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, Union

from safepatch.domain.modelos import CommitGitInfo, RastreabilidadeArquivo
from safepatch.domain.protocolos import ProtocoloRastreadorGit
from safepatch.infrastructure.git.cliente_git import (
    consultar_log_arquivo,
    executar_git,
    listar_arquivos_rastreados,
    listar_arquivos_removidos_recentes,
    normalizar_caminho_para_busca,
    resolver_arquivo_no_repo,
    resolver_raiz_git,
    validar_revisao_git,
)
from safepatch.infrastructure.git.correlator_blame import (
    JANELA_LOG_PATCH,
    MARCADOR_COMMIT,
    MAX_CONSULTAS_PICKAXE,
    TAMANHO_MIN_PICKAXE,
    buscar_remocao_pickaxe,
    carregar_patches_arquivo,
    casar_linha_em_blame,
    consultar_commit_exclusao_arquivo,
    eh_linha_significativa,
    estruturar_diff_e_rastrear,
    executar_blame_arquivo,
    norm_cmp,
    parsear_saida_log_patches,
)
from safepatch.infrastructure.git.provedor_remoto_git import (
    MAX_CONSULTAS_ANCESTRY,
    enriquecer_commit,
    extrair_mr_de_texto,
    montar_urls_commit_mr,
    normalizar_url_remota,
    resolver_info_remota,
)
from safepatch.infrastructure.sistema_arquivos.seguranca_caminhos import caminho_dentro_da_raiz

CaminhoPath = Union[str, Path]

_JANELA_LOG_PATCH = JANELA_LOG_PATCH
_MAX_CONSULTAS_PICKAXE = MAX_CONSULTAS_PICKAXE
_MAX_CONSULTAS_ANCESTRY = MAX_CONSULTAS_ANCESTRY
_TAMANHO_MIN_PICKAXE = TAMANHO_MIN_PICKAXE
_MARCADOR_COMMIT = MARCADOR_COMMIT

_normalizar_caminho_para_busca = normalizar_caminho_para_busca
_norm_cmp = norm_cmp
_eh_linha_significativa = eh_linha_significativa
_validar_revisao_git = validar_revisao_git
_extrair_mr_de_texto = extrair_mr_de_texto
_normalizar_url_remota = normalizar_url_remota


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
        return executar_git(
            self.binario_git,
            diretorio,
            args,
            timeout=self.timeout,
            run_fn=subprocess.run,
        )

    def _resolver_raiz_git(
        self,
        caminho_repo: Optional[CaminhoPath],
        caminhos_referencia: Sequence[CaminhoPath],
        raiz_confinada: Optional[CaminhoPath] = None,
    ) -> Optional[Path]:
        return resolver_raiz_git(
            self._executar_git,
            caminho_repo,
            caminhos_referencia,
            raiz_confinada=raiz_confinada,
        )

    def _listar_arquivos_rastreados(self, raiz: Path) -> List[str]:
        return listar_arquivos_rastreados(raiz, self._executar_git)

    def _listar_arquivos_removidos_recentes(self, raiz: Path) -> List[str]:
        return listar_arquivos_removidos_recentes(raiz, self._executar_git)

    def _resolver_arquivo_no_repo(
        self,
        caminho: str,
        arquivos_rastreados: Sequence[str],
        caminho_origem: Optional[str] = None,
    ) -> Optional[str]:
        return resolver_arquivo_no_repo(caminho, arquivos_rastreados, caminho_origem=caminho_origem)

    def _resolver_info_remota(
        self, raiz: Path, url_repo_override: Optional[str]
    ) -> Optional[Tuple[str, str]]:
        return resolver_info_remota(raiz, url_repo_override, self._executar_git, self.notificador)

    def _montar_urls_commit_mr(
        self,
        hash_completo: Optional[str],
        mr_id: Optional[str],
        provedor_mr: Optional[str],
        info_remota: Optional[Tuple[str, str]],
    ) -> Tuple[Optional[str], Optional[str]]:
        return montar_urls_commit_mr(hash_completo, mr_id, provedor_mr, info_remota)

    def _enriquecer_commit(
        self,
        commit: CommitGitInfo,
        raiz: Path,
        info_remota: Optional[Tuple[str, str]],
        cache_enriquecido: Dict[str, CommitGitInfo],
        cache_ancestry: Dict[str, Optional[Tuple[str, Optional[str], str]]],
    ) -> CommitGitInfo:
        return enriquecer_commit(
            commit,
            raiz,
            info_remota,
            cache_enriquecido,
            cache_ancestry,
            self._executar_git,
        )

    def _consultar_log_arquivo(self, raiz: Path, caminho_relativo: str, limite: int) -> List[CommitGitInfo]:
        return consultar_log_arquivo(raiz, caminho_relativo, limite, self._executar_git)

    def _executar_blame_arquivo(
        self,
        raiz: Path,
        caminho_relativo: str,
        revisao: Optional[str] = None,
    ) -> Tuple[Dict[str, CommitGitInfo], List[Tuple[int, str, str]]]:
        return executar_blame_arquivo(raiz, caminho_relativo, self._executar_git, revisao=revisao)

    def _parsear_saida_log_patches(
        self, saida: str, caminho_padrao: str
    ) -> List[Dict[str, Any]]:
        return parsear_saida_log_patches(saida, caminho_padrao)

    def _carregar_patches_arquivo(
        self, raiz: Path, caminho_relativo: str, limite: int = JANELA_LOG_PATCH
    ) -> List[Dict[str, Any]]:
        return carregar_patches_arquivo(raiz, caminho_relativo, self._executar_git, limite=limite)

    def _consultar_commit_exclusao_arquivo(
        self, raiz: Path, caminho_relativo: str
    ) -> Optional[Tuple[CommitGitInfo, str]]:
        return consultar_commit_exclusao_arquivo(raiz, caminho_relativo, self._executar_git)

    def _casar_linha_em_blame(
        self,
        alvo_bruto: str,
        numero_linha_alvo: Optional[int],
        linhas_norm_repo: Sequence[Tuple[int, str, str]],
        commits_meta: Dict[str, CommitGitInfo],
        ultimo_idx: int,
    ) -> Tuple[Optional[CommitGitInfo], int]:
        return casar_linha_em_blame(
            alvo_bruto, numero_linha_alvo, linhas_norm_repo, commits_meta, ultimo_idx
        )

    def _buscar_remocao_pickaxe(
        self, raiz: Path, caminho_relativo: str, texto_bruto: str
    ) -> Optional[Tuple[CommitGitInfo, str]]:
        return buscar_remocao_pickaxe(raiz, caminho_relativo, texto_bruto, self._executar_git)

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
        return estruturar_diff_e_rastrear(
            raiz=raiz,
            caminho_pacote=caminho_pacote,
            arquivo_repo=arquivo_repo,
            diff_linhas=diff_linhas,
            info_remota=info_remota,
            cache_enriquecido=cache_enriquecido,
            cache_ancestry=cache_ancestry,
            cache_blame_rev=cache_blame_rev,
            incluir_linhas=incluir_linhas,
            executar_git_fn=self._executar_git,
        )

    def _arquivo_repo_confinado(self, raiz: Path, arquivo_repo: str, raiz_conf_path: Path) -> bool:
        """Verifica anti-symlink e confinamento do arquivo alvo no working tree quando há raiz confinada."""
        candidato = raiz / arquivo_repo
        if candidato.is_symlink():
            return False
        if candidato.exists() and not caminho_dentro_da_raiz(raiz_conf_path, candidato):
            return False
        return True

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

        raiz_conf_path = Path(raiz_confinada).expanduser().resolve() if raiz_confinada is not None else None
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

            if raiz_conf_path is not None and not self._arquivo_repo_confinado(raiz, arquivo_repo, raiz_conf_path):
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
