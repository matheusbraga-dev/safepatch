"""Caso de uso para correlação e rastreabilidade de commits Git por arquivo e trecho."""

import inspect
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Union

from safepatch.application._provedores_padrao import criar_motor_diff_padrao, criar_rastreador_git_padrao
from safepatch.domain.modelos import CommitGitInfo, RastreabilidadeArquivo
from safepatch.domain.protocolos import ProtocoloDiferenciador, ProtocoloRastreadorGit

CaminhoPath = Union[str, Path]


class RastrearCommitsCasoDeUso:
    """Correlaciona uma lista de caminhos de pacote/código com commits no Git local (com git blame)."""

    def __init__(
        self,
        rastreador_git: Optional[ProtocoloRastreadorGit] = None,
        motor_diff: Optional[ProtocoloDiferenciador] = None,
        notificador: Optional[Callable[[str], None]] = None,
    ):
        self.notificador = notificador or (lambda msg: None)
        self.rastreador_git = rastreador_git or criar_rastreador_git_padrao(notificador=self.notificador)
        self.motor_diff = motor_diff or criar_motor_diff_padrao()

    def executar(
        self,
        caminhos: Sequence[str],
        caminho_repo_git: Optional[CaminhoPath] = None,
        caminhos_referencia: Sequence[CaminhoPath] = (),
        limite_commits: int = 5,
        caminho_base: Optional[CaminhoPath] = None,
        caminho_alvo: Optional[CaminhoPath] = None,
        diffs_por_arquivo: Optional[Dict[str, Sequence[str]]] = None,
        rastreabilidade_saida: Optional[Dict[str, RastreabilidadeArquivo]] = None,
        url_repo: Optional[str] = None,
        incluir_linhas: bool = False,
        raiz_confinada: Optional[CaminhoPath] = None,
        mapa_origens: Optional[Dict[str, str]] = None,
    ) -> Dict[str, List[CommitGitInfo]]:
        """Retorna os commits por arquivo informado, com atribuição por diff quando disponível."""
        diffs_efetivos: Optional[Dict[str, Sequence[str]]] = diffs_por_arquivo
        if diffs_efetivos is None and caminho_base is not None and caminho_alvo is not None:
            diffs_efetivos = {
                cam: self.motor_diff.diff_modificado(caminho_base, caminho_alvo, cam)
                for cam in caminhos
            }

        refs = list(caminhos_referencia)
        if caminho_alvo is not None:
            refs.append(caminho_alvo)
        if caminho_base is not None:
            refs.append(caminho_base)

        kwargs: Dict[str, Any] = {
            "caminhos": caminhos,
            "caminho_repo": caminho_repo_git,
            "caminhos_referencia": tuple(refs),
            "limite_commits": limite_commits,
        }
        if diffs_efetivos:
            kwargs["diffs_por_arquivo"] = diffs_efetivos
        if mapa_origens:
            kwargs["mapa_origens"] = dict(mapa_origens)

        sig_git = inspect.signature(self.rastreador_git.obter_commits_arquivos).parameters
        aceita_kwargs = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig_git.values())
        if aceita_kwargs or "rastreabilidade_saida" in sig_git:
            kwargs["rastreabilidade_saida"] = rastreabilidade_saida
        if aceita_kwargs or "url_repo" in sig_git:
            kwargs["url_repo"] = url_repo
        if aceita_kwargs or "incluir_linhas" in sig_git:
            kwargs["incluir_linhas"] = incluir_linhas
        if (aceita_kwargs or "raiz_confinada" in sig_git) and raiz_confinada is not None:
            kwargs["raiz_confinada"] = raiz_confinada

        return self.rastreador_git.obter_commits_arquivos(**kwargs)
