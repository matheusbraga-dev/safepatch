"""Protocolos (interfaces estruturais) do domínio SafePatch."""

from pathlib import Path
from typing import Any, Dict, List, Optional, Protocol, Sequence, Union
from safepatch.domain.modelos import (
    ArquivoInfo,
    CommitGitInfo,
    RastreabilidadeArquivo,
    RelatorioComparacao,
    ResumoRiscoPacote,
)

CaminhoPath = Union[str, Path]


class ProtocoloLeitor(Protocol):
    """Contrato para componentes responsáveis pela ingestão de pacotes compactados."""

    def mapear(self, caminho_pacote: CaminhoPath) -> Dict[str, ArquivoInfo]:
        """Lê o pacote compactado e mapeia os arquivos internos para seus metadados."""
        ...


class ProtocoloDiferenciador(Protocol):
    """Contrato para motores geradores de diff unificado."""

    def diff_modificado(
        self, caminho_base: CaminhoPath, caminho_alvo: CaminhoPath, caminho_interno: str
    ) -> List[str]:
        """Gera diff unificado para arquivo modificado entre base e alvo."""
        ...

    def diff_adicionado(
        self, caminho_alvo: CaminhoPath, caminho_interno: str
    ) -> List[str]:
        """Gera diff unificado para arquivo adicionado no alvo."""
        ...

    def diff_removido(
        self, caminho_base: CaminhoPath, caminho_interno: str
    ) -> List[str]:
        """Gera diff unificado para arquivo removido da base."""
        ...

    def obter_linhas(
        self, caminho_pacote: CaminhoPath, caminho_interno: str
    ) -> Optional[List[str]]:
        """Extrai as linhas de texto ou código descompilado de um arquivo interno."""
        ...


class ProtocoloComparador(Protocol):
    """Contrato para componentes responsáveis por confrontar inventários de pacotes."""

    def comparar(
        self,
        nome_base: str,
        inventario_base: Dict[str, ArquivoInfo],
        nome_alvo: str,
        inventario_alvo: Dict[str, ArquivoInfo],
        caminho_base: Optional[CaminhoPath] = None,
        caminho_alvo: Optional[CaminhoPath] = None,
        diferenciador: Optional[ProtocoloDiferenciador] = None,
    ) -> RelatorioComparacao:
        """Compara os inventários base e alvo e classifica os arquivos."""
        ...


class ProtocoloDescompilador(Protocol):
    """Contrato para motores de descompilação de bytecode Java."""

    def descompilar(
        self, caminho_pacote: CaminhoPath, caminho_interno: str
    ) -> Optional[List[str]]:
        """Descompila o arquivo especificado em linhas de código-fonte legível."""
        ...


class ProtocoloExportador(Protocol):
    """Contrato para exportadores de relatórios em arquivos de saída."""

    def exportar(
        self,
        relatorio: RelatorioComparacao,
        caminho_arquivo: CaminhoPath,
        incluir_diff: bool = False,
        caminho_base: Optional[CaminhoPath] = None,
        caminho_alvo: Optional[CaminhoPath] = None,
    ) -> None:
        """Gera e grava o relatório no formato específico de forma atômica."""
        ...


class ProtocoloAuditoria(Protocol):
    """Contrato para gravadores de registros de auditoria e compliance."""

    def registrar(
        self,
        operacao: str,
        detalhes: Dict[str, Any],
        sucesso: bool = True,
        erro: Optional[str] = None,
    ) -> None:
        """Registra um evento de auditoria imutável."""
        ...

    def ler_historico(self, limite: Optional[int] = None) -> List[Dict[str, Any]]:
        """Lê os registros recentes da trilha de auditoria."""
        ...


class ProtocoloResolvedorRemoto(Protocol):
    """Contrato para resolução, listagem e publicação segura de pacotes remotos."""

    def __enter__(self) -> "ProtocoloResolvedorRemoto":
        ...

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        ...

    def eh_remoto(self, caminho: CaminhoPath) -> bool:
        ...

    def resolver(
        self,
        caminho: CaminhoPath,
        chave_ssh: Optional[str] = None,
        porta_ssh: Optional[int] = None,
        senha_ssh: Optional[str] = None,
        dir_copia_local: Optional[CaminhoPath] = None,
    ) -> Path:
        ...

    def listar_remoto(
        self,
        destino_uri: CaminhoPath,
        caminho_dir: Optional[str] = None,
        chave_ssh: Optional[str] = None,
        porta_ssh: Optional[int] = None,
        senha_ssh: Optional[str] = None,
    ) -> List[Any]:
        ...

    def publicar_remoto(
        self,
        caminho_origem_local: CaminhoPath,
        destino_uri: CaminhoPath,
        chave_ssh: Optional[str] = None,
        porta_ssh: Optional[int] = None,
        senha_ssh: Optional[str] = None,
        criar_backup: bool = True,
        verificar_integridade: bool = True,
        auditor: Optional[ProtocoloAuditoria] = None,
        sha256_esperado: Optional[str] = None,
    ) -> Dict[str, Any]:
        ...


class ProtocoloRastreadorGit(Protocol):
    """Contrato para correlação de arquivos de pacotes com histórico de commits Git."""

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
    ) -> Dict[str, List[CommitGitInfo]]:
        """Retorna os últimos commits associados a cada caminho e opcionalmente rastreia linha a linha."""
        ...


class ProtocoloAnalisadorRisco(Protocol):
    """Contrato para avaliação de risco e impacto de alterações entre pacotes."""

    def analisar(
        self,
        relatorio: RelatorioComparacao,
        caminho_base: Optional[CaminhoPath] = None,
        caminho_alvo: Optional[CaminhoPath] = None,
        analise_profunda: bool = False,
    ) -> ResumoRiscoPacote:
        """Analisa o relatório e pacotes para classificar riscos, dependências e breaking changes."""
        ...
