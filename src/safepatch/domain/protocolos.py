"""Protocolos (interfaces estruturais) do domínio SafePatch."""

from pathlib import Path
from typing import Any, Dict, List, NotRequired, Optional, Protocol, Self, Sequence, TypedDict, Union
from safepatch.domain.modelos import (
    ArquivoInfo,
    CommitGitInfo,
    PerfilSSH,
    RastreabilidadeArquivo,
    RelatorioComparacao,
    ResumoBytecodeJava,
    ResumoRiscoPacote,
)

CaminhoPath = Union[str, Path]


class EventoProgressoDict(TypedDict):
    """Contrato tipado para eventos de progresso emitidos em streaming NDJSON/SSE."""

    evento: str
    etapa: str
    percentual: float
    mensagem: str
    detalhe: NotRequired[str]


class PerfilSSHPublicoDict(TypedDict):
    """Contrato público de perfil SSH exibido em CLI e Web UI (nunca inclui senhas)."""

    nome: str
    host: str
    porta: int
    ssh_estrito: bool
    usuario: NotRequired[str]
    chave_ssh: NotRequired[str]
    caminho_padrao: NotRequired[str]
    env_senha: NotRequired[str]
    env_definida: NotRequired[bool]
    descricao: NotRequired[str]


class DiffArquivoResultadoDict(TypedDict):
    """Contrato tipado de retorno para consulta de diff individual de arquivo."""

    caminho: str
    status: str
    diff: str
    linhas: List[str]
    caminho_origem: NotRequired[Optional[str]]
    caminho_origem_base: NotRequired[Optional[str]]
    caminho_origem_alvo: NotRequired[Optional[str]]
    caminho_interno_base: NotRequired[Optional[str]]
    caminho_interno_alvo: NotRequired[Optional[str]]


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

    def __enter__(self) -> Self:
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
        raiz_confinada: Optional[CaminhoPath] = None,
    ) -> Dict[str, List[CommitGitInfo]]:
        """Retorna os últimos commits associados a cada caminho e opcionalmente rastreia linha a linha."""
        ...


class ProtocoloCacheDescompilacao(Protocol):
    """Contrato para armazenamento persistente ou distribuído de código descompilado."""

    def obter(self, chave: str) -> Optional[List[str]]:
        """Recupera linhas descompiladas associadas à chave composta ou None em cache miss."""
        ...

    def salvar(self, chave: str, linhas: Sequence[str]) -> None:
        """Grava linhas descompiladas de forma segura e tolerante a falhas."""
        ...


class ProtocoloLeitorBytecodeJava(Protocol):
    """Contrato para extração de metadados estruturais a partir de bytecode .class."""

    def extrair_de_bytes(self, dados: bytes, caminho_logico: str = "") -> Optional[ResumoBytecodeJava]:
        """Analisa bytecode binário Java retornando resumo estrutural ou None se inválido."""
        ...


class ProtocoloRepositorioPerfisSSH(Protocol):
    """Contrato para persistência e recuperação segura de perfis de conexão SSH."""

    def listar(self) -> List[PerfilSSH]:
        """Lista todos os perfis SSH cadastrados."""
        ...

    def obter(self, nome: str) -> Optional[PerfilSSH]:
        """Obtém um perfil SSH pelo nome ou None se inexistente."""
        ...

    def salvar(self, perfil: PerfilSSH) -> PerfilSSH:
        """Valida e persiste um perfil SSH sem armazenar senhas em texto plano."""
        ...

    def remover(self, nome: str) -> bool:
        """Remove o perfil informado e retorna True caso existisse."""
        ...


class ProtocoloRenderizadorRelatorio(Protocol):
    """Contrato para renderizadores capazes de gerar conteúdo textual do relatório em memória."""

    def renderizar_texto(
        self,
        relatorio: RelatorioComparacao,
        incluir_diff: bool = False,
        caminho_base: Optional[CaminhoPath] = None,
        caminho_alvo: Optional[CaminhoPath] = None,
        incluir_rastreabilidade_linhas: bool = False,
    ) -> str:
        """Gera a representação textual/HTML completa do relatório."""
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
