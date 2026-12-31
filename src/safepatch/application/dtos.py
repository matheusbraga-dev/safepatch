"""Objetos de transferência de dados (DTOs) da camada de aplicação."""

from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional, Sequence, Union

CaminhoPath = Union[str, Path]


@dataclass(frozen=True)
class ParametrosComparacao:
    """Parâmetros de entrada para execução da comparação de pacotes."""

    caminho_base: CaminhoPath
    caminho_alvo: CaminhoPath
    padroes_ignorar: Sequence[str] = field(default_factory=tuple)
    padroes_filtro: Sequence[str] = field(default_factory=tuple)
    incluir_diff: bool = False
    caminho_json: Optional[CaminhoPath] = None
    caminho_md: Optional[CaminhoPath] = None
    caminho_html: Optional[CaminhoPath] = None
    chave_ssh: Optional[str] = None
    porta_ssh: Optional[int] = None
    senha_ssh: Optional[str] = None
    chave_ssh_base: Optional[str] = None
    porta_ssh_base: Optional[int] = None
    senha_ssh_base: Optional[str] = None
    chave_ssh_alvo: Optional[str] = None
    porta_ssh_alvo: Optional[int] = None
    senha_ssh_alvo: Optional[str] = None
    dir_copia_local: Optional[str] = None
    desativar_auditoria: bool = False
    caminho_auditoria: Optional[CaminhoPath] = None
    incluir_commits: bool = False
    limite_commits: int = 5
    caminho_repo_git: Optional[CaminhoPath] = None
    commits_por_linha: bool = False
    desativar_commits_por_linha: bool = False
    url_repo_git: Optional[str] = None
    analisar_risco: bool = False
    desativar_risco: bool = False
    nivel_falha_risco: Optional[str] = None
    nome_exibicao_base: Optional[str] = None
    nome_exibicao_alvo: Optional[str] = None
    raiz_local_confinada: Optional[CaminhoPath] = None
    perfil_ssh: Optional[str] = None
    perfil_ssh_base: Optional[str] = None
    perfil_ssh_alvo: Optional[str] = None
    desativar_cfr: bool = False
    idioma: str = "pt-BR"


@dataclass(frozen=True)
class ParametrosPublicacaoSSH:
    """Parâmetros de entrada para publicação remota segura via SSH."""

    caminho_origem_local: CaminhoPath
    destino_uri: CaminhoPath
    chave_ssh: Optional[str] = None
    porta_ssh: Optional[int] = None
    senha_ssh: Optional[str] = None
    chave_ssh_base: Optional[str] = None
    porta_ssh_base: Optional[int] = None
    senha_ssh_base: Optional[str] = None
    chave_ssh_alvo: Optional[str] = None
    porta_ssh_alvo: Optional[int] = None
    senha_ssh_alvo: Optional[str] = None
    criar_backup: bool = True
    verificar_integridade: bool = True
    sha256_esperado: Optional[str] = None
    perfil_ssh: Optional[str] = None


@dataclass(frozen=True)
class ParametrosPerfilSSH:
    """Dados de entrada validados para criação ou atualização de perfil SSH."""

    nome: str
    host: str
    usuario: Optional[str] = None
    porta: int = 22
    chave_ssh: Optional[str] = None
    caminho_padrao: Optional[str] = None
    ssh_estrito: bool = True
    env_senha: Optional[str] = None
    descricao: Optional[str] = None
