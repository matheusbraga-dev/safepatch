"""Módulo de identificação e análise de destinos remotos via SSH/SFTP."""

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Optional, Union
from urllib.parse import unquote, urlparse

CaminhoPath = Union[str, Path]


_CARACTERES_INVALIDOS_WINDOWS = set(':*?"<>|')
_NOMES_RESERVADOS_WINDOWS = frozenset({
    "CON", "PRN", "AUX", "NUL",
    "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
    "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
})


def _tem_caracteres_controle(texto: str) -> bool:
    """Detecta caracteres de controle ASCII (NUL, quebras de linha, DEL)."""
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in texto)


@dataclass(frozen=True)
class InfoDestinoSSH:
    """Metadados estruturados de um destino remoto acessível por SSH."""

    host: str
    caminho_remoto: str
    usuario: Optional[str] = None
    senha: Optional[str] = None
    porta: int = 22
    chave_privada: Optional[str] = None

    @property
    def nome_arquivo(self) -> str:
        """Extrai o nome do arquivo a partir do caminho remoto com proteção contra path traversal."""
        partes = [p for p in self.caminho_remoto.replace("\\", "/").rstrip("/").split("/") if p]
        nome = partes[-1] if partes else ""
        if (
            not nome
            or nome in (".", "..")
            or "/" in nome
            or "\\" in nome
            or _tem_caracteres_controle(nome)
            or any(ch in _CARACTERES_INVALIDOS_WINDOWS for ch in nome)
            or nome.split(".", 1)[0].upper() in _NOMES_RESERVADOS_WINDOWS
        ):
            return "pacote_remoto.jar"
        return nome

    @property
    def uri_segura(self) -> str:
        """Retorna uma URI legível sem expor a senha caso tenha sido fornecida."""
        user_part = f"{self.usuario}@" if self.usuario else ""
        port_part = f":{self.porta}" if self.porta != 22 else ""
        caminho_limpo = self.caminho_remoto.replace("\\", "/").lstrip("/")
        return f"ssh://{user_part}{self.host}{port_part}/{caminho_limpo}"

    @property
    def especificador_scp(self) -> str:
        """Retorna no formato SCP (usuario@host:caminho)."""
        prefixo = f"{self.usuario}@" if self.usuario else ""
        return f"{prefixo}{self.host}:{self.caminho_remoto}"


def _identificador_ssh_seguro(valor: Optional[str]) -> bool:
    """Valida host/usuário SSH contra argument injection (prefixo '-') e caracteres de controle."""
    if valor is None:
        return True
    if not valor or valor.startswith("-"):
        return False
    return not any(ord(ch) < 32 or ch.isspace() for ch in valor)


def eh_destino_ssh(caminho: CaminhoPath) -> bool:
    """Verifica se um caminho representa um destino remoto via SSH."""
    return parsear_destino_ssh(caminho) is not None


def parsear_destino_ssh(
    caminho: CaminhoPath,
    chave_privada: Optional[str] = None,
    porta_padrao: Optional[int] = None,
    senha_padrao: Optional[str] = None,
) -> Optional[InfoDestinoSSH]:
    """Analisa um caminho e retorna InfoDestinoSSH se for uma URI ou destino SSH válido.

    Formatos suportados:
      - URI SSH: ssh://usuario:senha@host:porta/caminho/arquivo.jar
      - URI SFTP: sftp://usuario@host/caminho/arquivo.jar
      - SCP clássico: usuario@host:/caminho/arquivo.jar ou host:/caminho/arquivo.jar
    """
    if isinstance(caminho, Path):
        bruto = str(caminho)
        texto = bruto
    else:
        bruto = str(caminho)
        texto = bruto.strip()

    if not texto or _tem_caracteres_controle(bruto):
        return None

    # Descarta caminhos locais com letra de unidade Windows (ex: C:\, D:/)
    if re.match(r"^[a-zA-Z]:[\\/]", texto):
        return None

    # 1. Formato URI: ssh://... ou sftp://...
    if texto.startswith(("ssh://", "sftp://")):
        parsed = urlparse(texto)
        if not parsed.hostname:
            return None

        try:
            porta_uri = parsed.port
        except ValueError:
            return None
        porta = porta_uri or porta_padrao or 22
        if porta < 1 or porta > 65535:
            return None
        usuario = unquote(parsed.username) if parsed.username else None
        senha = unquote(parsed.password) if parsed.password else senha_padrao
        caminho_remoto = unquote(parsed.path)

        if not _identificador_ssh_seguro(parsed.hostname) or not _identificador_ssh_seguro(usuario):
            return None
        if _tem_caracteres_controle(caminho_remoto):
            return None

        if not caminho_remoto:
            caminho_remoto = "/"

        return InfoDestinoSSH(
            host=parsed.hostname,
            caminho_remoto=caminho_remoto,
            usuario=usuario,
            senha=senha,
            porta=porta,
            chave_privada=chave_privada,
        )

    # 2. Formato clássico SCP: [usuario@]host:/caminho/remoto
    # Requer ':' seguido de caminho que não seja letra de unidade Windows
    padrao_scp = r"^(?:(?P<usuario>[a-zA-Z0-9_\-\.]+)@)?(?P<host>[a-zA-Z0-9_\-\.]+):(?P<caminho>[^:].*)$"
    match = re.match(padrao_scp, texto)
    if match:
        grupos = match.groupdict()
        host = grupos["host"]
        usuario_scp = grupos.get("usuario")
        # Se host tem apenas 1 letra (ex: C), é unidade Windows sem barra, descarta
        if len(host) == 1 and host.isalpha():
            return None
        if not _identificador_ssh_seguro(host) or not _identificador_ssh_seguro(usuario_scp):
            return None

        caminho_remoto = grupos["caminho"]
        if not caminho_remoto or _tem_caracteres_controle(caminho_remoto):
            return None
        porta_scp = porta_padrao or 22
        if porta_scp < 1 or porta_scp > 65535:
            return None

        return InfoDestinoSSH(
            host=host,
            caminho_remoto=caminho_remoto,
            usuario=usuario_scp,
            senha=senha_padrao,
            porta=porta_scp,
            chave_privada=chave_privada,
        )

    return None
