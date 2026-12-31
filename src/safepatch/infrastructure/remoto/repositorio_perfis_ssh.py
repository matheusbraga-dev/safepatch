"""Repositório persistente e seguro para perfis SSH (~/.safepatch/perfis_ssh.json)."""

import ctypes
import json
import os
import posixpath
import re
import secrets
import stat
import sys
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from safepatch.config.configuracoes import CONFIGURACOES_PADRAO, ConfiguracoesSafePatch
from safepatch.domain.excecoes import PacoteInvalidoError, TransferenciaRemotaError
from safepatch.domain.modelos import PerfilSSH
from safepatch.domain.protocolos import ProtocoloRepositorioPerfisSSH
from safepatch.infrastructure.remoto.uri_ssh import eh_destino_ssh

CaminhoPath = Union[str, Path]

_LOCK_PERFIS_SSH = threading.Lock()
_CHAVES_SENHA_PROIBIDAS = frozenset({"senha", "senha_ssh", "password", "passphrase", "secret"})
_SEQ_CAMINHO_INSEGURAS = (";", "`", "$(", "|", "&", "<", ">", "\n", "\r")

# Quantificadores possessivos (Python 3.11+) protegem contra backtracking
_REGEX_NOME_PERFIL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}+$")
_REGEX_USUARIO_SSH = re.compile(r"^[A-Za-z0-9._-]{1,64}+$")
_REGEX_HOST_SSH = re.compile(
    r"^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*+|\[[0-9A-Fa-f:]++\])$"
)
_REGEX_ENV_SENHA = re.compile(r"^SAFEPATCH_SSH_[A-Z0-9_]{1,48}+$")


def _tem_controle(texto: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in texto)


def validar_payload_cru_perfil(dados: Dict[str, Any]) -> None:
    """Rejeita explicitamente campos de senha em texto plano antes da normalização do perfil."""
    if not isinstance(dados, dict):
        raise PacoteInvalidoError("Payload de perfil SSH deve ser um objeto JSON.")
    for chave in dados:
        if str(chave).strip().lower() in _CHAVES_SENHA_PROIBIDAS:
            raise PacoteInvalidoError(
                "Perfis SSH não permitem armazenar senhas em texto plano; informe apenas o nome da variável SAFEPATCH_SSH_* em 'env_senha'."
            )


def validar_perfil_ssh(perfil: PerfilSSH) -> PerfilSSH:
    """Valida e normaliza rigorosamente todos os campos de PerfilSSH contra injection e bypass."""
    nome = str(perfil.nome or "").strip()
    if not nome or ".." in nome or not _REGEX_NOME_PERFIL.match(nome):
        raise PacoteInvalidoError(
            "Nome de perfil SSH inválido. Use apenas letras, números, '.', '_' ou '-' (sem prefixo '-' nem '..')."
        )

    host = str(perfil.host or "").strip()
    if (
        not host
        or _tem_controle(host)
        or host.startswith("-")
        or any(ch in host for ch in ("@", "/", "\\", "%", " "))
        or not _REGEX_HOST_SSH.match(host)
    ):
        raise PacoteInvalidoError("Host SSH inválido no perfil.")

    usuario: Optional[str] = str(perfil.usuario).strip() if perfil.usuario is not None else None
    if usuario == "":
        usuario = None
    if usuario is not None:
        if (
            _tem_controle(usuario)
            or usuario.startswith("-")
            or ".." in usuario
            or not _REGEX_USUARIO_SSH.match(usuario)
        ):
            raise PacoteInvalidoError("Usuário SSH inválido no perfil.")

    if isinstance(perfil.porta, bool) or not isinstance(perfil.porta, int) or perfil.porta < 1 or perfil.porta > 65535:
        raise PacoteInvalidoError("Porta SSH do perfil deve ser um inteiro entre 1 e 65535.")

    if not isinstance(perfil.ssh_estrito, bool):
        raise PacoteInvalidoError("Campo 'ssh_estrito' deve ser booleano.")

    chave_ssh: Optional[str] = str(perfil.chave_ssh).strip() if perfil.chave_ssh is not None else None
    if chave_ssh == "":
        chave_ssh = None
    if chave_ssh is not None:
        if _tem_controle(chave_ssh) or eh_destino_ssh(chave_ssh):
            raise PacoteInvalidoError("Caminho de chave privada inválido no perfil SSH.")
        try:
            p_chave = Path(chave_ssh).expanduser()
            if p_chave.is_symlink():
                raise PacoteInvalidoError("Chave privada SSH do perfil não pode ser um link simbólico.")
        except OSError as err:
            raise PacoteInvalidoError(f"Chave privada SSH inválida: {err}") from err

    caminho_padrao: Optional[str] = (
        str(perfil.caminho_padrao).strip() if perfil.caminho_padrao is not None else None
    )
    if caminho_padrao == "":
        caminho_padrao = None
    if caminho_padrao is not None:
        if (
            _tem_controle(caminho_padrao)
            or caminho_padrao.startswith("-")
            or "\\" in caminho_padrao
            or any(c in caminho_padrao for c in ("@", ":"))
            or any(seq in caminho_padrao for seq in _SEQ_CAMINHO_INSEGURAS)
        ):
            raise PacoteInvalidoError("Caminho padrão remoto inválido no perfil SSH.")
        partes = [p for p in caminho_padrao.split("/") if p]
        if any(p in (".", "..") for p in partes):
            raise PacoteInvalidoError("Caminho padrão remoto não pode conter segmentos '.' ou '..'.")

    env_senha: Optional[str] = str(perfil.env_senha).strip() if perfil.env_senha is not None else None
    if env_senha == "":
        env_senha = None
    if env_senha is not None:
        if env_senha == "SAFEPATCH_ASKPASS_SECRET" or not _REGEX_ENV_SENHA.match(env_senha):
            raise PacoteInvalidoError(
                "Nome de variável 'env_senha' inválido. Use exclusivamente o prefixo SAFEPATCH_SSH_* (ex.: SAFEPATCH_SSH_PROD)."
            )

    descricao: Optional[str] = str(perfil.descricao).strip() if perfil.descricao is not None else None
    if descricao == "":
        descricao = None
    if descricao is not None:
        if _tem_controle(descricao):
            raise PacoteInvalidoError("Descrição do perfil contém caracteres de controle inválidos.")
        if len(descricao) > 256:
            descricao = descricao[:256]

    return PerfilSSH(
        nome=nome,
        host=host,
        usuario=usuario,
        porta=perfil.porta,
        chave_ssh=chave_ssh,
        caminho_padrao=caminho_padrao,
        ssh_estrito=perfil.ssh_estrito,
        env_senha=env_senha,
        descricao=descricao,
    )


def resolver_destino_com_perfil(
    perfil: PerfilSSH,
    destino_ou_caminho: Optional[str] = None,
    chave_ssh: Optional[str] = None,
    porta_ssh: Optional[int] = None,
    senha_ssh: Optional[str] = None,
) -> Tuple[str, Optional[str], Optional[int], Optional[str], bool]:
    """Resolve URI SSH, chave, porta, senha em memória e ssh_estrito combinando perfil + overrides."""
    perfil_val = validar_perfil_ssh(perfil)
    bruto = (destino_ou_caminho or "").strip()

    if not bruto:
        caminho_final = perfil_val.caminho_padrao or "/"
    elif eh_destino_ssh(bruto):
        raise PacoteInvalidoError(
            "Não combine --perfil com URI SSH completa; informe apenas o caminho remoto desejado."
        )
    else:
        if (
            _tem_controle(bruto)
            or bruto.startswith("-")
            or "\\" in bruto
            or any(c in bruto for c in ("@", ":"))
            or any(seq in bruto for seq in _SEQ_CAMINHO_INSEGURAS)
        ):
            raise PacoteInvalidoError("Caminho remoto inválido para o perfil SSH.")
        partes_bruto = [p for p in bruto.split("/") if p]
        if any(p in (".", "..") for p in partes_bruto):
            raise PacoteInvalidoError("Caminho remoto não pode conter segmentos '.' ou '..'.")
        if bruto.startswith("/"):
            caminho_final = posixpath.normpath(bruto)
        else:
            base_cam = perfil_val.caminho_padrao or "/"
            if not base_cam.startswith("/"):
                base_cam = f"/{base_cam}"
            caminho_final = posixpath.normpath(posixpath.join(base_cam, bruto))

    if not caminho_final.startswith("/"):
        caminho_final = f"/{caminho_final}"

    porta_efetiva = porta_ssh if porta_ssh is not None else perfil_val.porta
    user_part = f"{perfil_val.usuario}@" if perfil_val.usuario else ""
    port_part = f":{porta_efetiva}" if porta_efetiva != 22 else ""
    uri_resolvida = f"ssh://{user_part}{perfil_val.host}{port_part}{caminho_final}"

    chave_efetiva = chave_ssh or perfil_val.chave_ssh
    senha_efetiva = senha_ssh
    if not senha_efetiva and perfil_val.env_senha:
        if (
            _REGEX_ENV_SENHA.match(perfil_val.env_senha)
            and perfil_val.env_senha != "SAFEPATCH_ASKPASS_SECRET"
        ):
            senha_efetiva = os.environ.get(perfil_val.env_senha)
    if not senha_efetiva:
        senha_efetiva = os.environ.get("SAFEPATCH_SSH_PASSWORD")

    return uri_resolvida, chave_efetiva, porta_efetiva, senha_efetiva, bool(perfil_val.ssh_estrito)


def _ocultar_se_windows(caminho: Path) -> None:
    if sys.platform == "win32" and caminho.exists():
        try:
            ctypes.windll.kernel32.SetFileAttributesW(str(caminho), 0x02)
        except Exception:
            pass


class RepositorioPerfisSSH(ProtocoloRepositorioPerfisSSH):
    """Persistência segura em JSON com escrita atômica, 0o600/0o700 POSIX e proteção anti-symlink."""

    def __init__(
        self,
        caminho_arquivo: Optional[CaminhoPath] = None,
        configuracoes: ConfiguracoesSafePatch = CONFIGURACOES_PADRAO,
    ):
        self._caminho_explicito = Path(caminho_arquivo) if caminho_arquivo else None
        self.configuracoes = configuracoes

    def _resolver_caminho(self) -> Path:
        if self._caminho_explicito is not None:
            return self._caminho_explicito
        return Path.home() / ".safepatch" / "perfis_ssh.json"

    @staticmethod
    def _dono_posix_valido(st: os.stat_result) -> bool:
        if os.name == "posix" and hasattr(os, "getuid"):
            return st.st_uid == os.getuid()
        return True

    @classmethod
    def _garantir_diretorio_seguro(cls, dir_path: Path, criar: bool) -> bool:
        try:
            st = os.lstat(dir_path)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                raise TransferenciaRemotaError("Diretório de perfis SSH não pode ser um link simbólico.")
            if not cls._dono_posix_valido(st):
                raise TransferenciaRemotaError("Diretório de perfis SSH pertence a outro usuário.")
            if os.name == "posix" and (st.st_mode & 0o077) != 0:
                os.chmod(dir_path, 0o700)
            return True
        except FileNotFoundError:
            if not criar:
                return False
            if dir_path.parent != dir_path:
                atual = dir_path.parent
                while atual != atual.parent and not atual.exists() and not atual.is_symlink():
                    atual = atual.parent
                if atual.is_symlink() or (atual.exists() and stat.S_ISLNK(os.lstat(atual).st_mode)):
                    raise TransferenciaRemotaError("Diretório pai para perfis SSH não pode ser um link simbólico.") from None
            dir_path.mkdir(parents=True, mode=0o700, exist_ok=True)
            st_criado = os.lstat(dir_path)
            if stat.S_ISLNK(st_criado.st_mode) or not cls._dono_posix_valido(st_criado):
                raise TransferenciaRemotaError("Diretório de perfis SSH inseguro após criação.") from None
            if os.name == "posix":
                os.chmod(dir_path, 0o700)
            _ocultar_se_windows(dir_path)
            return True

    def _carregar_mapa_desbloqueado(self) -> Dict[str, PerfilSSH]:
        caminho = self._resolver_caminho()
        if not caminho.exists() and not caminho.is_symlink():
            return {}

        self._garantir_diretorio_seguro(caminho.parent, criar=False)
        st = os.lstat(caminho)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise TransferenciaRemotaError("Arquivo perfis_ssh.json não pode ser um link simbólico.")
        if not self._dono_posix_valido(st):
            raise TransferenciaRemotaError("Arquivo perfis_ssh.json pertence a outro usuário.")
        if st.st_size > self.configuracoes.max_bytes_perfis_ssh:
            raise PacoteInvalidoError("Arquivo perfis_ssh.json excede o limite máximo permitido.")

        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        fd = os.open(str(caminho), flags)
        with os.fdopen(fd, "rb") as fp:
            st_fd = os.fstat(fp.fileno())
            if not stat.S_ISREG(st_fd.st_mode) or st_fd.st_size > self.configuracoes.max_bytes_perfis_ssh:
                raise PacoteInvalidoError("Arquivo perfis_ssh.json inválido ou excede limite.")
            bruto = fp.read(self.configuracoes.max_bytes_perfis_ssh + 1)

        if len(bruto) > self.configuracoes.max_bytes_perfis_ssh:
            raise PacoteInvalidoError("Arquivo perfis_ssh.json excede limite.")

        dados = json.loads(bruto.decode("utf-8"))
        if not isinstance(dados, dict) or not isinstance(dados.get("perfis", []), list):
            raise PacoteInvalidoError("Formato inválido em perfis_ssh.json.")

        mapa: Dict[str, PerfilSSH] = {}
        for item in dados["perfis"]:
            if not isinstance(item, dict):
                continue
            validar_payload_cru_perfil(item)
            perfil = validar_perfil_ssh(
                PerfilSSH(
                    nome=item.get("nome", ""),
                    host=item.get("host", ""),
                    usuario=item.get("usuario"),
                    porta=item.get("porta", 22),
                    chave_ssh=item.get("chave_ssh"),
                    caminho_padrao=item.get("caminho_padrao"),
                    ssh_estrito=item.get("ssh_estrito", True),
                    env_senha=item.get("env_senha"),
                    descricao=item.get("descricao"),
                )
            )
            mapa[perfil.nome] = perfil
        return mapa

    def _gravar_mapa_desbloqueado(self, mapa: Dict[str, PerfilSSH]) -> None:
        if len(mapa) > self.configuracoes.max_perfis_ssh:
            raise PacoteInvalidoError(
                f"Limite máximo de perfis SSH atingido ({self.configuracoes.max_perfis_ssh})."
            )

        caminho = self._resolver_caminho()
        self._garantir_diretorio_seguro(caminho.parent, criar=True)
        try:
            st_dest = os.lstat(caminho)
            if stat.S_ISLNK(st_dest.st_mode):
                raise TransferenciaRemotaError("Arquivo perfis_ssh.json não pode ser um link simbólico.")
        except FileNotFoundError:
            pass

        payload = {
            "versao_schema": 1,
            "perfis": [
                mapa[nome].to_dict_seguro() for nome in sorted(mapa.keys(), key=str.lower)
            ],
        }
        payload_bytes = json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8")
        if len(payload_bytes) > self.configuracoes.max_bytes_perfis_ssh:
            raise PacoteInvalidoError("Dados de perfis_ssh.json excedem o tamanho máximo permitido.")

        tmp_path = caminho.parent / f".tmp_perfis_{os.getpid()}_{secrets.token_hex(6)}"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
        fd = os.open(str(tmp_path), flags, 0o600)
        try:
            with os.fdopen(fd, "wb") as fp:
                fp.write(payload_bytes)
                fp.flush()
                os.fsync(fp.fileno())
            if os.name == "posix":
                os.chmod(tmp_path, 0o600)
            os.replace(tmp_path, caminho)
            if os.name == "posix":
                os.chmod(caminho, 0o600)
            _ocultar_se_windows(caminho)
        except Exception:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise

    def listar(self) -> List[PerfilSSH]:
        with _LOCK_PERFIS_SSH:
            mapa = self._carregar_mapa_desbloqueado()
        return [mapa[nome] for nome in sorted(mapa.keys(), key=str.lower)]

    def obter(self, nome: str) -> Optional[PerfilSSH]:
        chave = str(nome or "").strip()
        if not chave:
            return None
        with _LOCK_PERFIS_SSH:
            mapa = self._carregar_mapa_desbloqueado()
        return mapa.get(chave)

    def salvar(self, perfil: PerfilSSH) -> PerfilSSH:
        perfil_valido = validar_perfil_ssh(perfil)
        with _LOCK_PERFIS_SSH:
            mapa = self._carregar_mapa_desbloqueado()
            mapa[perfil_valido.nome] = perfil_valido
            self._gravar_mapa_desbloqueado(mapa)
        return perfil_valido

    def remover(self, nome: str) -> bool:
        chave = str(nome or "").strip()
        if not chave:
            return False
        with _LOCK_PERFIS_SSH:
            mapa = self._carregar_mapa_desbloqueado()
            if chave not in mapa:
                return False
            del mapa[chave]
            self._gravar_mapa_desbloqueado(mapa)
        return True
