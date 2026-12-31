"""Cache persistente compartilhado e seguro em disco (~/.safepatch/cache_cfr) para o CFR."""

import hashlib
import json
import os
import secrets
import stat
import threading
from pathlib import Path
from typing import List, Optional, Sequence, Tuple, Union

from safepatch.config.configuracoes import CONFIGURACOES_PADRAO, ConfiguracoesSafePatch
from safepatch.domain.protocolos import ProtocoloCacheDescompilacao

CaminhoPath = Union[str, Path]
_LOCK_CACHE_DISCO = threading.Lock()


class CacheDescompilacaoDisco(ProtocoloCacheDescompilacao):
    """Armazena saídas descompiladas do CFR em disco com chave composta, integridade e evicção LRU."""

    def __init__(
        self,
        diretorio_cache: Optional[CaminhoPath] = None,
        configuracoes: ConfiguracoesSafePatch = CONFIGURACOES_PADRAO,
    ):
        self._diretorio_explicito = Path(diretorio_cache) if diretorio_cache else None
        self.configuracoes = configuracoes

    @staticmethod
    def _cache_desativado() -> bool:
        val = os.environ.get("SAFEPATCH_SEM_CACHE_CFR", "").strip().lower()
        return val in ("1", "true", "sim", "yes")

    def _resolver_diretorio_base(self) -> Path:
        if self._diretorio_explicito is not None:
            return self._diretorio_explicito
        return Path.home() / ".safepatch" / "cache_cfr"

    @staticmethod
    def _caminho_entrada(dir_cache: Path, chave: str) -> Path:
        digest = hashlib.sha256(chave.encode("utf-8")).hexdigest()
        return dir_cache / digest[:2] / f"{digest}.json"

    @staticmethod
    def _verificar_dono_posix(st: os.stat_result) -> bool:
        if os.name == "posix" and hasattr(os, "getuid"):
            return st.st_uid == os.getuid()
        return True

    @classmethod
    def _validar_ou_criar_dir_seguro(cls, pasta: Path, criar: bool) -> bool:
        try:
            st = os.lstat(pasta)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                return False
            if not cls._verificar_dono_posix(st):
                return False
            if os.name == "posix" and (st.st_mode & 0o077) != 0:
                os.chmod(pasta, 0o700)
            return True
        except FileNotFoundError:
            if not criar:
                return False
            if pasta.parent != pasta and not pasta.parent.exists():
                if not cls._validar_ou_criar_dir_seguro(pasta.parent, criar=True):
                    return False
            elif pasta.parent != pasta:
                try:
                    st_pai = os.lstat(pasta.parent)
                    if stat.S_ISLNK(st_pai.st_mode) or not stat.S_ISDIR(st_pai.st_mode):
                        return False
                    if not cls._verificar_dono_posix(st_pai):
                        return False
                except OSError:
                    return False
            try:
                os.mkdir(pasta, 0o700)
                if os.name == "posix":
                    os.chmod(pasta, 0o700)
                st_criada = os.lstat(pasta)
                return (
                    not stat.S_ISLNK(st_criada.st_mode)
                    and stat.S_ISDIR(st_criada.st_mode)
                    and cls._verificar_dono_posix(st_criada)
                )
            except FileExistsError:
                return cls._validar_ou_criar_dir_seguro(pasta, criar=False)
            except OSError:
                return False
        except OSError:
            return False

    @classmethod
    def _remover_arquivo_seguro(cls, caminho: Path) -> None:
        try:
            st = os.lstat(caminho)
            if not stat.S_ISLNK(st.st_mode) and stat.S_ISREG(st.st_mode) and cls._verificar_dono_posix(st):
                caminho.unlink(missing_ok=True)
        except OSError:
            pass

    def obter(self, chave: str) -> Optional[List[str]]:
        """Lê a entrada do cache validando anti-symlink, tamanho máximo e SHA-256."""
        if self._cache_desativado() or not chave:
            return None

        dir_cache = self._resolver_diretorio_base()
        if not self._validar_ou_criar_dir_seguro(dir_cache, criar=False):
            return None

        arq = self._caminho_entrada(dir_cache, chave)
        if not self._validar_ou_criar_dir_seguro(arq.parent, criar=False):
            return None

        try:
            st_pre = os.lstat(arq)
            if (
                stat.S_ISLNK(st_pre.st_mode)
                or not stat.S_ISREG(st_pre.st_mode)
                or not self._verificar_dono_posix(st_pre)
            ):
                return None

            flags_leitura = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
            fd = os.open(str(arq), flags_leitura)
        except OSError:
            return None

        try:
            with os.fdopen(fd, "rb") as fp:
                st_fd = os.fstat(fp.fileno())
                if (
                    not stat.S_ISREG(st_fd.st_mode)
                    or not self._verificar_dono_posix(st_fd)
                    or st_fd.st_size > self.configuracoes.max_bytes_entrada_cache_cfr
                ):
                    self._remover_arquivo_seguro(arq)
                    return None
                bruto = fp.read(self.configuracoes.max_bytes_entrada_cache_cfr + 1)

            if len(bruto) > self.configuracoes.max_bytes_entrada_cache_cfr:
                self._remover_arquivo_seguro(arq)
                return None

            envelope = json.loads(bruto.decode("utf-8"))
            if not isinstance(envelope, dict) or envelope.get("v") != 1:
                self._remover_arquivo_seguro(arq)
                return None
            if envelope.get("chave") != chave:
                self._remover_arquivo_seguro(arq)
                return None

            conteudo = envelope.get("conteudo")
            sha_esperado = envelope.get("sha256_conteudo")
            if not isinstance(conteudo, str) or not isinstance(sha_esperado, str):
                self._remover_arquivo_seguro(arq)
                return None
            if "\x00" in conteudo:
                self._remover_arquivo_seguro(arq)
                return None

            sha_real = hashlib.sha256(conteudo.encode("utf-8")).hexdigest()
            if sha_real != sha_esperado:
                self._remover_arquivo_seguro(arq)
                return None

            try:
                os.utime(arq, None)
            except OSError:
                pass

            return conteudo.splitlines(keepends=True)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError):
            self._remover_arquivo_seguro(arq)
            return None

    def salvar(self, chave: str, linhas: Sequence[str]) -> None:
        """Persiste linhas descompiladas atomicamente com permissões restritas e evicção LRU."""
        if self._cache_desativado() or not chave or not linhas:
            return

        try:
            conteudo = "".join(linhas)
            if not conteudo or "\x00" in conteudo:
                return
            conteudo_bytes = conteudo.encode("utf-8")
            if len(conteudo_bytes) > self.configuracoes.max_bytes_entrada_cache_cfr:
                return

            envelope = {
                "v": 1,
                "chave": chave,
                "sha256_conteudo": hashlib.sha256(conteudo_bytes).hexdigest(),
                "conteudo": conteudo,
            }
            payload_bytes = json.dumps(envelope, ensure_ascii=False).encode("utf-8")
            if len(payload_bytes) > self.configuracoes.max_bytes_entrada_cache_cfr:
                return

            with _LOCK_CACHE_DISCO:
                dir_cache = self._resolver_diretorio_base()
                if not self._validar_ou_criar_dir_seguro(dir_cache, criar=True):
                    return
                arq = self._caminho_entrada(dir_cache, chave)
                if not self._validar_ou_criar_dir_seguro(arq.parent, criar=True):
                    return

                try:
                    st_dest = os.lstat(arq)
                    if stat.S_ISLNK(st_dest.st_mode):
                        return
                except FileNotFoundError:
                    pass

                tmp_nome = f".tmp_{os.getpid()}_{threading.get_ident()}_{secrets.token_hex(6)}"
                tmp_path = arq.parent / tmp_nome
                flags_escrita = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
                fd = os.open(str(tmp_path), flags_escrita, 0o600)
                try:
                    with os.fdopen(fd, "wb") as fp:
                        fp.write(payload_bytes)
                        fp.flush()
                        os.fsync(fp.fileno())
                    if os.name == "posix":
                        os.chmod(tmp_path, 0o600)
                    os.replace(tmp_path, arq)
                    if os.name == "posix":
                        os.chmod(arq, 0o600)
                except Exception:
                    try:
                        tmp_path.unlink(missing_ok=True)
                    except OSError:
                        pass
                    return

                self._evictar_se_necessario(dir_cache)
        except Exception:
            return

    def _evictar_se_necessario(self, dir_cache: Path) -> None:
        max_entradas = max(1, int(self.configuracoes.max_entradas_cache_cfr))
        max_bytes = max(1024, int(self.configuracoes.max_bytes_cache_cfr))

        arquivos: List[Tuple[float, int, Path]] = []
        total_bytes = 0
        try:
            with os.scandir(dir_cache) as shards:
                for shard in shards:
                    try:
                        if shard.is_symlink() or not shard.is_dir(follow_symlinks=False):
                            continue
                        with os.scandir(shard.path) as itens:
                            for item in itens:
                                if not item.name.endswith(".json") or item.is_symlink():
                                    continue
                                st = item.stat(follow_symlinks=False)
                                if not stat.S_ISREG(st.st_mode) or not self._verificar_dono_posix(st):
                                    continue
                                arquivos.append((st.st_mtime, st.st_size, Path(item.path)))
                                total_bytes += st.st_size
                    except OSError:
                        continue
        except OSError:
            return

        if len(arquivos) <= max_entradas and total_bytes <= max_bytes:
            return

        arquivos.sort(key=lambda reg: reg[0])
        restantes = len(arquivos)
        for _mtime, tam, cam in arquivos:
            if restantes <= max_entradas and total_bytes <= max_bytes:
                break
            self._remover_arquivo_seguro(cam)
            restantes -= 1
            total_bytes -= tam
