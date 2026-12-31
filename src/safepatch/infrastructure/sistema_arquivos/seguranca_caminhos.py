"""Helpers seguros para resolução de caminhos em diretórios e leitura limitada de entradas ZIP."""

import os
import stat
import tempfile
import zipfile
from pathlib import Path
from typing import IO, Optional, Sequence

from safepatch.domain.excecoes import LimiteTamanhoExcedidoError


def caminho_dentro_da_raiz(raiz: Path, candidato: Path) -> bool:
    """Garante que o caminho candidato resolvido permaneça dentro da raiz permitida."""
    try:
        raiz_real = raiz.resolve()
        candidato_real = candidato.resolve()
        return candidato_real.is_relative_to(raiz_real)
    except OSError:
        return False


_NOMES_RESERVADOS_WINDOWS = frozenset({
    "CON", "PRN", "AUX", "NUL",
    "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
    "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
})


def validar_caminho_interno_zip(caminho: str) -> bool:
    """Valida caminho interno de arquivo ZIP contra traversal, absolutos, ADS e caracteres de controle."""
    if not caminho or not isinstance(caminho, str):
        return False
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in caminho):
        return False
    norm = caminho.replace("\\", "/")
    if norm.startswith("/") or ":" in norm:
        return False
    partes = norm.split("/")
    for p in partes:
        if p == "..":
            return False
        if p and p.split(".", 1)[0].upper() in _NOMES_RESERVADOS_WINDOWS:
            return False
    return True


def eh_symlink_zip(info: zipfile.ZipInfo) -> bool:
    """Identifica se a entrada ZIP representa um link simbólico POSIX."""
    modo = (info.external_attr >> 16) & 0o170000
    return stat.S_ISLNK(modo)


def ler_entrada_zip_segura(
    zf: zipfile.ZipFile,
    candidatos: Sequence[str],
    caminho_logico: str,
    tamanho_maximo: int,
    tamanho_bloco: int = 65536,
) -> Optional[bytes]:
    """Lê uma entrada ZIP em blocos limitados, protegendo contra Zip Bomb com file_size forjado."""
    info = None
    for candidato in candidatos:
        try:
            info = zf.getinfo(candidato)
            break
        except KeyError:
            continue

    if info is None or eh_symlink_zip(info) or not validar_caminho_interno_zip(info.filename):
        return None

    if info.file_size > tamanho_maximo:
        raise LimiteTamanhoExcedidoError(caminho_logico, info.file_size, tamanho_maximo)

    total_lido = 0
    pedacos = []
    with zf.open(info, "r") as fluxo:
        while True:
            bloco = fluxo.read(tamanho_bloco)
            if not bloco:
                break
            total_lido += len(bloco)
            if total_lido > tamanho_maximo:
                raise LimiteTamanhoExcedidoError(caminho_logico, total_lido, tamanho_maximo)
            pedacos.append(bloco)

    return b"".join(pedacos)


def ler_entrada_zip_para_spool(
    zf: zipfile.ZipFile,
    candidatos: Sequence[str],
    caminho_logico: str,
    tamanho_maximo: int,
    tamanho_bloco: int = 65536,
    max_memoria: int = 2 * 1024 * 1024,
) -> Optional[IO[bytes]]:
    """Lê entrada ZIP em streaming para SpooledTemporaryFile com limite rígido anti-Zip-Bomb."""
    info = None
    for candidato in candidatos:
        try:
            info = zf.getinfo(candidato)
            break
        except KeyError:
            continue

    if info is None or eh_symlink_zip(info) or not validar_caminho_interno_zip(info.filename):
        return None
    if info.flag_bits & 0x1:
        return None
    if info.file_size > tamanho_maximo:
        raise LimiteTamanhoExcedidoError(caminho_logico, info.file_size, tamanho_maximo)

    spool = tempfile.SpooledTemporaryFile(max_size=max_memoria, mode="w+b")
    total_lido = 0
    try:
        with zf.open(info, "r") as fluxo:
            while True:
                bloco = fluxo.read(tamanho_bloco)
                if not bloco:
                    break
                total_lido += len(bloco)
                if total_lido > tamanho_maximo:
                    raise LimiteTamanhoExcedidoError(caminho_logico, total_lido, tamanho_maximo)
                spool.write(bloco)
        spool.seek(0)
        return spool
    except Exception:
        spool.close()
        raise


def ler_arquivo_local_limitado(
    caminho: Path,
    tamanho_maximo: int,
    tamanho_bloco: int = 65536,
    caminho_logico: Optional[str] = None,
) -> Optional[bytes]:
    """Lê arquivo local em blocos respeitando teto de tamanho e rejeitando symlinks (anti-TOCTOU)."""
    rotulo = caminho_logico or caminho.name
    try:
        st_pre = os.lstat(caminho)
        if stat.S_ISLNK(st_pre.st_mode) or not stat.S_ISREG(st_pre.st_mode):
            return None
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        fd = os.open(str(caminho), flags)
    except OSError:
        return None

    try:
        with os.fdopen(fd, "rb") as fp:
            st_fd = os.fstat(fp.fileno())
            if not stat.S_ISREG(st_fd.st_mode):
                return None
            if st_fd.st_size > tamanho_maximo:
                raise LimiteTamanhoExcedidoError(rotulo, st_fd.st_size, tamanho_maximo)
            pedacos = []
            total_lido = 0
            while True:
                bloco = fp.read(tamanho_bloco)
                if not bloco:
                    break
                total_lido += len(bloco)
                if total_lido > tamanho_maximo:
                    raise LimiteTamanhoExcedidoError(rotulo, total_lido, tamanho_maximo)
                pedacos.append(bloco)
            return b"".join(pedacos)
    except LimiteTamanhoExcedidoError:
        raise
    except OSError:
        return None
