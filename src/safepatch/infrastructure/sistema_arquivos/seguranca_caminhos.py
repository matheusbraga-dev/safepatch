"""Helpers seguros para resolução de caminhos em diretórios e leitura limitada de entradas ZIP."""

import zipfile
from pathlib import Path
from typing import Optional, Sequence

from safepatch.domain.excecoes import LimiteTamanhoExcedidoError


def caminho_dentro_da_raiz(raiz: Path, candidato: Path) -> bool:
    """Garante que o caminho candidato resolvido permaneça dentro da raiz permitida."""
    try:
        raiz_real = raiz.resolve()
        candidato_real = candidato.resolve()
        return candidato_real.is_relative_to(raiz_real)
    except OSError:
        return False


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

    if info is None:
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
