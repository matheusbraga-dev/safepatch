"""Leitor de diretórios locais com streaming e cálculo de integridade SHA-256."""

import hashlib
import os
import stat
from pathlib import Path
from typing import Dict, Union

from safepatch.config.configuracoes import CONFIGURACOES_PADRAO, ConfiguracoesSafePatch
from safepatch.domain.excecoes import ArquivoNaoEncontradoError, LimiteTamanhoExcedidoError
from safepatch.domain.modelos import ArquivoInfo
from safepatch.domain.protocolos import ProtocoloLeitor
from safepatch.infrastructure.sistema_arquivos.seguranca_caminhos import (
    caminho_dentro_da_raiz,
    validar_caminho_interno_zip,
)

CaminhoPath = Union[str, Path]


class LeitorDiretorio(ProtocoloLeitor):
    """Lê diretórios recursivamente e constrói o inventário de arquivos com hash SHA-256."""

    def __init__(self, configuracoes: ConfiguracoesSafePatch = CONFIGURACOES_PADRAO):
        self.configuracoes = configuracoes

    def validar_diretorio(self, caminho: CaminhoPath) -> Path:
        """Valida se o caminho informado existe e é um diretório."""
        caminho_path = Path(caminho).resolve()
        if not caminho_path.exists() or not caminho_path.is_dir():
            raise ArquivoNaoEncontradoError(str(caminho))
        return caminho_path

    def mapear(self, caminho_pacote: CaminhoPath) -> Dict[str, ArquivoInfo]:
        """Varre o diretório recursivamente gerando o inventário normalizado."""
        dir_valido = self.validar_diretorio(caminho_pacote)
        inventario: Dict[str, ArquivoInfo] = {}
        total_entradas = 0
        total_bytes = 0

        for item in sorted(dir_valido.rglob("*")):
            if item.is_symlink() or not item.is_file() or not caminho_dentro_da_raiz(dir_valido, item):
                continue

            total_entradas += 1
            if total_entradas > self.configuracoes.max_entradas_pacote:
                raise LimiteTamanhoExcedidoError(
                    str(dir_valido),
                    total_entradas,
                    self.configuracoes.max_entradas_pacote,
                )

            # Garante barras normais ('/') no estilo POSIX para paridade com arquivos ZIP/JAR
            caminho_relativo = item.relative_to(dir_valido).as_posix()
            if not validar_caminho_interno_zip(caminho_relativo):
                continue

            tamanho = item.stat().st_size
            if tamanho > self.configuracoes.tamanho_maximo_descompactado:
                raise LimiteTamanhoExcedidoError(
                    caminho_relativo,
                    tamanho,
                    self.configuracoes.tamanho_maximo_descompactado,
                )

            total_bytes += tamanho
            if total_bytes > self.configuracoes.tamanho_maximo_total_descompactado:
                raise LimiteTamanhoExcedidoError(
                    caminho_relativo,
                    total_bytes,
                    self.configuracoes.tamanho_maximo_total_descompactado,
                )

            hash_sha256 = self._calcular_hash_arquivo(item)
            registro = ArquivoInfo(
                caminho=caminho_relativo,
                hash_sha256=hash_sha256,
                tamanho_bytes=tamanho,
            )
            inventario[registro.caminho] = registro

        return inventario

    def _calcular_hash_arquivo(self, arquivo_path: Path) -> str:
        """Calcula o hash SHA-256 via hashlib.file_digest (Python 3.11+) sem seguir symlinks."""
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        fd = os.open(str(arquivo_path), flags)
        with os.fdopen(fd, "rb") as fluxo:
            st = os.fstat(fluxo.fileno())
            if not stat.S_ISREG(st.st_mode):
                raise ArquivoNaoEncontradoError(str(arquivo_path))
            return hashlib.file_digest(fluxo, "sha256").hexdigest()
