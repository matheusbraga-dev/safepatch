"""Leitor de pacotes compactados (.jar, .war, .zip) com streaming e segurança."""

import hashlib
import zipfile
from pathlib import Path
from typing import Dict, Union

from safepatch.config.configuracoes import CONFIGURACOES_PADRAO, ConfiguracoesSafePatch
from safepatch.domain.excecoes import (
    ArquivoNaoEncontradoError,
    FormatoNaoSuportadoError,
    LimiteTamanhoExcedidoError,
    PacoteCorrompidoError,
)
from safepatch.domain.modelos import ArquivoInfo
from safepatch.domain.protocolos import ProtocoloLeitor
from safepatch.infrastructure.sistema_arquivos.seguranca_caminhos import (
    eh_symlink_zip,
    validar_caminho_interno_zip,
)

CaminhoPath = Union[str, Path]


class LeitorPacoteZip(ProtocoloLeitor):
    """Leitor de pacotes .jar, .war e .zip em streaming com controle de integridade SHA-256."""

    def __init__(self, configuracoes: ConfiguracoesSafePatch = CONFIGURACOES_PADRAO):
        self.configuracoes = configuracoes

    def validar_pacote(self, caminho: CaminhoPath) -> Path:
        """Valida a existência e formato de extensão do pacote compactado."""
        caminho_path = Path(caminho).resolve()

        if not caminho_path.exists() or not caminho_path.is_file():
            raise ArquivoNaoEncontradoError(str(caminho))

        sufixo = caminho_path.suffix.lower()
        if sufixo not in self.configuracoes.extensoes_suportadas:
            raise FormatoNaoSuportadoError(str(caminho), self.configuracoes.extensoes_suportadas)

        return caminho_path

    def mapear(self, caminho_pacote: CaminhoPath) -> Dict[str, ArquivoInfo]:
        """Lê o pacote compactado e mapeia os arquivos físicos internos."""
        caminho_valido = self.validar_pacote(caminho_pacote)
        inventario: Dict[str, ArquivoInfo] = {}
        total_entradas = 0
        total_descompactado = 0

        try:
            with zipfile.ZipFile(caminho_valido, "r") as arquivo_zip:
                for info in arquivo_zip.infolist():
                    total_entradas += 1
                    if total_entradas > self.configuracoes.max_entradas_pacote:
                        raise LimiteTamanhoExcedidoError(
                            str(caminho_valido),
                            total_entradas,
                            self.configuracoes.max_entradas_pacote,
                        )
                    if info.is_dir():
                        continue
                    if eh_symlink_zip(info) or not validar_caminho_interno_zip(info.filename):
                        continue

                    # Proteção contra Zip Bomb (exaustão de memória/disco)
                    if info.file_size > self.configuracoes.tamanho_maximo_descompactado:
                        raise LimiteTamanhoExcedidoError(
                            info.filename,
                            info.file_size,
                            self.configuracoes.tamanho_maximo_descompactado,
                        )

                    hash_sha256, tamanho_real = self._calcular_hash_streaming(arquivo_zip, info)
                    total_descompactado += tamanho_real
                    if total_descompactado > self.configuracoes.tamanho_maximo_total_descompactado:
                        raise LimiteTamanhoExcedidoError(
                            info.filename,
                            total_descompactado,
                            self.configuracoes.tamanho_maximo_total_descompactado,
                        )
                    registro = ArquivoInfo(
                        caminho=info.filename,
                        hash_sha256=hash_sha256,
                        tamanho_bytes=tamanho_real,
                    )
                    inventario[registro.caminho] = registro
        except zipfile.BadZipFile as err:
            raise PacoteCorrompidoError(str(caminho_valido), str(err)) from err

        return inventario

    def _calcular_hash_streaming(
        self, arquivo_zip: zipfile.ZipFile, info_arquivo: zipfile.ZipInfo
    ) -> tuple[str, int]:
        """Calcula o hash SHA-256 e valida tamanho real em streaming contra Zip Bomb."""
        sha256 = hashlib.sha256()
        total_lido = 0

        with arquivo_zip.open(info_arquivo) as fluxo:
            while True:
                bloco = fluxo.read(self.configuracoes.tamanho_bloco)
                if not bloco:
                    break
                total_lido += len(bloco)
                if total_lido > self.configuracoes.tamanho_maximo_descompactado:
                    raise LimiteTamanhoExcedidoError(
                        info_arquivo.filename,
                        total_lido,
                        self.configuracoes.tamanho_maximo_descompactado,
                    )
                sha256.update(bloco)

        return sha256.hexdigest(), total_lido
