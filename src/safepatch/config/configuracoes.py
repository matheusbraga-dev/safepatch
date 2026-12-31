"""Configurações e constantes centrais do SafePatch."""

from dataclasses import dataclass
from typing import Tuple


@dataclass(frozen=True)
class ConfiguracoesSafePatch:
    """Configurações operacionais da aplicação."""

    # Tamanho do bloco para leitura em streaming (64KB para baixo consumo de memória RAM)
    tamanho_bloco: int = 65536

    # Limite máximo de descompressão por arquivo em memória para prevenir DoS/Zip Bomb (50MB)
    tamanho_maximo_descompactado: int = 50 * 1024 * 1024

    # Limite máximo acumulado de bytes descompactados por pacote (512MB)
    tamanho_maximo_total_descompactado: int = 512 * 1024 * 1024

    # Quantidade máxima de entradas inspecionadas por pacote compactado
    max_entradas_pacote: int = 50_000

    # Tempo limite para execução de subprocessos externos (Java CFR / javap) em segundos
    tempo_limite_subprocesso: int = 15

    # Limite padrão de arquivos por categoria exibidos no console
    limite_padrao_console: int = 10

    # Extensões de arquivos compactados suportados
    extensoes_suportadas: Tuple[str, ...] = (".jar", ".war", ".zip")

    # Idioma padrão da interface e mensagens configuráveis
    idioma_padrao: str = "pt-BR"

    # Tetos do leitor binário puro-Python para classfiles Java (bytes)
    max_bytes_classfile_leitor: int = 8 * 1024 * 1024
    max_bytes_classfile_risco: int = 2 * 1024 * 1024

    # Tetos do cache compartilhado em disco do CFR (~/.safepatch/cache_cfr)
    max_entradas_cache_cfr: int = 5_000
    max_bytes_cache_cfr: int = 256 * 1024 * 1024
    max_bytes_entrada_cache_cfr: int = int(2.5 * 1024 * 1024)

    # Tetos do repositório de perfis SSH (~/.safepatch/perfis_ssh.json)
    max_bytes_perfis_ssh: int = 256 * 1024
    max_perfis_ssh: int = 100


# Instância padrão de configurações
CONFIGURACOES_PADRAO = ConfiguracoesSafePatch()
