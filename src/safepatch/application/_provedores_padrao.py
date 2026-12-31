"""Provedores padrão com resolução lazy para preservar o isolamento da camada Application."""

from pathlib import Path
from typing import Callable, Dict, Optional, Tuple, Union

from safepatch.config.configuracoes import CONFIGURACOES_PADRAO, ConfiguracoesSafePatch
from safepatch.domain.protocolos import (
    ProtocoloAnalisadorRisco,
    ProtocoloAuditoria,
    ProtocoloComparador,
    ProtocoloDiferenciador,
    ProtocoloExportador,
    ProtocoloLeitor,
    ProtocoloRastreadorGit,
    ProtocoloRepositorioPerfisSSH,
    ProtocoloResolvedorRemoto,
)

CaminhoPath = Union[str, Path]


def criar_leitor_padrao(
    configuracoes: ConfiguracoesSafePatch = CONFIGURACOES_PADRAO,
) -> ProtocoloLeitor:
    from safepatch.infrastructure.leitores.leitor_universal import LeitorPacoteUniversal

    return LeitorPacoteUniversal(configuracoes=configuracoes)


def criar_motor_diff_padrao(
    configuracoes: ConfiguracoesSafePatch = CONFIGURACOES_PADRAO,
) -> ProtocoloDiferenciador:
    from safepatch.infrastructure.diff.motor_diff import MotorDiff

    return MotorDiff(configuracoes=configuracoes)


def criar_comparador_padrao(
    ignorar: Tuple[str, ...],
    filtro: Tuple[str, ...],
    diferenciador: Optional[ProtocoloDiferenciador] = None,
) -> ProtocoloComparador:
    from safepatch.infrastructure.comparacao.comparador_conjuntos import ComparadorPacotesConjuntos

    return ComparadorPacotesConjuntos(
        padroes_ignorar=ignorar,
        padroes_filtro=filtro,
        diferenciador=diferenciador,
    )


def criar_exportador_json_padrao(
    diferenciador: Optional[ProtocoloDiferenciador] = None,
) -> ProtocoloExportador:
    from safepatch.infrastructure.exportadores.exportador_json import ExportadorJSON

    return ExportadorJSON(diferenciador=diferenciador)


def criar_exportador_md_padrao(
    diferenciador: Optional[ProtocoloDiferenciador] = None,
) -> ProtocoloExportador:
    from safepatch.infrastructure.exportadores.exportador_markdown import ExportadorMarkdown

    return ExportadorMarkdown(diferenciador=diferenciador)


def criar_exportador_html_padrao(
    diferenciador: Optional[ProtocoloDiferenciador] = None,
) -> ProtocoloExportador:
    from safepatch.infrastructure.exportadores.exportador_html import ExportadorHTML

    return ExportadorHTML(diferenciador=diferenciador)


def criar_resolvedor_padrao(
    notificador: Optional[Callable[[str], None]] = None,
    notificador_evento: Optional[Callable[[Dict[str, object]], None]] = None,
    ssh_estrito: bool = False,
) -> ProtocoloResolvedorRemoto:
    from safepatch.infrastructure.remoto.resolvedor_ssh import ResolvedorCaminhoRemoto

    return ResolvedorCaminhoRemoto(
        notificador=notificador,
        notificador_evento=notificador_evento,
        ssh_estrito=ssh_estrito,
    )


def criar_auditor_padrao(
    caminho_arquivo: Optional[CaminhoPath] = None,
) -> ProtocoloAuditoria:
    from safepatch.infrastructure.auditoria.gravador_auditoria import GravadorAuditoriaJSONL

    return GravadorAuditoriaJSONL(caminho_arquivo=caminho_arquivo)


def criar_rastreador_git_padrao(
    notificador: Optional[Callable[[str], None]] = None,
) -> ProtocoloRastreadorGit:
    from safepatch.infrastructure.git.rastreador_git import RastreadorGit

    return RastreadorGit(notificador=notificador)


def criar_analisador_risco_padrao(
    diferenciador: Optional[ProtocoloDiferenciador] = None,
    configuracoes: ConfiguracoesSafePatch = CONFIGURACOES_PADRAO,
) -> ProtocoloAnalisadorRisco:
    from safepatch.infrastructure.risco.analisador_risco import AnalisadorRiscoPacote

    return AnalisadorRiscoPacote(diferenciador=diferenciador, configuracoes=configuracoes)


def criar_repositorio_perfis_ssh_padrao(
    caminho_arquivo: Optional[CaminhoPath] = None,
    configuracoes: ConfiguracoesSafePatch = CONFIGURACOES_PADRAO,
) -> ProtocoloRepositorioPerfisSSH:
    from safepatch.infrastructure.remoto.repositorio_perfis_ssh import RepositorioPerfisSSH

    return RepositorioPerfisSSH(caminho_arquivo=caminho_arquivo, configuracoes=configuracoes)
