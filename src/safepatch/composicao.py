"""Raiz de composição padrão (Clean Architecture) sem importações circulares."""

from pathlib import Path
from typing import Any, Callable, Dict, Optional, Union

from safepatch.application.casos_auditoria import ConsultarAuditoriaCasoDeUso
from safepatch.application.casos_comparacao import CompararPacotesCasoDeUso
from safepatch.application.casos_exportacao import ExportarRelatorioCasoDeUso
from safepatch.application.casos_git import RastrearCommitsCasoDeUso
from safepatch.application.casos_local import ListarLocalCasoDeUso
from safepatch.application.casos_remoto import (
    GerenciarPerfisSSHCasoDeUso,
    ListarRemotoCasoDeUso,
    PublicarPacoteCasoDeUso,
)
from safepatch.config.configuracoes import CONFIGURACOES_PADRAO, ConfiguracoesSafePatch
from safepatch.domain.protocolos import (
    ProtocoloAnalisadorRisco,
    ProtocoloCacheDescompilacao,
    ProtocoloDiferenciador,
    ProtocoloLeitor,
    ProtocoloRepositorioPerfisSSH,
    ProtocoloResolvedorRemoto,
)

CaminhoPath = Union[str, Path]


class ContextoComposicao:
    """Fornece dependências compartilhadas (CFR/MotorDiff, leitores, exportadores) e casos de uso."""

    def __init__(
        self,
        configuracoes: ConfiguracoesSafePatch = CONFIGURACOES_PADRAO,
        cache_cfr: Optional[ProtocoloCacheDescompilacao] = None,
        descompilador: Optional[Any] = None,
        motor_diff: Optional[ProtocoloDiferenciador] = None,
        leitor: Optional[ProtocoloLeitor] = None,
        analisador_risco: Optional[ProtocoloAnalisadorRisco] = None,
        repositorio_perfis_ssh: Optional[ProtocoloRepositorioPerfisSSH] = None,
    ):
        self.configuracoes = configuracoes
        self._cache_cfr = cache_cfr
        self._descompilador = descompilador
        self._motor_diff = motor_diff
        self._leitor = leitor
        self._analisador_risco = analisador_risco
        self._repositorio_perfis_ssh = repositorio_perfis_ssh

    @property
    def cache_cfr(self) -> Optional[ProtocoloCacheDescompilacao]:
        if self._cache_cfr is None:
            from safepatch.infrastructure.descompilador.cache_cfr_disco import CacheDescompilacaoDisco

            self._cache_cfr = CacheDescompilacaoDisco(configuracoes=self.configuracoes)
        return self._cache_cfr

    @property
    def descompilador(self) -> Any:
        if self._descompilador is None:
            from safepatch.infrastructure.descompilador.executor_cfr import DescompiladorCFR

            self._descompilador = DescompiladorCFR(
                configuracoes=self.configuracoes,
                cache_disco=self.cache_cfr,
            )
        return self._descompilador

    @property
    def motor_diff(self) -> ProtocoloDiferenciador:
        if self._motor_diff is None:
            from safepatch.infrastructure.diff.motor_diff import MotorDiff

            self._motor_diff = MotorDiff(
                descompilador=self.descompilador,
                configuracoes=self.configuracoes,
            )
        return self._motor_diff

    @property
    def leitor(self) -> ProtocoloLeitor:
        if self._leitor is None:
            from safepatch.infrastructure.leitores.leitor_universal import LeitorPacoteUniversal

            self._leitor = LeitorPacoteUniversal(configuracoes=self.configuracoes)
        return self._leitor

    @property
    def analisador_risco(self) -> ProtocoloAnalisadorRisco:
        if self._analisador_risco is None:
            from safepatch.infrastructure.bytecode.adaptador_contrato import LeitorBytecodeJava
            from safepatch.infrastructure.risco.analisador_risco import AnalisadorRiscoPacote

            self._analisador_risco = AnalisadorRiscoPacote(
                diferenciador=self.motor_diff,
                configuracoes=self.configuracoes,
                leitor_bytecode=LeitorBytecodeJava(configuracoes=self.configuracoes),
            )
        return self._analisador_risco

    @property
    def repositorio_perfis_ssh(self) -> ProtocoloRepositorioPerfisSSH:
        if self._repositorio_perfis_ssh is None:
            from safepatch.infrastructure.remoto.repositorio_perfis_ssh import RepositorioPerfisSSH

            self._repositorio_perfis_ssh = RepositorioPerfisSSH(configuracoes=self.configuracoes)
        return self._repositorio_perfis_ssh

    def criar_resolvedor_remoto(
        self,
        notificador: Optional[Callable[[str], None]] = None,
        notificador_evento: Optional[Callable[[Dict[str, Any]], None]] = None,
        ssh_estrito: bool = False,
    ) -> ProtocoloResolvedorRemoto:
        from safepatch.infrastructure.remoto.resolvedor_ssh import ResolvedorCaminhoRemoto

        return ResolvedorCaminhoRemoto(
            notificador=notificador,
            notificador_evento=notificador_evento,
            ssh_estrito=ssh_estrito,
        )

    def criar_caso_comparar(
        self,
        notificador: Optional[Callable[[str], None]] = None,
        notificador_evento: Optional[Callable[[Dict[str, Any]], None]] = None,
        desativar_auditoria: bool = False,
        resolvedor_remoto: Optional[ProtocoloResolvedorRemoto] = None,
        ssh_estrito: bool = False,
    ) -> CompararPacotesCasoDeUso:
        from safepatch.infrastructure.exportadores.exportador_html import ExportadorHTML
        from safepatch.infrastructure.exportadores.exportador_json import ExportadorJSON
        from safepatch.infrastructure.exportadores.exportador_markdown import ExportadorMarkdown

        resolvedor = resolvedor_remoto or self.criar_resolvedor_remoto(
            notificador=notificador,
            notificador_evento=notificador_evento,
            ssh_estrito=ssh_estrito,
        )
        return CompararPacotesCasoDeUso(
            leitor=self.leitor,
            motor_diff=self.motor_diff,
            exportador_json=ExportadorJSON(diferenciador=self.motor_diff),
            exportador_md=ExportadorMarkdown(diferenciador=self.motor_diff),
            exportador_html=ExportadorHTML(diferenciador=self.motor_diff),
            notificador=notificador,
            notificador_evento=notificador_evento,
            resolvedor_remoto=resolvedor,
            desativar_auditoria=desativar_auditoria,
            analisador_risco=self.analisador_risco,
        )

    def criar_caso_listar_remoto(
        self,
        notificador: Optional[Callable[[str], None]] = None,
        notificador_evento: Optional[Callable[[Dict[str, Any]], None]] = None,
        resolvedor_remoto: Optional[ProtocoloResolvedorRemoto] = None,
        ssh_estrito: bool = False,
    ) -> ListarRemotoCasoDeUso:
        resolvedor = resolvedor_remoto or self.criar_resolvedor_remoto(
            notificador=notificador,
            notificador_evento=notificador_evento,
            ssh_estrito=ssh_estrito,
        )
        return ListarRemotoCasoDeUso(
            resolvedor_remoto=resolvedor,
            notificador=notificador,
            notificador_evento=notificador_evento,
        )

    def criar_caso_publicar(
        self,
        desativar_auditoria: bool = False,
        caminho_auditoria: Optional[CaminhoPath] = None,
        notificador: Optional[Callable[[str], None]] = None,
        notificador_evento: Optional[Callable[[Dict[str, Any]], None]] = None,
        resolvedor_remoto: Optional[ProtocoloResolvedorRemoto] = None,
        ssh_estrito: bool = False,
    ) -> PublicarPacoteCasoDeUso:
        resolvedor = resolvedor_remoto or self.criar_resolvedor_remoto(
            notificador=notificador,
            notificador_evento=notificador_evento,
            ssh_estrito=ssh_estrito,
        )
        return PublicarPacoteCasoDeUso(
            resolvedor_remoto=resolvedor,
            desativar_auditoria=desativar_auditoria,
            caminho_auditoria=caminho_auditoria,
            notificador=notificador,
            notificador_evento=notificador_evento,
        )

    def criar_caso_auditoria(
        self,
        caminho_auditoria: Optional[CaminhoPath] = None,
    ) -> ConsultarAuditoriaCasoDeUso:
        return ConsultarAuditoriaCasoDeUso(caminho_auditoria=caminho_auditoria)

    def criar_caso_listar_local(
        self,
        raiz_confinada: Optional[CaminhoPath] = None,
    ) -> ListarLocalCasoDeUso:
        return ListarLocalCasoDeUso(
            raiz_confinada=raiz_confinada,
            extensoes_pacote=self.configuracoes.extensoes_suportadas,
        )

    def criar_caso_rastrear_commits(
        self,
        notificador: Optional[Callable[[str], None]] = None,
    ) -> RastrearCommitsCasoDeUso:
        return RastrearCommitsCasoDeUso(
            motor_diff=self.motor_diff,
            notificador=notificador,
        )

    def criar_caso_exportacao(self) -> ExportarRelatorioCasoDeUso:
        from safepatch.infrastructure.exportadores.exportador_html import ExportadorHTML
        from safepatch.infrastructure.exportadores.exportador_json import ExportadorJSON
        from safepatch.infrastructure.exportadores.exportador_markdown import ExportadorMarkdown

        return ExportarRelatorioCasoDeUso(
            diferenciador=self.motor_diff,
            exportador_html=ExportadorHTML(diferenciador=self.motor_diff),
            exportador_json=ExportadorJSON(diferenciador=self.motor_diff),
            exportador_md=ExportadorMarkdown(diferenciador=self.motor_diff),
        )

    def criar_caso_perfis_ssh(
        self,
        caminho_arquivo: Optional[CaminhoPath] = None,
    ) -> GerenciarPerfisSSHCasoDeUso:
        repo = (
            self.repositorio_perfis_ssh
            if caminho_arquivo is None
            else None
        )
        return GerenciarPerfisSSHCasoDeUso(
            repositorio=repo,
            caminho_arquivo=caminho_arquivo,
        )
