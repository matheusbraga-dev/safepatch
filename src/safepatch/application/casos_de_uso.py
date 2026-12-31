"""Fachada retrocompatível reexportando todos os casos de uso da camada Application."""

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

__all__ = [
    "CompararPacotesCasoDeUso",
    "ConsultarAuditoriaCasoDeUso",
    "ExportarRelatorioCasoDeUso",
    "GerenciarPerfisSSHCasoDeUso",
    "ListarLocalCasoDeUso",
    "ListarRemotoCasoDeUso",
    "PublicarPacoteCasoDeUso",
    "RastrearCommitsCasoDeUso",
]
