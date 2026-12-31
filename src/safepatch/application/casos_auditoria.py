"""Caso de uso para consulta da trilha de auditoria JSONL."""

from pathlib import Path
from typing import Any, Dict, List, Optional, Union

from safepatch.application._provedores_padrao import criar_auditor_padrao
from safepatch.domain.protocolos import ProtocoloAuditoria

CaminhoPath = Union[str, Path]


class ConsultarAuditoriaCasoDeUso:
    """Consulta os registros recentes na trilha de auditoria."""

    def __init__(
        self,
        auditor: Optional[ProtocoloAuditoria] = None,
        caminho_auditoria: Optional[CaminhoPath] = None,
    ):
        self.auditor = auditor or criar_auditor_padrao(caminho_arquivo=caminho_auditoria)

    def executar(self, limite: Optional[int] = 50) -> List[Dict[str, Any]]:
        """Retorna os registros de auditoria mais recentes."""
        return self.auditor.ler_historico(limite=limite)
