"""Fachada retrocompatível da interface de linha de comando (CLI) do SafePatch."""

import io
import sys

from safepatch.application.casos_de_uso import (
    CompararPacotesCasoDeUso,
    ConsultarAuditoriaCasoDeUso,
    GerenciarPerfisSSHCasoDeUso,
    ListarRemotoCasoDeUso,
    PublicarPacoteCasoDeUso,
)
from safepatch.presentation.cli_comandos import executar_cli
from safepatch.presentation.cli_parser import (
    _ARGPARSE_SUPORTA_COLOR,
    _FormatadorHelpColorido,
    _criar_formatador_help,
    _deve_usar_cores_help,
    _normalizar_namespace,
    _novo_arg_parser,
    _parsear_subcomando,
    criar_parser,
)

__all__ = [
    "CompararPacotesCasoDeUso",
    "ConsultarAuditoriaCasoDeUso",
    "GerenciarPerfisSSHCasoDeUso",
    "ListarRemotoCasoDeUso",
    "PublicarPacoteCasoDeUso",
    "criar_parser",
    "executar_cli",
    "main",
    "_ARGPARSE_SUPORTA_COLOR",
    "_FormatadorHelpColorido",
    "_criar_formatador_help",
    "_deve_usar_cores_help",
    "_normalizar_namespace",
    "_novo_arg_parser",
    "_parsear_subcomando",
]


def main() -> None:
    """Ponto de entrada oficial da linha de comando."""
    if sys.platform == "win32":
        try:
            reconfigure = getattr(sys.stdout, "reconfigure", None)
            if callable(reconfigure):
                reconfigure(encoding="utf-8")
        except (AttributeError, io.UnsupportedOperation):
            pass

    codigo_saida = executar_cli()
    sys.exit(codigo_saida)


if __name__ == "__main__":
    main()
