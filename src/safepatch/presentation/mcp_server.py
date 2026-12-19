"""Servidor MCP (Model Context Protocol) opcional para integração do SafePatch com IDEs e agentes."""

import argparse
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Union

from safepatch.application.casos_de_uso import (
    CompararPacotesCasoDeUso,
    ConsultarAuditoriaCasoDeUso,
)
from safepatch.application.dtos import ParametrosComparacao
from safepatch.infrastructure.remoto.uri_ssh import eh_destino_ssh

try:
    from mcp.server.fastmcp import FastMCP
    TEM_MCP = True
except ImportError:
    FastMCP = None
    TEM_MCP = False

CaminhoPath = Union[str, Path]


def _validar_caminho_local(caminho: str, raiz_permitida: Optional[Path] = None) -> Path:
    """Valida que o caminho é local (sem SSH) e respeita a raiz permitida, se configurada."""
    texto = (caminho or "").strip()
    if not texto:
        raise ValueError("O caminho informado não pode ser vazio.")
    if eh_destino_ssh(texto):
        raise ValueError("Destinos remotos SSH não são permitidos nas ferramentas MCP locais.")

    resolvido = Path(texto).expanduser().resolve()
    if raiz_permitida is not None:
        raiz_res = raiz_permitida.expanduser().resolve()
        if resolvido != raiz_res and raiz_res not in resolvido.parents:
            raise ValueError(
                f"Acesso negado: o caminho '{resolvido}' está fora da raiz permitida '{raiz_res}'."
            )
    return resolvido


def executar_comparar_pacotes(
    caminho_base: str,
    caminho_alvo: str,
    filtros: Optional[List[str]] = None,
    ignorar: Optional[List[str]] = None,
    limite: int = 50,
    desativar_auditoria: bool = False,
    raiz_permitida: Optional[Path] = None,
) -> Dict[str, Any]:
    """Compara dois pacotes/diretórios/fontes locais retornando resumo estruturado para contexto de LLM."""
    base = _validar_caminho_local(caminho_base, raiz_permitida)
    alvo = _validar_caminho_local(caminho_alvo, raiz_permitida)
    limite_efetivo = max(1, int(limite))

    caso_de_uso = CompararPacotesCasoDeUso(desativar_auditoria=desativar_auditoria)
    parametros = ParametrosComparacao(
        caminho_base=base,
        caminho_alvo=alvo,
        padroes_filtro=list(filtros or []),
        padroes_ignorar=list(ignorar or []),
        incluir_diff=False,
        desativar_auditoria=desativar_auditoria,
    )
    relatorio = caso_de_uso.executar(parametros)

    modificados = [
        {
            "caminho": m.caminho,
            "tamanho_base": m.base.tamanho_bytes,
            "tamanho_alvo": m.alvo.tamanho_bytes,
            "delta_bytes": m.delta_bytes,
            "delta_formatado": m.delta_formatado,
            "comparando_fonte_com_bytecode": m.comparando_fonte_com_bytecode,
            "caminho_origem": m.alvo.caminho_origem,
        }
        for m in relatorio.modificados[:limite_efetivo]
    ]
    adicionados = [
        {"caminho": a.caminho, "tamanho_bytes": a.tamanho_bytes}
        for a in relatorio.adicionados[:limite_efetivo]
    ]
    removidos = [
        {"caminho": r.caminho, "tamanho_bytes": r.tamanho_bytes}
        for r in relatorio.removidos[:limite_efetivo]
    ]

    truncado = (
        len(relatorio.modificados) > limite_efetivo
        or len(relatorio.adicionados) > limite_efetivo
        or len(relatorio.removidos) > limite_efetivo
    )

    return {
        "pacote_base": relatorio.pacote_base,
        "pacote_alvo": relatorio.pacote_alvo,
        "tem_conflitos": relatorio.tem_conflitos,
        "totais": {
            "modificados": relatorio.total_modificados,
            "adicionados": relatorio.total_adicionados,
            "removidos": relatorio.total_removidos,
            "inalterados": relatorio.total_inalterados,
            "ignorados": relatorio.total_ignorados,
        },
        "limite_aplicado": limite_efetivo,
        "truncado": truncado,
        "modificados": modificados,
        "adicionados": adicionados,
        "removidos": removidos,
    }


def executar_obter_diff_arquivo(
    caminho_base: str,
    caminho_alvo: str,
    caminho_interno: str,
    desativar_auditoria: bool = False,
    raiz_permitida: Optional[Path] = None,
) -> Dict[str, Any]:
    """Gera o diff unificado (inclusive Java descompilado) para um arquivo específico."""
    base = _validar_caminho_local(caminho_base, raiz_permitida)
    alvo = _validar_caminho_local(caminho_alvo, raiz_permitida)

    caso_de_uso = CompararPacotesCasoDeUso(desativar_auditoria=desativar_auditoria)
    resultado = caso_de_uso.obter_diff_arquivo(
        caminho_base=base,
        caminho_alvo=alvo,
        caminho_interno=caminho_interno,
        desativar_auditoria=desativar_auditoria,
    )
    return {
        "caminho": resultado["caminho"],
        "status": resultado["status"],
        "diff": resultado["diff"],
    }


def executar_gerar_relatorio(
    caminho_base: str,
    caminho_alvo: str,
    formato: str = "html",
    caminho_saida: str = "",
    incluir_diff: bool = True,
    filtros: Optional[List[str]] = None,
    ignorar: Optional[List[str]] = None,
    desativar_auditoria: bool = False,
    raiz_permitida: Optional[Path] = None,
) -> Dict[str, Any]:
    """Gera relatório completo em arquivo (html, json ou markdown) validando caminhos locais."""
    fmt = (formato or "").strip().lower()
    if fmt not in ("html", "json", "markdown", "md"):
        raise ValueError("Formato inválido. Utilize 'html', 'json', 'markdown' ou 'md'.")

    if not (caminho_saida or "").strip() or str(caminho_saida).strip() == "-":
        raise ValueError("Informe um caminho_saida de arquivo local válido para gerar o relatório.")

    base = _validar_caminho_local(caminho_base, raiz_permitida)
    alvo = _validar_caminho_local(caminho_alvo, raiz_permitida)
    saida = _validar_caminho_local(caminho_saida, raiz_permitida)

    caso_de_uso = CompararPacotesCasoDeUso(desativar_auditoria=desativar_auditoria)
    parametros = ParametrosComparacao(
        caminho_base=base,
        caminho_alvo=alvo,
        padroes_filtro=list(filtros or []),
        padroes_ignorar=list(ignorar or []),
        incluir_diff=incluir_diff,
        caminho_json=saida if fmt == "json" else None,
        caminho_md=saida if fmt in ("markdown", "md") else None,
        caminho_html=saida if fmt == "html" else None,
        desativar_auditoria=desativar_auditoria,
    )
    relatorio = caso_de_uso.executar(parametros)

    return {
        "status": "sucesso",
        "formato": fmt,
        "caminho_saida": str(saida),
        "tem_conflitos": relatorio.tem_conflitos,
        "totais": {
            "modificados": relatorio.total_modificados,
            "adicionados": relatorio.total_adicionados,
            "removidos": relatorio.total_removidos,
            "inalterados": relatorio.total_inalterados,
            "ignorados": relatorio.total_ignorados,
        },
    }


def executar_consultar_auditoria(
    limite: int = 50,
    caminho_auditoria: Optional[str] = None,
    raiz_permitida: Optional[Path] = None,
) -> List[Dict[str, Any]]:
    """Consulta os registros recentes na trilha de auditoria JSONL."""
    caminho_validado: Optional[Path] = None
    if caminho_auditoria:
        caminho_validado = _validar_caminho_local(caminho_auditoria, raiz_permitida)

    caso_auditoria = ConsultarAuditoriaCasoDeUso(caminho_auditoria=caminho_validado)
    return caso_auditoria.executar(limite=max(1, int(limite)))


def criar_servidor_mcp(raiz_permitida: Optional[CaminhoPath] = None) -> Any:
    """Instancia e registra todas as tools no servidor FastMCP."""
    if not TEM_MCP or FastMCP is None:
        raise ImportError(
            "O extra opcional 'mcp' não está instalado. "
            "Instale com: pip install \"safepatch[mcp]\" (requer Python >=3.10)."
        )

    raiz_path = Path(raiz_permitida).expanduser().resolve() if raiz_permitida else None
    servidor = FastMCP("safepatch")

    @servidor.tool()
    def comparar_pacotes(
        caminho_base: str,
        caminho_alvo: str,
        filtros: Optional[List[str]] = None,
        ignorar: Optional[List[str]] = None,
        limite: int = 50,
        desativar_auditoria: bool = False,
    ) -> Dict[str, Any]:
        """Compara pacotes (.jar, .war, .zip), pastas compiladas ou código-fonte .java."""
        return executar_comparar_pacotes(
            caminho_base=caminho_base,
            caminho_alvo=caminho_alvo,
            filtros=filtros,
            ignorar=ignorar,
            limite=limite,
            desativar_auditoria=desativar_auditoria,
            raiz_permitida=raiz_path,
        )

    @servidor.tool()
    def obter_diff_arquivo(
        caminho_base: str,
        caminho_alvo: str,
        caminho_interno: str,
        desativar_auditoria: bool = False,
    ) -> Dict[str, Any]:
        """Obtém o diff detalhado (incluindo Java descompilado via CFR) de um arquivo específico."""
        return executar_obter_diff_arquivo(
            caminho_base=caminho_base,
            caminho_alvo=caminho_alvo,
            caminho_interno=caminho_interno,
            desativar_auditoria=desativar_auditoria,
            raiz_permitida=raiz_path,
        )

    @servidor.tool()
    def gerar_relatorio(
        caminho_base: str,
        caminho_alvo: str,
        formato: str = "html",
        caminho_saida: str = "",
        incluir_diff: bool = True,
        filtros: Optional[List[str]] = None,
        ignorar: Optional[List[str]] = None,
        desativar_auditoria: bool = False,
    ) -> Dict[str, Any]:
        """Gera relatório completo da comparação em arquivo (html, json ou markdown)."""
        return executar_gerar_relatorio(
            caminho_base=caminho_base,
            caminho_alvo=caminho_alvo,
            formato=formato,
            caminho_saida=caminho_saida,
            incluir_diff=incluir_diff,
            filtros=filtros,
            ignorar=ignorar,
            desativar_auditoria=desativar_auditoria,
            raiz_permitida=raiz_path,
        )

    @servidor.tool()
    def consultar_auditoria(
        limite: int = 50,
        caminho_auditoria: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Consulta o histórico recente de operações gravadas na auditoria do SafePatch."""
        return executar_consultar_auditoria(
            limite=limite,
            caminho_auditoria=caminho_auditoria,
            raiz_permitida=raiz_path,
        )

    return servidor


def executar_servidor_mcp(raiz: Optional[CaminhoPath] = None) -> int:
    """Inicia o servidor MCP em modo stdio ou informa sobre o extra opcional ausente."""
    if not TEM_MCP:
        sys.stderr.write(
            "Erro: O extra opcional 'mcp' não está instalado.\n"
            "Para usar o servidor MCP, instale com: pip install \"safepatch[mcp]\" (requer Python >=3.10).\n"
        )
        return 1

    raiz_efetiva = raiz or os.environ.get("SAFEPATCH_MCP_ROOT")
    servidor = criar_servidor_mcp(raiz_permitida=raiz_efetiva)
    servidor.run(transport="stdio")
    return 0


def main(argv: Optional[Sequence[str]] = None) -> None:
    """Ponto de entrada oficial para o comando safepatch-mcp."""
    parser = argparse.ArgumentParser(
        prog="safepatch-mcp",
        description="Servidor MCP (Model Context Protocol) do SafePatch sobre stdio.",
    )
    parser.add_argument(
        "--mcp-raiz",
        "--mcp-root",
        dest="mcp_raiz",
        help="Diretório raiz permitido para leitura e geração de relatórios via MCP.",
    )
    args = parser.parse_args(argv)
    sys.exit(executar_servidor_mcp(raiz=args.mcp_raiz))


if __name__ == "__main__":
    main()
