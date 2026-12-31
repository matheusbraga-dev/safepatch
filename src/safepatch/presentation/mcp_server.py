"""Servidor MCP (Model Context Protocol) opcional para integração do SafePatch com IDEs e agentes."""

import argparse
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Union

from safepatch.application.casos_de_uso import (
    CompararPacotesCasoDeUso,
    ConsultarAuditoriaCasoDeUso,
    RastrearCommitsCasoDeUso,
)
from safepatch.application.dtos import ParametrosComparacao
from safepatch.infrastructure.remoto.uri_ssh import eh_destino_ssh
from safepatch.shared.sanitizacao import sanitizar_url_http

try:
    from mcp.server.fastmcp import FastMCP
    TEM_MCP = True
except ImportError:
    FastMCP = None
    TEM_MCP = False

CaminhoPath = Union[str, Path]


def _validar_caminho_local(
    caminho: str,
    raiz_permitida: Optional[Path] = None,
    permitir_symlink: bool = True,
) -> Path:
    """Valida que o caminho é local (sem SSH) e respeita a raiz permitida, se configurada."""
    texto = (caminho or "").strip()
    if not texto:
        raise ValueError("O caminho informado não pode ser vazio.")
    if "\x00" in texto:
        raise ValueError("O caminho informado contém caractere nulo inválido.")
    if eh_destino_ssh(texto):
        raise ValueError("Destinos remotos SSH não são permitidos nas ferramentas MCP locais.")

    p_entrada = Path(texto).expanduser()
    if raiz_permitida is not None:
        raiz_res = raiz_permitida.expanduser().resolve()
        candidato = p_entrada if p_entrada.is_absolute() else (raiz_res / p_entrada)
        resolvido = candidato.resolve()
        if resolvido != raiz_res and raiz_res not in resolvido.parents:
            raise ValueError(
                f"Acesso negado: o caminho '{resolvido}' está fora da raiz permitida '{raiz_res}'."
            )
    else:
        candidato = p_entrada
        resolvido = candidato.resolve()

    if not permitir_symlink and candidato.is_symlink():
        raise ValueError("O destino informado não pode ser um link simbólico.")
    return resolvido


def _validar_url_repo_opcional(url_repo_git: Optional[str]) -> Optional[str]:
    """Valida URL web opcional do repositório (apenas http/https sem credenciais)."""
    if url_repo_git is None or not str(url_repo_git).strip():
        return None
    sanitizada = sanitizar_url_http(url_repo_git)
    if not sanitizada:
        raise ValueError("URL de repositório inválida. Utilize http:// ou https:// sem credenciais embutidas.")
    return sanitizada


def executar_comparar_pacotes(
    caminho_base: str,
    caminho_alvo: str,
    filtros: Optional[List[str]] = None,
    ignorar: Optional[List[str]] = None,
    limite: int = 50,
    desativar_auditoria: bool = False,
    incluir_commits: bool = False,
    limite_commits: int = 5,
    caminho_repo_git: Optional[str] = None,
    desativar_commits_por_linha: bool = False,
    url_repo_git: Optional[str] = None,
    analisar_risco: bool = False,
    desativar_risco: bool = False,
    raiz_permitida: Optional[Path] = None,
) -> Dict[str, Any]:
    """Compara dois pacotes/diretórios/fontes locais retornando resumo estruturado para contexto de LLM."""
    base = _validar_caminho_local(caminho_base, raiz_permitida)
    alvo = _validar_caminho_local(caminho_alvo, raiz_permitida)
    repo_git = _validar_caminho_local(caminho_repo_git, raiz_permitida) if caminho_repo_git else None
    url_repo_validada = _validar_url_repo_opcional(url_repo_git)
    limite_efetivo = max(1, int(limite))

    caso_de_uso = CompararPacotesCasoDeUso(desativar_auditoria=desativar_auditoria)
    parametros = ParametrosComparacao(
        caminho_base=base,
        caminho_alvo=alvo,
        padroes_filtro=list(filtros or []),
        padroes_ignorar=list(ignorar or []),
        incluir_diff=False,
        desativar_auditoria=desativar_auditoria,
        incluir_commits=incluir_commits,
        limite_commits=max(1, int(limite_commits)),
        caminho_repo_git=repo_git,
        desativar_commits_por_linha=desativar_commits_por_linha,
        url_repo_git=url_repo_validada,
        analisar_risco=analisar_risco,
        desativar_risco=desativar_risco,
        raiz_local_confinada=raiz_permitida,
    )
    relatorio = caso_de_uso.executar(parametros)

    def _anexar_risco(item: Dict[str, Any], caminho_arq: str) -> None:
        if relatorio.risco is not None:
            achados_arq = relatorio.risco.achados_do_arquivo(caminho_arq)
            if achados_arq:
                item["risco"] = {
                    "nivel": relatorio.risco.maior_nivel_arquivo(caminho_arq),
                    "achados": [a.to_dict() for a in achados_arq],
                }

    def _serializar_modificado(m: Any) -> Dict[str, Any]:
        item: Dict[str, Any] = {
            "caminho": m.caminho,
            "tamanho_base": m.base.tamanho_bytes,
            "tamanho_alvo": m.alvo.tamanho_bytes,
            "delta_bytes": m.delta_bytes,
            "delta_formatado": m.delta_formatado,
            "comparando_fonte_com_bytecode": m.comparando_fonte_com_bytecode,
            "caminho_origem": m.alvo.caminho_origem,
        }
        commits_arq = relatorio.commits_por_arquivo.get(m.caminho)
        if commits_arq:
            item["commits"] = [c.to_dict() for c in commits_arq]
        _anexar_risco(item, m.caminho)
        return item

    def _serializar_adicionado(a: Any) -> Dict[str, Any]:
        item: Dict[str, Any] = {"caminho": a.caminho, "tamanho_bytes": a.tamanho_bytes}
        commits_arq = relatorio.commits_por_arquivo.get(a.caminho)
        if commits_arq:
            item["commits"] = [c.to_dict() for c in commits_arq]
        _anexar_risco(item, a.caminho)
        return item

    def _serializar_removido(r: Any) -> Dict[str, Any]:
        item: Dict[str, Any] = {"caminho": r.caminho, "tamanho_bytes": r.tamanho_bytes}
        commits_arq = relatorio.commits_por_arquivo.get(r.caminho)
        if commits_arq:
            item["commits"] = [c.to_dict() for c in commits_arq]
        _anexar_risco(item, r.caminho)
        return item

    modificados = [_serializar_modificado(m) for m in relatorio.modificados[:limite_efetivo]]
    adicionados = [_serializar_adicionado(a) for a in relatorio.adicionados[:limite_efetivo]]
    removidos = [_serializar_removido(r) for r in relatorio.removidos[:limite_efetivo]]

    truncado = (
        len(relatorio.modificados) > limite_efetivo
        or len(relatorio.adicionados) > limite_efetivo
        or len(relatorio.removidos) > limite_efetivo
    )

    resposta_comp: Dict[str, Any] = {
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
    if relatorio.risco is not None:
        resposta_comp["risco"] = relatorio.risco.to_dict()
    return resposta_comp


def executar_obter_diff_arquivo(
    caminho_base: str,
    caminho_alvo: str,
    caminho_interno: str,
    desativar_auditoria: bool = False,
    incluir_commits: bool = False,
    limite_commits: int = 5,
    caminho_repo_git: Optional[str] = None,
    incluir_rastreabilidade_linhas: bool = True,
    url_repo_git: Optional[str] = None,
    raiz_permitida: Optional[Path] = None,
) -> Dict[str, Any]:
    """Gera o diff unificado (inclusive Java descompilado) e opcionalmente commits e rastreabilidade por linha."""
    base = _validar_caminho_local(caminho_base, raiz_permitida)
    alvo = _validar_caminho_local(caminho_alvo, raiz_permitida)
    repo_git = _validar_caminho_local(caminho_repo_git, raiz_permitida) if caminho_repo_git else None
    url_repo_validada = _validar_url_repo_opcional(url_repo_git)

    caso_de_uso = CompararPacotesCasoDeUso(desativar_auditoria=desativar_auditoria)
    resultado = caso_de_uso.obter_diff_arquivo(
        caminho_base=base,
        caminho_alvo=alvo,
        caminho_interno=caminho_interno,
        desativar_auditoria=desativar_auditoria,
    )
    resposta: Dict[str, Any] = {
        "caminho": resultado["caminho"],
        "status": resultado["status"],
        "diff": resultado["diff"],
    }
    if incluir_commits and resultado.get("status") != "nao_encontrado":
        diff_txt = resultado.get("diff") or ""
        caso_git = RastrearCommitsCasoDeUso()
        rastreabilidade_map: Dict[str, Any] = {}
        commits_map = caso_git.executar(
            caminhos=[resultado["caminho"]],
            caminho_repo_git=repo_git,
            caminhos_referencia=(alvo, base),
            limite_commits=max(1, int(limite_commits)),
            diffs_por_arquivo={resultado["caminho"]: diff_txt.splitlines(keepends=True)} if diff_txt else None,
            rastreabilidade_saida=rastreabilidade_map if incluir_rastreabilidade_linhas else None,
            url_repo=url_repo_validada,
            incluir_linhas=incluir_rastreabilidade_linhas,
            raiz_confinada=raiz_permitida,
        )
        resposta["commits"] = [
            c.to_dict() for c in commits_map.get(resultado["caminho"], [])
        ]
        if incluir_rastreabilidade_linhas and resultado["caminho"] in rastreabilidade_map:
            resposta["rastreabilidade"] = rastreabilidade_map[resultado["caminho"]].to_dict()
    return resposta


def executar_gerar_relatorio(
    caminho_base: str,
    caminho_alvo: str,
    formato: str = "html",
    caminho_saida: str = "",
    incluir_diff: bool = True,
    filtros: Optional[List[str]] = None,
    ignorar: Optional[List[str]] = None,
    desativar_auditoria: bool = False,
    incluir_commits: bool = False,
    limite_commits: int = 5,
    caminho_repo_git: Optional[str] = None,
    commits_por_linha: bool = False,
    desativar_commits_por_linha: bool = False,
    url_repo_git: Optional[str] = None,
    analisar_risco: bool = False,
    desativar_risco: bool = False,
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
    saida = _validar_caminho_local(caminho_saida, raiz_permitida, permitir_symlink=False)
    extensoes_validas = {
        "html": (".html", ".htm"),
        "json": (".json",),
        "markdown": (".md", ".markdown"),
        "md": (".md", ".markdown"),
    }[fmt]
    if saida.suffix.lower() not in extensoes_validas:
        raise ValueError(
            f"Extensão de arquivo incompatível com o formato '{fmt}'. "
            f"Use {', '.join(extensoes_validas)}."
        )
    repo_git = _validar_caminho_local(caminho_repo_git, raiz_permitida) if caminho_repo_git else None
    url_repo_validada = _validar_url_repo_opcional(url_repo_git)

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
        incluir_commits=incluir_commits,
        limite_commits=max(1, int(limite_commits)),
        caminho_repo_git=repo_git,
        commits_por_linha=commits_por_linha,
        desativar_commits_por_linha=desativar_commits_por_linha,
        url_repo_git=url_repo_validada,
        analisar_risco=analisar_risco,
        desativar_risco=desativar_risco,
        raiz_local_confinada=raiz_permitida,
    )
    relatorio = caso_de_uso.executar(parametros)

    resp_rel: Dict[str, Any] = {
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
    if relatorio.risco is not None:
        resp_rel["risco_geral"] = relatorio.risco.nivel_geral
        resp_rel["totais_risco"] = dict(relatorio.risco.totais_por_nivel)
    return resp_rel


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


def executar_rastrear_commits(
    caminhos: List[str],
    caminho_repo_git: Optional[str] = None,
    limite_commits: int = 5,
    caminho_base: Optional[str] = None,
    caminho_alvo: Optional[str] = None,
    diffs_por_arquivo: Optional[Dict[str, str]] = None,
    incluir_rastreabilidade_linhas: bool = False,
    url_repo_git: Optional[str] = None,
    raiz_permitida: Optional[Path] = None,
) -> Dict[str, Any]:
    """Correlaciona caminhos com commits Git, atribuindo autores do diff via git blame quando disponível."""
    repo_validado = _validar_caminho_local(caminho_repo_git, raiz_permitida) if caminho_repo_git else None
    base_validada = _validar_caminho_local(caminho_base, raiz_permitida) if caminho_base else None
    alvo_validado = _validar_caminho_local(caminho_alvo, raiz_permitida) if caminho_alvo else None
    url_repo_validada = _validar_url_repo_opcional(url_repo_git)

    diffs_linhas: Optional[Dict[str, Sequence[str]]] = (
        {arq: texto.splitlines(keepends=True) for arq, texto in diffs_por_arquivo.items()}
        if diffs_por_arquivo
        else None
    )

    caso_git = RastrearCommitsCasoDeUso()
    rastreabilidade_map: Dict[str, Any] = {}
    commits_map = caso_git.executar(
        caminhos=caminhos,
        caminho_repo_git=repo_validado,
        limite_commits=max(1, int(limite_commits)),
        caminho_base=base_validada,
        caminho_alvo=alvo_validado,
        diffs_por_arquivo=diffs_linhas,
        rastreabilidade_saida=rastreabilidade_map if incluir_rastreabilidade_linhas else None,
        url_repo=url_repo_validada,
        incluir_linhas=incluir_rastreabilidade_linhas,
        raiz_confinada=raiz_permitida,
    )
    resposta: Dict[str, Any] = {
        "limite_commits": max(1, int(limite_commits)),
        "commits_por_arquivo": {
            arq: [c.to_dict() for c in lista]
            for arq, lista in commits_map.items()
        },
    }
    if incluir_rastreabilidade_linhas and rastreabilidade_map:
        resposta["rastreabilidade_por_arquivo"] = {
            arq: rastr.to_dict() for arq, rastr in rastreabilidade_map.items()
        }
    return resposta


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
        incluir_commits: bool = False,
        limite_commits: int = 5,
        caminho_repo_git: Optional[str] = None,
        desativar_commits_por_linha: bool = False,
        url_repo_git: Optional[str] = None,
        analisar_risco: bool = False,
        desativar_risco: bool = False,
    ) -> Dict[str, Any]:
        """Compara pacotes (.jar, .war, .zip), pastas compiladas ou código-fonte .java."""
        return executar_comparar_pacotes(
            caminho_base=caminho_base,
            caminho_alvo=caminho_alvo,
            filtros=filtros,
            ignorar=ignorar,
            limite=limite,
            desativar_auditoria=desativar_auditoria,
            incluir_commits=incluir_commits,
            limite_commits=limite_commits,
            caminho_repo_git=caminho_repo_git,
            desativar_commits_por_linha=desativar_commits_por_linha,
            url_repo_git=url_repo_git,
            analisar_risco=analisar_risco,
            desativar_risco=desativar_risco,
            raiz_permitida=raiz_path,
        )

    @servidor.tool()
    def obter_diff_arquivo(
        caminho_base: str,
        caminho_alvo: str,
        caminho_interno: str,
        desativar_auditoria: bool = False,
        incluir_commits: bool = False,
        limite_commits: int = 5,
        caminho_repo_git: Optional[str] = None,
        incluir_rastreabilidade_linhas: bool = True,
        url_repo_git: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Obtém o diff detalhado (incluindo Java descompilado via CFR) e commits do trecho."""
        return executar_obter_diff_arquivo(
            caminho_base=caminho_base,
            caminho_alvo=caminho_alvo,
            caminho_interno=caminho_interno,
            desativar_auditoria=desativar_auditoria,
            incluir_commits=incluir_commits,
            limite_commits=limite_commits,
            caminho_repo_git=caminho_repo_git,
            incluir_rastreabilidade_linhas=incluir_rastreabilidade_linhas,
            url_repo_git=url_repo_git,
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
        incluir_commits: bool = False,
        limite_commits: int = 5,
        caminho_repo_git: Optional[str] = None,
        commits_por_linha: bool = False,
        desativar_commits_por_linha: bool = False,
        url_repo_git: Optional[str] = None,
        analisar_risco: bool = False,
        desativar_risco: bool = False,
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
            incluir_commits=incluir_commits,
            limite_commits=limite_commits,
            caminho_repo_git=caminho_repo_git,
            commits_por_linha=commits_por_linha,
            desativar_commits_por_linha=desativar_commits_por_linha,
            url_repo_git=url_repo_git,
            analisar_risco=analisar_risco,
            desativar_risco=desativar_risco,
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

    @servidor.tool()
    def rastrear_commits(
        caminhos: List[str],
        caminho_repo_git: Optional[str] = None,
        limite_commits: int = 5,
        caminho_base: Optional[str] = None,
        caminho_alvo: Optional[str] = None,
        diffs_por_arquivo: Optional[Dict[str, str]] = None,
        incluir_rastreabilidade_linhas: bool = False,
        url_repo_git: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Rastreia commits Git e identifica via git blame os autores exatos das linhas do diff."""
        return executar_rastrear_commits(
            caminhos=caminhos,
            caminho_repo_git=caminho_repo_git,
            limite_commits=limite_commits,
            caminho_base=caminho_base,
            caminho_alvo=caminho_alvo,
            diffs_por_arquivo=diffs_por_arquivo,
            incluir_rastreabilidade_linhas=incluir_rastreabilidade_linhas,
            url_repo_git=url_repo_git,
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
