"""Servidor MCP (Model Context Protocol) opcional para integração do SafePatch com IDEs e agentes."""

import argparse
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

from safepatch.application.dtos import ParametrosComparacao
from safepatch.composicao import ContextoComposicao
from safepatch.infrastructure.diff.motor_diff import chamar_diferenciador_diff_modificado
from safepatch.infrastructure.remoto.uri_ssh import eh_destino_ssh
from safepatch.infrastructure.sistema_arquivos.seguranca_caminhos import caminho_dentro_da_raiz
from safepatch.shared.sanitizacao import sanitizar_url_http

try:
    from mcp.server.fastmcp import FastMCP
    TEM_MCP = True
except ImportError:
    FastMCP = None
    TEM_MCP = False

CaminhoPath = Union[str, Path]

MAX_CAMINHOS_MCP = 500
MAX_BYTES_DIFF_MCP = 4 * 1024 * 1024
MAX_BYTES_DIFF_RESPOSTA_MCP = 256 * 1024
_REGEX_DRIVE_WINDOWS = re.compile(r"^[A-Za-z]:")
_NOMES_RESERVADOS_WINDOWS = frozenset(
    {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}
)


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


def _validar_caminho_logico_mcp(
    caminho: str,
    *,
    rotulo: str = "caminho",
    raiz_permitida: Optional[Path] = None,
    dir_referencia: Optional[Path] = None,
) -> str:
    """Valida caminho relativo lógico (arquivo no pacote/repo) contra traversal e metacaracteres."""
    if not isinstance(caminho, str):
        raise ValueError(f"{rotulo} inválido: esperado texto.")
    texto = caminho.strip()
    if not texto:
        raise ValueError(f"{rotulo} informado não pode ser vazio.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in texto):
        raise ValueError(f"{rotulo} informado contém caractere de controle inválido.")
    if texto.startswith(("/", "\\")) or _REGEX_DRIVE_WINDOWS.match(texto) or ":" in texto:
        raise ValueError(f"{rotulo} deve ser relativo ao pacote/repositório: '{texto}'.")

    norm = texto.replace("\\", "/")
    if norm.startswith("-"):
        raise ValueError(f"{rotulo} inválido: prefixo '-' não permitido.")

    segmentos = [seg for seg in norm.split("/") if seg != ""]
    if not segmentos or any(seg in (".", "..") for seg in segmentos):
        raise ValueError(f"{rotulo} contém navegação de diretório inválida ('..' ou '.').")
    for seg in segmentos:
        base_seg = seg.split(".", 1)[0].upper()
        if base_seg in _NOMES_RESERVADOS_WINDOWS:
            raise ValueError(f"{rotulo} contém nome de dispositivo reservado: '{seg}'.")

    caminho_norm = "/".join(segmentos)
    if raiz_permitida is not None:
        raiz_res = raiz_permitida.expanduser().resolve()
        bases = [raiz_res]
        if dir_referencia is not None:
            bases.append(dir_referencia.expanduser().resolve())
        for base_dir in bases:
            cand = base_dir / caminho_norm
            if cand.exists() or cand.is_symlink():
                if cand.is_symlink() or not caminho_dentro_da_raiz(raiz_res, cand):
                    raise ValueError(f"{rotulo} aponta para fora da raiz permitida via symlink.")
    return caminho_norm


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
    incluir_inalterados: bool = False,
    incluir_diff: bool = False,
) -> Dict[str, Any]:
    """Compara dois pacotes/diretórios/fontes locais retornando resumo estruturado para contexto de LLM."""
    base = _validar_caminho_local(caminho_base, raiz_permitida)
    alvo = _validar_caminho_local(caminho_alvo, raiz_permitida)
    repo_git = _validar_caminho_local(caminho_repo_git, raiz_permitida) if caminho_repo_git else None
    url_repo_validada = _validar_url_repo_opcional(url_repo_git)
    limite_efetivo = max(1, int(limite))

    ctx_cmp = ContextoComposicao()
    caso_de_uso = ctx_cmp.criar_caso_comparar(desativar_auditoria=desativar_auditoria)
    parametros = ParametrosComparacao(
        caminho_base=base,
        caminho_alvo=alvo,
        padroes_filtro=list(filtros or []),
        padroes_ignorar=list(ignorar or []),
        incluir_diff=incluir_diff,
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

    bytes_diff_restantes = MAX_BYTES_DIFF_RESPOSTA_MCP
    diffs_truncados = False

    def _anexar_risco(item: Dict[str, Any], caminho_arq: str) -> None:
        if relatorio.risco is not None:
            achados_arq = relatorio.risco.achados_do_arquivo(caminho_arq)
            if achados_arq:
                item["risco"] = {
                    "nivel": relatorio.risco.maior_nivel_arquivo(caminho_arq),
                    "achados": [a.to_dict() for a in achados_arq],
                }

    def _serializar_modificado(m: Any) -> Dict[str, Any]:
        nonlocal bytes_diff_restantes, diffs_truncados
        item: Dict[str, Any] = {
            "caminho": m.caminho,
            "tamanho_base": m.base.tamanho_bytes,
            "tamanho_alvo": m.alvo.tamanho_bytes,
            "delta_bytes": m.delta_bytes,
            "delta_formatado": m.delta_formatado,
            "comparando_fonte_com_bytecode": m.comparando_fonte_com_bytecode,
            "caminho_origem": m.alvo.caminho_origem,
        }
        if incluir_diff:
            diff_linhas = relatorio.diffs_precomputados.get(m.caminho)
            if diff_linhas is None and bytes_diff_restantes > 0:
                diff_linhas = chamar_diferenciador_diff_modificado(
                    ctx_cmp.motor_diff,
                    base,
                    alvo,
                    m.caminho,
                    caminho_interno_base=m.base.caminho if m.base.caminho != m.caminho else None,
                    caminho_interno_alvo=m.alvo.caminho if m.alvo.caminho != m.caminho else None,
                    caminho_origem_base=m.base.caminho_origem,
                    caminho_origem_alvo=m.alvo.caminho_origem,
                )
            texto_diff = "".join(diff_linhas or ())
            tam_diff = len(texto_diff.encode("utf-8", errors="replace"))
            if tam_diff <= bytes_diff_restantes:
                item["diff"] = texto_diff
                bytes_diff_restantes -= tam_diff
            else:
                diffs_truncados = True
        commits_arq = relatorio.commits_por_arquivo.get(m.caminho)
        if commits_arq:
            item["commits"] = [c.to_dict() for c in commits_arq]
        _anexar_risco(item, m.caminho)
        return item

    def _serializar_adicionado(a: Any) -> Dict[str, Any]:
        item: Dict[str, Any] = {
            "caminho": a.caminho,
            "tamanho_bytes": a.tamanho_bytes,
            "caminho_origem": a.caminho_origem,
        }
        commits_arq = relatorio.commits_por_arquivo.get(a.caminho)
        if commits_arq:
            item["commits"] = [c.to_dict() for c in commits_arq]
        _anexar_risco(item, a.caminho)
        return item

    def _serializar_removido(r: Any) -> Dict[str, Any]:
        item: Dict[str, Any] = {
            "caminho": r.caminho,
            "tamanho_bytes": r.tamanho_bytes,
            "caminho_origem": r.caminho_origem,
        }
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
        or (incluir_inalterados and len(relatorio.inalterados) > limite_efetivo)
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
    if incluir_inalterados:
        resposta_comp["inalterados"] = [
            {"caminho": i.caminho, "caminho_origem": i.caminho_origem}
            for i in relatorio.inalterados[:limite_efetivo]
        ]
    if diffs_truncados:
        resposta_comp["diffs_truncados"] = True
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
    caminho_interno_val = _validar_caminho_logico_mcp(
        caminho_interno, rotulo="caminho_interno", raiz_permitida=raiz_permitida
    )
    url_repo_validada = _validar_url_repo_opcional(url_repo_git)

    ctx = ContextoComposicao()
    caso_de_uso = ctx.criar_caso_comparar(desativar_auditoria=desativar_auditoria)
    resultado = caso_de_uso.obter_diff_arquivo(
        caminho_base=base,
        caminho_alvo=alvo,
        caminho_interno=caminho_interno_val,
        desativar_auditoria=desativar_auditoria,
    )
    resposta: Dict[str, Any] = {
        "caminho": resultado["caminho"],
        "status": resultado["status"],
        "diff": resultado["diff"],
        "caminho_origem": resultado.get("caminho_origem"),
    }
    if incluir_commits and resultado.get("status") != "nao_encontrado":
        diff_txt = resultado.get("diff") or ""
        origem_efetiva = (
            resultado.get("caminho_origem")
            or resultado.get("caminho_origem_alvo")
            or resultado.get("caminho_origem_base")
        )
        mapa_origens: Optional[Dict[str, str]] = None
        if isinstance(origem_efetiva, str) and origem_efetiva.strip():
            try:
                origem_val = _validar_caminho_logico_mcp(
                    origem_efetiva,
                    rotulo="caminho_origem",
                    raiz_permitida=raiz_permitida,
                    dir_referencia=repo_git,
                )
                mapa_origens = {str(resultado["caminho"]): origem_val}
            except ValueError:
                mapa_origens = None

        caso_git = ctx.criar_caso_rastrear_commits()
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
            mapa_origens=mapa_origens,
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

    ctx_cmp = ContextoComposicao()
    caso_de_uso = ctx_cmp.criar_caso_comparar(desativar_auditoria=desativar_auditoria)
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

    caso_auditoria = ContextoComposicao().criar_caso_auditoria(caminho_auditoria=caminho_validado)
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
    mapa_origens: Optional[Dict[str, str]] = None,
    caminhos_referencia: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Correlaciona caminhos com commits Git, atribuindo autores do diff via git blame quando disponível."""
    if not isinstance(caminhos, list) or len(caminhos) > MAX_CAMINHOS_MCP:
        raise ValueError(f"caminhos deve conter no máximo {MAX_CAMINHOS_MCP} itens.")

    repo_validado = _validar_caminho_local(caminho_repo_git, raiz_permitida) if caminho_repo_git else None
    base_validada = _validar_caminho_local(caminho_base, raiz_permitida) if caminho_base else None
    alvo_validado = _validar_caminho_local(caminho_alvo, raiz_permitida) if caminho_alvo else None
    url_repo_validada = _validar_url_repo_opcional(url_repo_git)

    caminhos_validados = [
        _validar_caminho_logico_mcp(
            c, rotulo="caminhos[]", raiz_permitida=raiz_permitida, dir_referencia=repo_validado
        )
        for c in caminhos
    ]

    refs_validadas: Tuple[Path, ...] = ()
    if caminhos_referencia is not None:
        if len(caminhos_referencia) > MAX_CAMINHOS_MCP:
            raise ValueError(f"caminhos_referencia deve conter no máximo {MAX_CAMINHOS_MCP} itens.")
        refs_validadas = tuple(
            _validar_caminho_local(ref, raiz_permitida, permitir_symlink=False)
            for ref in caminhos_referencia
        )

    origens_validadas: Optional[Dict[str, str]] = None
    if mapa_origens is not None:
        if len(mapa_origens) > MAX_CAMINHOS_MCP:
            raise ValueError(f"mapa_origens deve conter no máximo {MAX_CAMINHOS_MCP} itens.")
        origens_validadas = {
            _validar_caminho_logico_mcp(k, rotulo="mapa_origens.chave", raiz_permitida=raiz_permitida):
            _validar_caminho_logico_mcp(
                v, rotulo="mapa_origens.valor", raiz_permitida=raiz_permitida, dir_referencia=repo_validado
            )
            for k, v in mapa_origens.items()
        }

    diffs_linhas: Optional[Dict[str, Sequence[str]]] = None
    if diffs_por_arquivo is not None:
        if len(diffs_por_arquivo) > MAX_CAMINHOS_MCP:
            raise ValueError(f"diffs_por_arquivo deve conter no máximo {MAX_CAMINHOS_MCP} itens.")
        total_bytes_diff = 0
        diffs_linhas = {}
        for arq, texto in diffs_por_arquivo.items():
            arq_val = _validar_caminho_logico_mcp(
                arq, rotulo="diffs_por_arquivo.chave", raiz_permitida=raiz_permitida, dir_referencia=repo_validado
            )
            if not isinstance(texto, str):
                raise ValueError("Conteúdo de diffs_por_arquivo deve ser texto.")
            total_bytes_diff += len(texto.encode("utf-8", errors="replace"))
            if total_bytes_diff > MAX_BYTES_DIFF_MCP:
                raise ValueError(
                    f"Tamanho total de diffs_por_arquivo excede o limite de {MAX_BYTES_DIFF_MCP} bytes."
                )
            diffs_linhas[arq_val] = texto.splitlines(keepends=True)

    caso_git = ContextoComposicao().criar_caso_rastrear_commits()
    rastreabilidade_map: Dict[str, Any] = {}
    commits_map = caso_git.executar(
        caminhos=caminhos_validados,
        caminho_repo_git=repo_validado,
        caminhos_referencia=refs_validadas,
        limite_commits=max(1, int(limite_commits)),
        caminho_base=base_validada,
        caminho_alvo=alvo_validado,
        diffs_por_arquivo=diffs_linhas,
        rastreabilidade_saida=rastreabilidade_map if incluir_rastreabilidade_linhas else None,
        url_repo=url_repo_validada,
        incluir_linhas=incluir_rastreabilidade_linhas,
        raiz_confinada=raiz_permitida,
        mapa_origens=origens_validadas,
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
            "Instale com: pip install \"safepatch[mcp]\" (requer Python >=3.11)."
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
        incluir_inalterados: bool = False,
        incluir_diff: bool = False,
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
            incluir_inalterados=incluir_inalterados,
            incluir_diff=incluir_diff,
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
        mapa_origens: Optional[Dict[str, str]] = None,
        caminhos_referencia: Optional[List[str]] = None,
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
            mapa_origens=mapa_origens,
            caminhos_referencia=caminhos_referencia,
        )

    return servidor


def executar_servidor_mcp(raiz: Optional[CaminhoPath] = None) -> int:
    """Inicia o servidor MCP em modo stdio ou informa sobre o extra opcional ausente."""
    if not TEM_MCP:
        sys.stderr.write(
            "Erro: O extra opcional 'mcp' não está instalado.\n"
            "Para usar o servidor MCP, instale com: pip install \"safepatch[mcp]\" (requer Python >=3.11).\n"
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
