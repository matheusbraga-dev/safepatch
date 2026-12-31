"""Gerenciamento de sessões de comparação, cache de diffs e tarefas assíncronas da Web UI."""

from collections import OrderedDict
from dataclasses import dataclass, field
import queue
import secrets
import threading
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple

from safepatch.application._provedores_padrao import criar_motor_diff_padrao
from safepatch.application.casos_exportacao import ExportarRelatorioCasoDeUso
from safepatch.domain.excecoes import ArquivoNaoEncontradoError, PacoteInvalidoError
from safepatch.domain.modelos import RelatorioComparacao
from safepatch.domain.protocolos import ProtocoloDiferenciador
from safepatch.infrastructure.diff.motor_diff import (
    chamar_diferenciador_diff_adicionado,
    chamar_diferenciador_diff_modificado,
    chamar_diferenciador_diff_removido,
)
from safepatch.shared.sanitizacao import mascarar_uri_ssh, sanitizar_url_http


def _sanitizar_caminho_origem(valor: Optional[str]) -> Optional[str]:
    """Remove caracteres de controle de caminho_origem mantendo separador POSIX."""
    if not valor:
        return None
    limpo = "".join(ch for ch in str(valor) if ord(ch) >= 32 and ord(ch) != 127).strip()
    return limpo or None


def _sanitizar_commit_dict(dados: Dict[str, Any]) -> Dict[str, Any]:
    """Reaplica sanitização de URLs HTTP/HTTPS em metadados de commit para a UI."""
    copia = dict(dados)
    if copia.get("url_commit"):
        copia["url_commit"] = sanitizar_url_http(str(copia["url_commit"])) or None
    if copia.get("url_mr"):
        copia["url_mr"] = sanitizar_url_http(str(copia["url_mr"])) or None
    return copia


def _sanitizar_rastreabilidade_dict(dados: Dict[str, Any]) -> Dict[str, Any]:
    """Reaplica sanitização de URLs externas no dicionário de rastreabilidade por linha."""
    copia = dict(dados)
    commits_map = copia.get("commits")
    if isinstance(commits_map, dict):
        copia["commits"] = {
            k: _sanitizar_commit_dict(v) if isinstance(v, dict) else v
            for k, v in commits_map.items()
        }
    return copia


@dataclass
class SessaoComparacao:
    """Mantém estado e arquivos temporários resolvidos de uma comparação ativa na UI."""

    session_id: str
    relatorio: RelatorioComparacao
    caminho_base_resolvido: Path
    caminho_alvo_resolvido: Path
    rotulo_base: str
    rotulo_alvo: str
    incluir_rastreabilidade_linhas: bool = True
    resolvedor: Optional[Any] = None
    diffs_cache: "OrderedDict[str, Dict[str, Any]]" = field(default_factory=OrderedDict)
    lock: threading.Lock = field(default_factory=threading.Lock)
    limpa: bool = False

    def limpar(self) -> None:
        """Remove diretórios temporários associados à sessão (ex.: downloads SSH)."""
        with self.lock:
            self.limpa = True
            if self.resolvedor is not None:
                self.resolvedor.limpar()
                self.resolvedor = None


class GerenciadorSessoesUI:
    """Armazena sessões recentes com política LRU e limpeza automática de temporários."""

    def __init__(
        self,
        max_sessoes: int = 5,
        diferenciador: Optional[ProtocoloDiferenciador] = None,
        caso_exportacao: Optional[ExportarRelatorioCasoDeUso] = None,
    ):
        self.max_sessoes = max(1, max_sessoes)
        self._sessoes: "OrderedDict[str, SessaoComparacao]" = OrderedDict()
        self._resolvedores_em_voo: set[Any] = set()
        self._encerrado = False
        self._lock = threading.Lock()
        self._motor_diff: Any = diferenciador or criar_motor_diff_padrao()
        self._caso_exportacao = caso_exportacao

    def registrar_resolvedor_em_voo(self, resolvedor: Any) -> bool:
        """Registra resolvedor enquanto uma tarefa SSH está em execução (retorna False se já encerrado)."""
        with self._lock:
            if self._encerrado:
                return False
            self._resolvedores_em_voo.add(resolvedor)
            return True

    def desregistrar_resolvedor_em_voo(self, resolvedor: Any) -> None:
        with self._lock:
            self._resolvedores_em_voo.discard(resolvedor)

    def registrar(self, sessao: SessaoComparacao) -> None:
        """Registra nova sessão e descarta a mais antiga caso exceda o limite."""
        evictadas: List[SessaoComparacao] = []
        rejeitada = False
        with self._lock:
            if self._encerrado:
                rejeitada = True
            else:
                self._sessoes[sessao.session_id] = sessao
                self._sessoes.move_to_end(sessao.session_id)
                while len(self._sessoes) > self.max_sessoes:
                    _, antiga = self._sessoes.popitem(last=False)
                    evictadas.append(antiga)
        if rejeitada:
            sessao.limpar()
            return
        for antiga in evictadas:
            antiga.limpar()

    def obter(self, session_id: str) -> Optional[SessaoComparacao]:
        """Recupera sessão ativa pelo identificador."""
        with self._lock:
            if self._encerrado:
                return None
            sessao = self._sessoes.get(session_id)
            if sessao is not None and not sessao.limpa:
                self._sessoes.move_to_end(session_id)
                return sessao
            return None

    def limpar_tudo(self) -> None:
        """Descarta todas as sessões ativas, resolvedores em voo e seus arquivos temporários."""
        with self._lock:
            self._encerrado = True
            sessoes = list(self._sessoes.values())
            self._sessoes.clear()
            em_voo = list(self._resolvedores_em_voo)
            self._resolvedores_em_voo.clear()
        for sessao in sessoes:
            sessao.limpar()
        for resolvedor in em_voo:
            try:
                resolvedor.limpar()
            except Exception:
                pass

    def serializar_resumo(self, sessao: SessaoComparacao) -> Dict[str, Any]:
        """Serializa o relatório da sessão em JSON estruturado (sem gerar diffs upfront)."""
        rel = sessao.relatorio

        def _anexar_extras(item: Dict[str, Any], caminho: str) -> Dict[str, Any]:
            commits_arq = rel.commits_por_arquivo.get(caminho)
            if commits_arq:
                item["commits"] = [_sanitizar_commit_dict(c.to_dict()) for c in commits_arq]
            if rel.risco is not None:
                achados_arq = rel.risco.achados_do_arquivo(caminho)
                if achados_arq:
                    item["risco"] = {
                        "nivel": rel.risco.maior_nivel_arquivo(caminho),
                        "achados": [a.to_dict() for a in achados_arq],
                    }
            return item

        modificados = []
        for m in rel.modificados:
            item: Dict[str, Any] = {
                "caminho": m.caminho,
                "status": "modificado",
                "base": {
                    "tamanho_bytes": m.base.tamanho_bytes,
                    "tamanho_formatado": m.base.tamanho_formatado,
                    "hash_sha256": m.base.hash_sha256,
                },
                "alvo": {
                    "tamanho_bytes": m.alvo.tamanho_bytes,
                    "tamanho_formatado": m.alvo.tamanho_formatado,
                    "hash_sha256": m.alvo.hash_sha256,
                    "caminho_origem": _sanitizar_caminho_origem(m.alvo.caminho_origem),
                },
                "delta_bytes": m.delta_bytes,
                "delta_formatado": m.delta_formatado,
                "comparando_fonte_com_bytecode": m.comparando_fonte_com_bytecode,
            }
            modificados.append(_anexar_extras(item, m.caminho))

        adicionados = [
            _anexar_extras(
                {
                    "caminho": a.caminho,
                    "status": "adicionado",
                    "tamanho_bytes": a.tamanho_bytes,
                    "tamanho_formatado": a.tamanho_formatado,
                    "hash_sha256": a.hash_sha256,
                    "caminho_origem": _sanitizar_caminho_origem(a.caminho_origem),
                },
                a.caminho,
            )
            for a in rel.adicionados
        ]

        removidos = [
            _anexar_extras(
                {
                    "caminho": r.caminho,
                    "status": "removido",
                    "tamanho_bytes": r.tamanho_bytes,
                    "tamanho_formatado": r.tamanho_formatado,
                    "hash_sha256": r.hash_sha256,
                    "caminho_origem": _sanitizar_caminho_origem(r.caminho_origem),
                },
                r.caminho,
            )
            for r in rel.removidos
        ]

        return {
            "session_id": sessao.session_id,
            "metadados": {
                "pacote_base": mascarar_uri_ssh(sessao.rotulo_base),
                "pacote_alvo": mascarar_uri_ssh(sessao.rotulo_alvo),
            },
            "totais": {
                "adicionados": rel.total_adicionados,
                "removidos": rel.total_removidos,
                "modificados": rel.total_modificados,
                "inalterados": rel.total_inalterados,
                "ignorados": rel.total_ignorados,
            },
            "modificados": modificados,
            "adicionados": adicionados,
            "removidos": removidos,
            "inalterados": [a.caminho for a in rel.inalterados],
            "ignorados": list(rel.ignorados),
            "risco": rel.risco.to_dict() if rel.risco is not None else None,
        }

    def obter_diff(self, session_id: str, caminho_interno: str) -> Dict[str, Any]:
        """Calcula (com cache na sessão) o diff, rastreabilidade e risco de um arquivo."""
        sessao = self.obter(session_id)
        if sessao is None:
            raise ArquivoNaoEncontradoError(f"Sessão '{session_id}' não encontrada ou expirada.")

        caminho_norm = (caminho_interno or "").replace("\\", "/").lstrip("/")
        if not caminho_norm:
            raise PacoteInvalidoError("Caminho do arquivo não informado.")

        with sessao.lock:
            if sessao.limpa:
                raise ArquivoNaoEncontradoError(f"Sessão '{session_id}' encerrada.")
            if caminho_norm in sessao.diffs_cache:
                sessao.diffs_cache.move_to_end(caminho_norm)
                return dict(sessao.diffs_cache[caminho_norm])

            rel = sessao.relatorio
            item_mod = next((m for m in rel.modificados if m.caminho == caminho_norm), None)
            item_add = (
                None
                if item_mod is not None
                else next((a for a in rel.adicionados if a.caminho == caminho_norm), None)
            )
            item_rem = (
                None
                if (item_mod is not None or item_add is not None)
                else next((r for r in rel.removidos if r.caminho == caminho_norm), None)
            )
            if item_mod is not None:
                status = "modificado"
            elif item_add is not None:
                status = "adicionado"
            elif item_rem is not None:
                status = "removido"
            elif any(i.caminho == caminho_norm for i in rel.inalterados):
                status = "inalterado"
            else:
                status = None

            if status is None:
                raise ArquivoNaoEncontradoError(
                    f"Arquivo '{caminho_norm}' não encontrado na comparação da sessão."
                )

            caminho_origem_efetivo: Optional[str] = None
            if item_mod is not None:
                caminho_origem_efetivo = _sanitizar_caminho_origem(
                    item_mod.alvo.caminho_origem or item_mod.base.caminho_origem
                )
            elif item_add is not None:
                caminho_origem_efetivo = _sanitizar_caminho_origem(item_add.caminho_origem)
            elif item_rem is not None:
                caminho_origem_efetivo = _sanitizar_caminho_origem(item_rem.caminho_origem)

            if status == "inalterado":
                linhas: List[str] = []
            else:
                linhas_pre = rel.diffs_precomputados.get(caminho_norm)
                if linhas_pre is not None:
                    linhas = list(linhas_pre)
                elif status == "modificado" and item_mod is not None:
                    linhas = chamar_diferenciador_diff_modificado(
                        self._motor_diff,
                        sessao.caminho_base_resolvido,
                        sessao.caminho_alvo_resolvido,
                        item_mod.caminho,
                        caminho_interno_base=(
                            item_mod.base.caminho
                            if item_mod.base.caminho != item_mod.caminho
                            else None
                        ),
                        caminho_interno_alvo=(
                            item_mod.alvo.caminho
                            if item_mod.alvo.caminho != item_mod.caminho
                            else None
                        ),
                        caminho_origem_base=item_mod.base.caminho_origem,
                        caminho_origem_alvo=item_mod.alvo.caminho_origem,
                    )
                elif status == "adicionado" and item_add is not None:
                    linhas = chamar_diferenciador_diff_adicionado(
                        self._motor_diff,
                        sessao.caminho_alvo_resolvido,
                        item_add.caminho,
                        caminho_origem=item_add.caminho_origem,
                    )
                elif item_rem is not None:
                    linhas = chamar_diferenciador_diff_removido(
                        self._motor_diff,
                        sessao.caminho_base_resolvido,
                        item_rem.caminho,
                        caminho_origem=item_rem.caminho_origem,
                    )
                else:
                    linhas = []

            resultado: Dict[str, Any] = {
                "caminho": caminho_norm,
                "status": status,
                "diff": "".join(linhas),
                "linhas": linhas,
            }
            if caminho_origem_efetivo:
                resultado["caminho_origem"] = caminho_origem_efetivo
            if sessao.incluir_rastreabilidade_linhas and caminho_norm in rel.rastreabilidade_por_arquivo:
                resultado["rastreabilidade"] = _sanitizar_rastreabilidade_dict(
                    rel.rastreabilidade_por_arquivo[caminho_norm].to_dict()
                )
            commits_arq = rel.commits_por_arquivo.get(caminho_norm)
            if commits_arq:
                resultado["commits"] = [_sanitizar_commit_dict(c.to_dict()) for c in commits_arq]
            if rel.risco is not None:
                achados_arq = rel.risco.achados_do_arquivo(caminho_norm)
                if achados_arq:
                    resultado["risco"] = {
                        "nivel": rel.risco.maior_nivel_arquivo(caminho_norm),
                        "achados": [a.to_dict() for a in achados_arq],
                    }

            if len(resultado["diff"].encode("utf-8", errors="replace")) <= 4 * 1024 * 1024:
                sessao.diffs_cache[caminho_norm] = dict(resultado)
                while len(sessao.diffs_cache) > 50:
                    sessao.diffs_cache.popitem(last=False)
            return resultado

    def exportar(self, session_id: str, formato: str) -> Tuple[bytes, str, str]:
        """Gera bytes do relatório completo nos formatos html, json ou markdown."""
        sessao = self.obter(session_id)
        if sessao is None:
            raise ArquivoNaoEncontradoError(f"Sessão '{session_id}' não encontrada ou expirada.")

        with sessao.lock:
            if sessao.limpa:
                raise ArquivoNaoEncontradoError(f"Sessão '{session_id}' encerrada.")
            caso_exp = (
                self._caso_exportacao
                if (
                    self._caso_exportacao is not None
                    and getattr(self._caso_exportacao, "diferenciador", None) is self._motor_diff
                )
                else ExportarRelatorioCasoDeUso(diferenciador=self._motor_diff)
            )
            return caso_exp.executar(
                relatorio=sessao.relatorio,
                formato=formato,
                incluir_diff=True,
                caminho_base=sessao.caminho_base_resolvido,
                caminho_alvo=sessao.caminho_alvo_resolvido,
                incluir_rastreabilidade_linhas=sessao.incluir_rastreabilidade_linhas,
            )


@dataclass
class _TarefaUI:
    job_id: str
    fila: "queue.Queue[Optional[Dict[str, Any]]]" = field(default_factory=queue.Queue)
    encerrada: bool = False


class GerenciadorTarefasUI:
    """Executa operações longas em background e publica eventos de progresso para streaming."""

    def __init__(self, max_tarefas: int = 20, max_concorrentes: int = 4):
        self.max_tarefas = max(4, max_tarefas)
        self._tarefas: "OrderedDict[str, _TarefaUI]" = OrderedDict()
        self._lock = threading.Lock()
        self._semaforo = threading.Semaphore(max(1, max_concorrentes))

    def iniciar(self, executor: Callable[[Callable[[Dict[str, Any]], None]], Dict[str, Any]]) -> str:
        """Dispara uma tarefa assíncrona e retorna seu job_id."""
        job_id = secrets.token_urlsafe(12)
        tarefa = _TarefaUI(job_id=job_id)

        with self._lock:
            self._tarefas[job_id] = tarefa
            while len(self._tarefas) > self.max_tarefas:
                _, antiga = self._tarefas.popitem(last=False)
                antiga.encerrada = True

        def emitir(evento: Dict[str, Any]) -> None:
            tarefa.fila.put(dict(evento))

        def worker() -> None:
            try:
                with self._semaforo:
                    resultado = executor(emitir)
                tarefa.fila.put({"evento": "resultado", "dados": resultado})
            except Exception as err:
                tarefa.fila.put({
                    "evento": "erro",
                    "tipo": type(err).__name__,
                    "mensagem": mascarar_uri_ssh(str(err)),
                })
            finally:
                tarefa.encerrada = True
                tarefa.fila.put(None)

        thread = threading.Thread(target=worker, daemon=True)
        thread.start()
        return job_id

    def existe(self, job_id: str) -> bool:
        with self._lock:
            return job_id in self._tarefas

    def consumir_eventos(self, job_id: str) -> Iterator[Dict[str, Any]]:
        """Itera pelos eventos da tarefa em ordem até conclusão ou erro."""
        with self._lock:
            tarefa = self._tarefas.get(job_id)
        if tarefa is None:
            raise ArquivoNaoEncontradoError(f"Tarefa '{job_id}' não encontrada.")

        while True:
            try:
                item = tarefa.fila.get(timeout=10.0)
            except queue.Empty:
                if tarefa.encerrada:
                    break
                yield {"evento": "heartbeat"}
                continue

            if item is None:
                break
            yield item
