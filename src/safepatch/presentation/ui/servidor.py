"""Servidor HTTP local 127.0.0.1 zero-dependências para a Web UI do SafePatch."""

from dataclasses import dataclass
import hashlib
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hmac
import json
import os
from pathlib import Path
import secrets
import shutil
import threading
import urllib.parse
import webbrowser
from typing import Any, Callable, Dict, List, Optional, Tuple

from safepatch import __version__
from safepatch.application.casos_de_uso import (
    CompararPacotesCasoDeUso,
    ConsultarAuditoriaCasoDeUso,
    ListarLocalCasoDeUso,
    ListarRemotoCasoDeUso,
    PublicarPacoteCasoDeUso,
)
from safepatch.application.dtos import ParametrosComparacao
from safepatch.config.configuracoes import CONFIGURACOES_PADRAO
from safepatch.domain.excecoes import ArquivoNaoEncontradoError, PacoteInvalidoError, SafePatchError
from safepatch.infrastructure.remoto.resolvedor_ssh import ResolvedorCaminhoRemoto
from safepatch.infrastructure.remoto.transporte_paramiko import TEM_PARAMIKO
from safepatch.infrastructure.remoto.uri_ssh import eh_destino_ssh, parsear_destino_ssh
from safepatch.infrastructure.sistema_arquivos.seguranca_caminhos import caminho_dentro_da_raiz
from safepatch.presentation.ui.sessoes import (
    GerenciadorSessoesUI,
    GerenciadorTarefasUI,
    SessaoComparacao,
)
from safepatch.shared.formatacao import formatar_bytes
from safepatch.shared.sanitizacao import (
    escapar_html,
    escapar_json_para_html,
    mascarar_uri_ssh,
    sanitizar_url_http,
)

_DIRETORIO_ASSETS = Path(__file__).resolve().parent / "assets"
_MAX_CORPO_JSON_BYTES = 1_048_576  # 1 MB


@dataclass
class ConfiguracaoUI:
    """Parâmetros iniciais da sessão do servidor Web local."""

    porta: int = 0
    abrir_navegador: bool = True
    base_inicial: Optional[str] = None
    alvo_inicial: Optional[str] = None
    raiz_local: Optional[Path] = None
    caminho_auditoria: Optional[Path] = None


def _resolver_capacidades_ambiente() -> Dict[str, Any]:
    """Verifica ferramentas auxiliares disponíveis no host local."""
    caminho_cfr = Path(__file__).resolve().parent.parent.parent / "bin" / "cfr.jar"
    if not caminho_cfr.is_file():
        caminho_cfr = Path.home() / ".safepatch" / "cfr.jar"
    return {
        "versao": __version__,
        "java_disponivel": shutil.which("java") is not None,
        "cfr_disponivel": caminho_cfr.is_file(),
        "paramiko_disponivel": TEM_PARAMIKO,
        "openssh_disponivel": shutil.which("ssh") is not None and shutil.which("scp") is not None,
        "git_disponivel": shutil.which("git") is not None,
    }


def _parsear_porta_opcional(valor: Any) -> Optional[int]:
    """Valida porta SSH opcional dentro do intervalo TCP padrão 1..65535."""
    if valor is None or str(valor).strip() == "":
        return None
    try:
        porta = int(valor)
    except (TypeError, ValueError) as err:
        raise PacoteInvalidoError("Porta SSH inválida.") from err
    if porta < 1 or porta > 65535:
        raise PacoteInvalidoError("Porta SSH deve estar entre 1 e 65535.")
    return porta


def _validar_caminho_local_confinado(
    raiz_local: Optional[Path],
    caminho: str,
    permitir_ssh: bool = True,
) -> str:
    """Valida caminho local (com confinamento opcional a raiz_local) e bloqueia URIs SSH quando local-only."""
    if not caminho:
        return caminho
    if "\x00" in caminho:
        raise PacoteInvalidoError("Caminho inválido (caractere nulo).")
    if eh_destino_ssh(caminho):
        if not permitir_ssh:
            raise PacoteInvalidoError(f"Destino SSH não permitido para este campo local: '{mascarar_uri_ssh(caminho)}'.")
        return caminho
    if raiz_local is None:
        return caminho
    p = Path(caminho).expanduser()
    candidato = p if p.is_absolute() else (raiz_local / p)
    if not caminho_dentro_da_raiz(raiz_local, candidato):
        raise PacoteInvalidoError(f"Caminho fora da raiz permitida: '{caminho}'.")
    return str(candidato.resolve())


def _calcular_sha256_streaming(caminho: Path, tamanho_bloco: int = CONFIGURACOES_PADRAO.tamanho_bloco) -> Tuple[str, int]:
    """Calcula SHA-256 e tamanho de arquivo local em streaming de 64 KB."""
    hasher = hashlib.sha256()
    total = 0
    with open(caminho, "rb") as f:
        while True:
            bloco = f.read(tamanho_bloco)
            if not bloco:
                break
            hasher.update(bloco)
            total += len(bloco)
    return hasher.hexdigest(), total


class _ContextoAplicacaoUI:
    """Estado compartilhado por todas as threads do ServidorWebSafePatch."""

    def __init__(self, config: ConfiguracaoUI):
        self.config = config
        self.token = secrets.token_urlsafe(32)
        self.sessoes = GerenciadorSessoesUI(max_sessoes=5)
        self.tarefas = GerenciadorTarefasUI(max_tarefas=20)
        self.hosts_permitidos: Tuple[str, ...] = ()
        self.origens_permitidas: Tuple[str, ...] = ()
        self.porta_efetiva: int = config.porta

    def atualizar_porta(self, porta: int) -> None:
        self.porta_efetiva = porta
        self.hosts_permitidos = (f"127.0.0.1:{porta}", f"localhost:{porta}")
        self.origens_permitidas = (f"http://127.0.0.1:{porta}", f"http://localhost:{porta}")

    def construir_estado_inicial(self) -> Dict[str, Any]:
        base = mascarar_uri_ssh(self.config.base_inicial) if self.config.base_inicial else ""
        alvo = mascarar_uri_ssh(self.config.alvo_inicial) if self.config.alvo_inicial else ""
        return {
            "ambiente": _resolver_capacidades_ambiente(),
            "iniciais": {
                "base": base,
                "alvo": alvo,
                "auto_comparar": bool(self.config.base_inicial and self.config.alvo_inicial),
            },
        }


def _criar_handler(contexto: _ContextoAplicacaoUI):
    """Cria classe handler ligada ao contexto da instância do servidor."""

    class _SafePatchUIHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def setup(self) -> None:
            super().setup()
            try:
                self.connection.settimeout(30.0)
            except OSError:
                pass

        def log_message(self, format: str, *args: Any) -> None:
            # Mantém terminal limpo quando rodando CLI/testes
            return

        def _aplicar_headers_seguranca(self, content_type: str, content_length: Optional[int] = None) -> None:
            self.send_header("Content-Type", content_type)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self'; style-src 'self'; "
                "img-src 'self' data:; connect-src 'self'; object-src 'none'; "
                "base-uri 'none'; frame-ancestors 'none'",
            )
            if content_length is not None:
                self.send_header("Content-Length", str(content_length))

        def _enviar_bytes(
            self,
            status: int,
            corpo: bytes,
            content_type: str,
            headers_extras: Optional[Dict[str, str]] = None,
        ) -> None:
            self.send_response(status)
            self._aplicar_headers_seguranca(content_type, content_length=len(corpo))
            if headers_extras:
                for k, v in headers_extras.items():
                    self.send_header(k, v)
            self.end_headers()
            if corpo:
                self.wfile.write(corpo)

        def _enviar_json(
            self, status: int, dados: Any, headers_extras: Optional[Dict[str, str]] = None
        ) -> None:
            corpo = json.dumps(dados, ensure_ascii=False).encode("utf-8")
            self._enviar_bytes(status, corpo, "application/json; charset=utf-8", headers_extras=headers_extras)

        def _enviar_erro(
            self, status: int, tipo: str, mensagem: str, fechar_conexao: bool = False
        ) -> None:
            extras = None
            if fechar_conexao:
                self.close_connection = True
                extras = {"Connection": "close"}
            self._enviar_json(
                status,
                {"status": "erro", "tipo": tipo, "mensagem": mascarar_uri_ssh(mensagem)},
                headers_extras=extras,
            )

        def _validar_host_e_origem(self, exigir_token: bool) -> bool:
            host = (self.headers.get("Host") or "").strip().lower()
            if host not in contexto.hosts_permitidos:
                self._enviar_erro(HTTPStatus.FORBIDDEN, "AcessoNegado", "Cabeçalho Host não autorizado.")
                return False

            origin = (self.headers.get("Origin") or "").strip().lower()
            if origin and origin not in contexto.origens_permitidas:
                self._enviar_erro(HTTPStatus.FORBIDDEN, "OrigemNaoPermitida", "Origem cross-origin bloqueada.")
                return False

            referer = (self.headers.get("Referer") or "").strip()
            if referer:
                parsed_ref = urllib.parse.urlparse(referer)
                if parsed_ref.netloc.lower() not in contexto.hosts_permitidos:
                    self._enviar_erro(HTTPStatus.FORBIDDEN, "OrigemNaoPermitida", "Referer não autorizado.")
                    return False

            sec_fetch_site = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
            if sec_fetch_site and sec_fetch_site not in ("same-origin", "none"):
                self._enviar_erro(HTTPStatus.FORBIDDEN, "OrigemNaoPermitida", "Cabeçalho Sec-Fetch-Site não autorizado.")
                return False

            if exigir_token:
                token_req = (self.headers.get("X-SafePatch-Token") or "").strip()
                if not token_req or not hmac.compare_digest(token_req, contexto.token):
                    self._enviar_erro(HTTPStatus.FORBIDDEN, "TokenInvalido", "Token de sessão inválido ou ausente.")
                    return False

            return True

        def _ler_json_corpo(self) -> Dict[str, Any]:
            if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
                raise PacoteInvalidoError("Transfer-Encoding chunked não suportado; informe Content-Length.")
            raw_len = self.headers.get("Content-Length")
            if raw_len is None:
                return {}
            try:
                tamanho = int(raw_len)
            except ValueError as err:
                raise PacoteInvalidoError("Cabeçalho Content-Length inválido.") from err
            if tamanho < 0:
                raise PacoteInvalidoError("Cabeçalho Content-Length não pode ser negativo.")
            if tamanho > _MAX_CORPO_JSON_BYTES:
                raise ValueError("CORPO_EXCEDIDO")
            if tamanho == 0:
                return {}
            bruto = self.rfile.read(tamanho)
            try:
                obj = json.loads(bruto.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as err:
                raise PacoteInvalidoError("Corpo JSON malformado.") from err
            if not isinstance(obj, dict):
                raise PacoteInvalidoError("O payload JSON deve ser um objeto.")
            return obj

        def do_OPTIONS(self) -> None:
            self._enviar_erro(HTTPStatus.FORBIDDEN, "MetodoNaoPermitido", "CORS desabilitado.")

        def do_GET(self) -> None:
            if not self._validar_host_e_origem(exigir_token=False):
                return

            caminho = urllib.parse.urlparse(self.path).path
            if caminho in ("/", "/index.html"):
                arq_html = _DIRETORIO_ASSETS / "index.html"
                if not arq_html.is_file():
                    self._enviar_erro(HTTPStatus.NOT_FOUND, "AssetNaoEncontrado", "index.html ausente.")
                    return
                html_raw = arq_html.read_text(encoding="utf-8")
                init_json = escapar_json_para_html(
                    json.dumps(contexto.construir_estado_inicial(), ensure_ascii=False)
                )
                html_final = html_raw.replace("__SAFEPATCH_TOKEN__", escapar_html(contexto.token)).replace(
                    "__SAFEPATCH_INIT_JSON__", init_json
                )
                self._enviar_bytes(HTTPStatus.OK, html_final.encode("utf-8"), "text/html; charset=utf-8")
                return

            if caminho == "/assets/app.css":
                arq_css = _DIRETORIO_ASSETS / "app.css"
                if not arq_css.is_file():
                    self._enviar_erro(HTTPStatus.NOT_FOUND, "AssetNaoEncontrado", "app.css ausente.")
                    return
                self._enviar_bytes(HTTPStatus.OK, arq_css.read_bytes(), "text/css; charset=utf-8")
                return

            if caminho == "/assets/app.js":
                arq_js = _DIRETORIO_ASSETS / "app.js"
                if not arq_js.is_file():
                    self._enviar_erro(HTTPStatus.NOT_FOUND, "AssetNaoEncontrado", "app.js ausente.")
                    return
                self._enviar_bytes(HTTPStatus.OK, arq_js.read_bytes(), "application/javascript; charset=utf-8")
                return

            self._enviar_erro(HTTPStatus.NOT_FOUND, "RotaNaoEncontrada", "Recurso não encontrado.")

        def do_POST(self) -> None:
            if not self._validar_host_e_origem(exigir_token=True):
                return

            caminho = urllib.parse.urlparse(self.path).path
            if caminho.startswith("/api/"):
                content_type = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
                if content_type != "application/json":
                    self._enviar_erro(
                        HTTPStatus.UNSUPPORTED_MEDIA_TYPE,
                        "TipoConteudoInvalido",
                        "Content-Type deve ser application/json.",
                    )
                    return

            try:
                payload = self._ler_json_corpo()
            except ValueError as err:
                if str(err) == "CORPO_EXCEDIDO":
                    try:
                        restante = min(int(self.headers.get("Content-Length") or 0), 2 * _MAX_CORPO_JSON_BYTES)
                        while restante > 0:
                            lido = self.rfile.read(min(65536, restante))
                            if not lido:
                                break
                            restante -= len(lido)
                    except Exception:
                        pass
                    self._enviar_erro(
                        HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                        "PayloadGrande",
                        "Tamanho da requisição excede 1 MB.",
                        fechar_conexao=True,
                    )
                    return
                self._enviar_erro(HTTPStatus.BAD_REQUEST, "RequisicaoInvalida", str(err))
                return
            except SafePatchError as err:
                self._enviar_erro(HTTPStatus.BAD_REQUEST, type(err).__name__, str(err))
                return

            try:
                if caminho == "/api/estado":
                    self._enviar_json(HTTPStatus.OK, contexto.construir_estado_inicial())
                    return

                if caminho == "/api/local/listar":
                    self._tratar_local_listar(payload)
                    return

                if caminho == "/api/remoto/listar":
                    self._tratar_remoto_listar(payload)
                    return

                if caminho == "/api/comparar":
                    self._tratar_iniciar_comparacao(payload)
                    return

                if caminho == "/api/tarefas/stream":
                    self._tratar_stream_tarefa(payload)
                    return

                if caminho == "/api/diff":
                    self._tratar_diff(payload)
                    return

                if caminho == "/api/exportar":
                    self._tratar_exportar(payload)
                    return

                if caminho == "/api/auditoria":
                    self._tratar_auditoria(payload)
                    return

                if caminho == "/api/publicar/preview":
                    self._tratar_publicar_preview(payload)
                    return

                if caminho == "/api/publicar/executar":
                    self._tratar_publicar_executar(payload)
                    return

                self._enviar_erro(HTTPStatus.NOT_FOUND, "RotaNaoEncontrada", f"Endpoint '{caminho}' desconhecido.")
            except ArquivoNaoEncontradoError as err:
                self._enviar_erro(HTTPStatus.NOT_FOUND, type(err).__name__, str(err))
            except (PacoteInvalidoError, ValueError) as err:
                self._enviar_erro(HTTPStatus.BAD_REQUEST, type(err).__name__, str(err))
            except SafePatchError as err:
                self._enviar_erro(HTTPStatus.UNPROCESSABLE_ENTITY, type(err).__name__, str(err))
            except Exception as err:
                self._enviar_erro(HTTPStatus.INTERNAL_SERVER_ERROR, "ErroInterno", str(err))

        def _tratar_local_listar(self, payload: Dict[str, Any]) -> None:
            caso = ListarLocalCasoDeUso(raiz_confinada=contexto.config.raiz_local)
            resultado = caso.executar(
                caminho_dir=payload.get("caminho"),
                incluir_ocultos=bool(payload.get("incluir_ocultos", False)),
            )
            self._enviar_json(HTTPStatus.OK, {"status": "sucesso", **resultado})

        def _tratar_remoto_listar(self, payload: Dict[str, Any]) -> None:
            destino_uri = str(payload.get("destino_uri") or "").strip()
            if not destino_uri:
                raise PacoteInvalidoError("Informe a URI SSH de destino.")
            chave_ssh = payload.get("chave_ssh") or None
            if chave_ssh:
                chave_ssh = _validar_caminho_local_confinado(
                    contexto.config.raiz_local, str(chave_ssh), permitir_ssh=False
                )
            porta_ssh = _parsear_porta_opcional(payload.get("porta_ssh"))
            senha_ssh = payload.get("senha_ssh") or os.environ.get("SAFEPATCH_SSH_PASSWORD") or None

            caso = ListarRemotoCasoDeUso()
            itens = caso.executar(
                destino_uri=destino_uri,
                chave_ssh=chave_ssh,
                porta_ssh=porta_ssh,
                senha_ssh=senha_ssh,
            )
            self._enviar_json(
                HTTPStatus.OK,
                {
                    "status": "sucesso",
                    "destino": mascarar_uri_ssh(destino_uri),
                    "itens": [i.to_dict() for i in itens],
                },
            )

        def _tratar_iniciar_comparacao(self, payload: Dict[str, Any]) -> None:
            caminho_base = str(payload.get("caminho_base") or "").strip()
            caminho_alvo = str(payload.get("caminho_alvo") or "").strip()
            if not caminho_base or not caminho_alvo:
                raise PacoteInvalidoError("Os campos 'caminho_base' e 'caminho_alvo' são obrigatórios.")

            caminho_base = _validar_caminho_local_confinado(contexto.config.raiz_local, caminho_base)
            caminho_alvo = _validar_caminho_local_confinado(contexto.config.raiz_local, caminho_alvo)

            url_repo_raw = payload.get("url_repo_git")
            url_repo_validada = sanitizar_url_http(url_repo_raw) if url_repo_raw else None
            if url_repo_raw and not url_repo_validada:
                raise PacoteInvalidoError("URL de repositório inválida. Use http:// ou https:// sem credenciais.")

            chave_ssh = payload.get("chave_ssh") or None
            if chave_ssh:
                chave_ssh = _validar_caminho_local_confinado(
                    contexto.config.raiz_local, str(chave_ssh), permitir_ssh=False
                )
            porta_ssh = _parsear_porta_opcional(payload.get("porta_ssh"))
            senha_ssh = payload.get("senha_ssh") or os.environ.get("SAFEPATCH_SSH_PASSWORD") or None
            filtros = [str(f).strip() for f in (payload.get("filtros") or []) if str(f).strip()]
            ignorar = [str(g).strip() for g in (payload.get("ignorar") or []) if str(g).strip()]
            incluir_commits = bool(payload.get("incluir_commits", False))
            limite_commits = max(1, min(100, int(payload.get("limite_commits") or 5)))
            caminho_repo_git = str(payload.get("caminho_repo_git") or "").strip() or None
            if caminho_repo_git:
                caminho_repo_git = _validar_caminho_local_confinado(
                    contexto.config.raiz_local,
                    caminho_repo_git,
                    permitir_ssh=False,
                )
            desativar_commits_linha = bool(payload.get("desativar_commits_por_linha", False))
            analisar_risco = bool(payload.get("analisar_risco", True))
            desativar_risco = bool(payload.get("desativar_risco", False))
            if desativar_risco:
                analisar_risco = False

            def executar_tarefa(emitir: Callable[[Dict[str, Any]], None]) -> Dict[str, Any]:
                resolvedor = ResolvedorCaminhoRemoto(
                    notificador=lambda msg: None,
                    notificador_evento=emitir,
                )
                if not contexto.sessoes.registrar_resolvedor_em_voo(resolvedor):
                    raise PacoteInvalidoError("Servidor encerrado durante a operação.")
                try:
                    base_resolvida = resolvedor.resolver(
                        caminho=caminho_base,
                        chave_ssh=chave_ssh,
                        porta_ssh=porta_ssh,
                        senha_ssh=senha_ssh,
                    )
                    alvo_resolvido = resolvedor.resolver(
                        caminho=caminho_alvo,
                        chave_ssh=chave_ssh,
                        porta_ssh=porta_ssh,
                        senha_ssh=senha_ssh,
                    )

                    rotulo_base = mascarar_uri_ssh(caminho_base)
                    rotulo_alvo = mascarar_uri_ssh(caminho_alvo)

                    caso = CompararPacotesCasoDeUso(
                        notificador=lambda msg: None,
                        notificador_evento=emitir,
                        desativar_auditoria=False,
                    )
                    params = ParametrosComparacao(
                        caminho_base=base_resolvida,
                        caminho_alvo=alvo_resolvido,
                        nome_exibicao_base=rotulo_base,
                        nome_exibicao_alvo=rotulo_alvo,
                        padroes_filtro=filtros,
                        padroes_ignorar=ignorar,
                        incluir_diff=False,
                        incluir_commits=incluir_commits,
                        limite_commits=limite_commits,
                        caminho_repo_git=caminho_repo_git,
                        raiz_local_confinada=contexto.config.raiz_local,
                        desativar_commits_por_linha=desativar_commits_linha,
                        commits_por_linha=(incluir_commits and not desativar_commits_linha),
                        url_repo_git=url_repo_validada,
                        analisar_risco=analisar_risco,
                        desativar_risco=desativar_risco,
                        caminho_auditoria=contexto.config.caminho_auditoria,
                    )
                    relatorio = caso.executar(params)
                except Exception:
                    contexto.sessoes.desregistrar_resolvedor_em_voo(resolvedor)
                    resolvedor.limpar()
                    raise

                eh_remoto = resolvedor.eh_remoto(caminho_base) or resolvedor.eh_remoto(caminho_alvo)
                contexto.sessoes.desregistrar_resolvedor_em_voo(resolvedor)

                session_id = secrets.token_urlsafe(12)
                sessao = SessaoComparacao(
                    session_id=session_id,
                    relatorio=relatorio,
                    caminho_base_resolvido=base_resolvida,
                    caminho_alvo_resolvido=alvo_resolvido,
                    rotulo_base=rotulo_base,
                    rotulo_alvo=rotulo_alvo,
                    incluir_rastreabilidade_linhas=not desativar_commits_linha,
                    resolvedor=resolvedor if eh_remoto else None,
                )
                if not eh_remoto:
                    resolvedor.limpar()
                contexto.sessoes.registrar(sessao)
                return contexto.sessoes.serializar_resumo(sessao)

            job_id = contexto.tarefas.iniciar(executar_tarefa)
            self._enviar_json(HTTPStatus.ACCEPTED, {"status": "aceito", "job_id": job_id})

        def _tratar_stream_tarefa(self, payload: Dict[str, Any]) -> None:
            job_id = str(payload.get("job_id") or "").strip()
            if not job_id or not contexto.tarefas.existe(job_id):
                raise ArquivoNaoEncontradoError(f"Tarefa '{job_id}' não encontrada.")

            self.send_response(HTTPStatus.OK)
            self._aplicar_headers_seguranca("application/x-ndjson; charset=utf-8")
            self.send_header("Connection", "close")
            self.end_headers()
            self.close_connection = True

            for evento in contexto.tarefas.consumir_eventos(job_id):
                linha = (json.dumps(evento, ensure_ascii=False) + "\n").encode("utf-8")
                try:
                    self.wfile.write(linha)
                    self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError, OSError):
                    return

        def _tratar_diff(self, payload: Dict[str, Any]) -> None:
            session_id = str(payload.get("session_id") or "").strip()
            caminho_interno = str(payload.get("caminho") or "").strip()
            if not session_id or not caminho_interno:
                raise PacoteInvalidoError("Informe 'session_id' e 'caminho'.")
            dados = contexto.sessoes.obter_diff(session_id, caminho_interno)
            self._enviar_json(HTTPStatus.OK, {"status": "sucesso", **dados})

        def _tratar_exportar(self, payload: Dict[str, Any]) -> None:
            session_id = str(payload.get("session_id") or "").strip()
            formato = str(payload.get("formato") or "html").strip()
            if not session_id:
                raise PacoteInvalidoError("Informe 'session_id' para exportar.")
            conteudo_bytes, content_type, nome_arquivo = contexto.sessoes.exportar(session_id, formato)
            self._enviar_bytes(
                HTTPStatus.OK,
                conteudo_bytes,
                content_type,
                headers_extras={"Content-Disposition": f'attachment; filename="{nome_arquivo}"'},
            )

        def _tratar_auditoria(self, payload: Dict[str, Any]) -> None:
            limite = max(1, min(500, int(payload.get("limite") or 100)))
            operacao_filtro = str(payload.get("operacao") or "").strip().lower()
            sucesso_filtro = payload.get("sucesso")
            busca = str(payload.get("busca") or "").strip().lower()

            caso = ConsultarAuditoriaCasoDeUso(caminho_auditoria=contexto.config.caminho_auditoria)
            registros = caso.executar(limite=limite)

            filtrados: List[Dict[str, Any]] = []
            for reg in registros:
                if operacao_filtro and str(reg.get("operacao") or "").lower() != operacao_filtro:
                    continue
                if isinstance(sucesso_filtro, bool) and bool(reg.get("sucesso")) != sucesso_filtro:
                    continue
                if busca:
                    texto_reg = json.dumps(reg, ensure_ascii=False).lower()
                    if busca not in texto_reg:
                        continue
                filtrados.append(reg)

            self._enviar_json(
                HTTPStatus.OK,
                {"status": "sucesso", "total": len(filtrados), "registros": filtrados},
            )

        def _tratar_publicar_preview(self, payload: Dict[str, Any]) -> None:
            origem_local = str(payload.get("caminho_origem_local") or "").strip()
            destino_uri = str(payload.get("destino_remoto") or "").strip()
            if not origem_local or not destino_uri:
                raise PacoteInvalidoError("Informe 'caminho_origem_local' e 'destino_remoto'.")

            origem_local = _validar_caminho_local_confinado(
                contexto.config.raiz_local, origem_local, permitir_ssh=False
            )
            caminho_origem = Path(origem_local).expanduser().resolve()
            if not caminho_origem.is_file():
                raise ArquivoNaoEncontradoError(str(caminho_origem))

            chave_ssh_prev = payload.get("chave_ssh") or None
            if chave_ssh_prev:
                chave_ssh_prev = _validar_caminho_local_confinado(
                    contexto.config.raiz_local, str(chave_ssh_prev), permitir_ssh=False
                )
            destino = parsear_destino_ssh(
                destino_uri,
                chave_privada=chave_ssh_prev,
                porta_padrao=_parsear_porta_opcional(payload.get("porta_ssh")),
            )
            if destino is None:
                raise PacoteInvalidoError("Destino remoto SSH inválido.")

            sha256_local, tamanho_bytes = _calcular_sha256_streaming(caminho_origem)
            risco_resumo = None
            session_id = str(payload.get("session_id") or "").strip()
            if session_id:
                sessao = contexto.sessoes.obter(session_id)
                if sessao is not None and sessao.relatorio.risco is not None:
                    risco_resumo = {
                        "nivel_geral": sessao.relatorio.risco.nivel_geral,
                        "totais_por_nivel": dict(sessao.relatorio.risco.totais_por_nivel),
                        "rotulo_base": sessao.rotulo_base,
                        "rotulo_alvo": sessao.rotulo_alvo,
                    }

            self._enviar_json(
                HTTPStatus.OK,
                {
                    "status": "sucesso",
                    "origem_local": str(caminho_origem),
                    "nome_arquivo": caminho_origem.name,
                    "tamanho_bytes": tamanho_bytes,
                    "tamanho_formatado": formatar_bytes(tamanho_bytes),
                    "sha256": sha256_local,
                    "destino_remoto": destino.uri_segura,
                    "caminho_remoto": destino.caminho_remoto,
                    "criar_backup": bool(payload.get("criar_backup", True)),
                    "verificar_integridade": bool(payload.get("verificar_integridade", True)),
                    "risco_sessao": risco_resumo,
                },
            )

        def _tratar_publicar_executar(self, payload: Dict[str, Any]) -> None:
            if payload.get("confirmado") is not True:
                raise PacoteInvalidoError("Publicação bloqueada: confirmação explícita obrigatória.")

            origem_local = str(payload.get("caminho_origem_local") or "").strip()
            destino_uri = str(payload.get("destino_remoto") or "").strip()
            if not origem_local or not destino_uri:
                raise PacoteInvalidoError("Informe 'caminho_origem_local' e 'destino_remoto'.")

            origem_local = _validar_caminho_local_confinado(
                contexto.config.raiz_local, origem_local, permitir_ssh=False
            )
            caminho_origem = Path(origem_local).expanduser().resolve()
            if not caminho_origem.is_file():
                raise ArquivoNaoEncontradoError(str(caminho_origem))

            sha256_esperado = str(payload.get("sha256_esperado") or "").strip().lower()
            if len(sha256_esperado) != 64 or any(c not in "0123456789abcdef" for c in sha256_esperado):
                raise PacoteInvalidoError(
                    "O campo 'sha256_esperado' é obrigatório e deve ser um hash SHA-256 válido."
                )
            sha_atual, _ = _calcular_sha256_streaming(caminho_origem)
            if sha_atual != sha256_esperado:
                raise PacoteInvalidoError(
                    "O arquivo local foi alterado após a revisão (SHA-256 divergente). Gere novo preview."
                )

            chave_ssh = payload.get("chave_ssh") or None
            if chave_ssh:
                chave_ssh = _validar_caminho_local_confinado(
                    contexto.config.raiz_local, str(chave_ssh), permitir_ssh=False
                )
            porta_ssh = _parsear_porta_opcional(payload.get("porta_ssh"))
            senha_ssh = payload.get("senha_ssh") or os.environ.get("SAFEPATCH_SSH_PASSWORD") or None
            criar_backup = bool(payload.get("criar_backup", True))
            verificar_integridade = bool(payload.get("verificar_integridade", True))

            def executar_deploy(emitir: Callable[[Dict[str, Any]], None]) -> Dict[str, Any]:
                caso = PublicarPacoteCasoDeUso(
                    caminho_auditoria=contexto.config.caminho_auditoria,
                    notificador=lambda msg: None,
                    notificador_evento=emitir,
                )
                return caso.executar(
                    caminho_origem_local=str(caminho_origem),
                    destino_uri=destino_uri,
                    chave_ssh=chave_ssh,
                    porta_ssh=porta_ssh,
                    senha_ssh=senha_ssh,
                    criar_backup=criar_backup,
                    verificar_integridade=verificar_integridade,
                    sha256_esperado=sha256_esperado or None,
                )

            job_id = contexto.tarefas.iniciar(executar_deploy)
            self._enviar_json(HTTPStatus.ACCEPTED, {"status": "aceito", "job_id": job_id})

    return _SafePatchUIHandler


class ServidorWebSafePatch:
    """Encapsula o ciclo de vida do servidor HTTP local 127.0.0.1."""

    def __init__(self, config: Optional[ConfiguracaoUI] = None):
        self.config = config or ConfiguracaoUI()
        self.contexto = _ContextoAplicacaoUI(self.config)
        handler_cls = _criar_handler(self.contexto)
        self._httpd = ThreadingHTTPServer(("127.0.0.1", self.config.porta), handler_cls)
        self._httpd.daemon_threads = True
        self._servindo = threading.Event()
        self._encerrado = threading.Event()
        porta_real = int(self._httpd.server_address[1])
        self.contexto.atualizar_porta(porta_real)

    @property
    def porta(self) -> int:
        return self.contexto.porta_efetiva

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.porta}/"

    @property
    def token(self) -> str:
        return self.contexto.token

    def _executar_loop(self) -> None:
        if self._encerrado.is_set():
            return
        self._servindo.set()
        try:
            self._httpd.serve_forever()
        finally:
            self._servindo.clear()

    def iniciar_em_thread(self) -> threading.Thread:
        """Inicia o loop do servidor em thread daemon (útil para testes automatizados)."""
        t = threading.Thread(target=self._executar_loop, daemon=True)
        t.start()
        return t

    def servir_para_sempre(self) -> None:
        """Mantém o servidor ativo até KeyboardInterrupt ou encerramento explícito."""
        try:
            self._executar_loop()
        finally:
            self.encerrar()

    def encerrar(self) -> None:
        """Encerra o servidor e limpa todos os temporários de sessão."""
        self._encerrado.set()
        if self._servindo.is_set():
            try:
                self._httpd.shutdown()
            except Exception:
                pass
        try:
            self._httpd.server_close()
        except Exception:
            pass
        self.contexto.sessoes.limpar_tudo()


def criar_servidor_ui(
    porta: int = 0,
    base_inicial: Optional[str] = None,
    alvo_inicial: Optional[str] = None,
    raiz_local: Optional[Path] = None,
    caminho_auditoria: Optional[Path] = None,
    abrir_navegador: bool = True,
) -> ServidorWebSafePatch:
    """Factory pública para instanciar o servidor Web UI local."""
    return ServidorWebSafePatch(
        ConfiguracaoUI(
            porta=porta,
            abrir_navegador=abrir_navegador,
            base_inicial=base_inicial,
            alvo_inicial=alvo_inicial,
            raiz_local=raiz_local,
            caminho_auditoria=caminho_auditoria,
        )
    )


def iniciar_servidor_ui(
    porta: int = 0,
    abrir_navegador: bool = True,
    base_inicial: Optional[str] = None,
    alvo_inicial: Optional[str] = None,
    raiz_local: Optional[Path] = None,
    caminho_auditoria: Optional[Path] = None,
) -> int:
    """Inicia a Web UI em 127.0.0.1, abre o navegador se solicitado e aguarda Ctrl+C."""
    servidor = criar_servidor_ui(
        porta=porta,
        base_inicial=base_inicial,
        alvo_inicial=alvo_inicial,
        raiz_local=raiz_local,
        caminho_auditoria=caminho_auditoria,
        abrir_navegador=abrir_navegador,
    )
    print(f"SafePatch Web UI v{__version__} disponível em: {servidor.url}")
    print("Pressione Ctrl+C para encerrar com segurança (limpa downloads temporários SSH).")
    if servidor.config.abrir_navegador:
        try:
            webbrowser.open(servidor.url, new=2)
        except Exception:
            pass
    try:
        servidor.servir_para_sempre()
    except KeyboardInterrupt:
        print("\nEncerrando SafePatch Web UI...")
    finally:
        servidor.encerrar()
    return 0
