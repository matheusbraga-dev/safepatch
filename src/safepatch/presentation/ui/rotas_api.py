"""Roteamento HTTP GET/POST, contexto da aplicação e endpoints da API local da Web UI."""

from dataclasses import dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler
import json
import os
from pathlib import Path
import secrets
import shutil
import threading
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple
import urllib.parse

from safepatch import __version__
from safepatch.application.dtos import ParametrosComparacao
from safepatch.composicao import ContextoComposicao
from safepatch.config.configuracoes import CONFIGURACOES_PADRAO
from safepatch.domain.excecoes import (
    ArquivoNaoEncontradoError,
    PacoteInvalidoError,
    SafePatchError,
)
from safepatch.infrastructure.remoto.transporte_paramiko import TEM_PARAMIKO
from safepatch.infrastructure.remoto.uri_ssh import eh_destino_ssh, parsear_destino_ssh
from safepatch.presentation.ui.seguranca_http import (
    ASSETS_PERMITIDOS_UI,
    MAX_CORPO_JSON_BYTES,
    aplicar_headers_seguranca,
    calcular_sha256_streaming,
    ler_json_corpo,
    parsear_porta_opcional,
    validar_caminho_local_confinado,
    validar_host_e_origem,
)
from safepatch.presentation.ui.sessoes import (
    GerenciadorSessoesUI,
    GerenciadorTarefasUI,
    SessaoComparacao,
)
from safepatch.shared.formatacao import formatar_bytes
from safepatch.shared.i18n import normalizar_idioma
from safepatch.shared.sanitizacao import (
    escapar_html,
    escapar_json_para_html,
    mascarar_uri_ssh,
    sanitizar_url_http,
)

DIRETORIO_ASSETS = Path(__file__).resolve().parent / "assets"


@dataclass
class ConfiguracaoUI:
    """Parâmetros iniciais da sessão do servidor Web local."""

    porta: int = 0
    abrir_navegador: bool = True
    base_inicial: Optional[str] = None
    alvo_inicial: Optional[str] = None
    raiz_local: Optional[Path] = None
    caminho_auditoria: Optional[Path] = None
    idioma: str = CONFIGURACOES_PADRAO.idioma_padrao


def resolver_capacidades_ambiente() -> Dict[str, Any]:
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


class ContextoAplicacaoUI:
    """Estado compartilhado por todas as threads do ServidorWebSafePatch."""

    def __init__(self, config: ConfiguracaoUI):
        self.config = config
        self.composicao = ContextoComposicao()
        self.token = secrets.token_urlsafe(32)
        self.sessoes = GerenciadorSessoesUI(
            max_sessoes=5,
            diferenciador=self.composicao.motor_diff,
            caso_exportacao=self.composicao.criar_caso_exportacao(),
        )
        self.tarefas = GerenciadorTarefasUI(max_tarefas=20)
        self.perfis_ssh = self.composicao.criar_caso_perfis_ssh()
        self._lock_senhas_sessao = threading.Lock()
        self._senhas_sessao_perfis: Dict[str, str] = {}
        self.hosts_permitidos: Tuple[str, ...] = ()
        self.origens_permitidas: Tuple[str, ...] = ()
        self.porta_efetiva: int = config.porta

    def atualizar_porta(self, porta: int) -> None:
        self.porta_efetiva = porta
        self.hosts_permitidos = (f"127.0.0.1:{porta}", f"localhost:{porta}")
        self.origens_permitidas = (f"http://127.0.0.1:{porta}", f"http://localhost:{porta}")

    def definir_senha_sessao_perfil(self, nome: str, senha: Optional[str]) -> bool:
        """Mantém ou limpa senha SSH apenas em memória para o perfil na sessão atual da UI."""
        chave = str(nome or "").strip()
        if not chave:
            return False
        with self._lock_senhas_sessao:
            if isinstance(senha, str) and senha != "":
                self._senhas_sessao_perfis[chave] = senha
                return True
            self._senhas_sessao_perfis.pop(chave, None)
            return False

    def obter_senha_sessao_perfil(self, nome: Optional[str]) -> Optional[str]:
        """Recupera senha SSH mantida apenas em RAM para o perfil informado."""
        chave = str(nome or "").strip()
        if not chave:
            return None
        with self._lock_senhas_sessao:
            return self._senhas_sessao_perfis.get(chave)

    def enriquecer_perfil_publico(self, dados_pub: Mapping[str, Any]) -> Dict[str, Any]:
        """Adiciona apenas indicador booleano seguro se há senha em sessão para o perfil."""
        item = dict(dados_pub)
        item["senha_sessao_definida"] = bool(self.obter_senha_sessao_perfil(str(item.get("nome") or "")))
        return item

    def listar_perfis_publicos_seguro(self) -> List[Dict[str, Any]]:
        """Lista perfis SSH públicos sem jamais vazar segredos ou interromper boot da UI."""
        try:
            return [self.enriquecer_perfil_publico(p) for p in self.perfis_ssh.listar_publicos()]
        except Exception:
            return []

    def construir_estado_inicial(self) -> Dict[str, Any]:
        base = mascarar_uri_ssh(self.config.base_inicial) if self.config.base_inicial else ""
        alvo = mascarar_uri_ssh(self.config.alvo_inicial) if self.config.alvo_inicial else ""
        return {
            "ambiente": resolver_capacidades_ambiente(),
            "iniciais": {
                "base": base,
                "alvo": alvo,
                "auto_comparar": bool(self.config.base_inicial and self.config.alvo_inicial),
                "idioma": normalizar_idioma(self.config.idioma),
            },
            "perfis_ssh": self.listar_perfis_publicos_seguro(),
        }


def criar_handler(contexto: ContextoAplicacaoUI) -> Any:
    """Cria classe handler ligada ao contexto da instância do servidor."""

    def _resolver_ssh_com_perfil(
        destino_informado: Optional[str],
        nome_perfil: Optional[str],
        chave_ssh: Optional[str],
        porta_ssh: Optional[int],
        senha_ssh: Optional[str],
        ssh_estrito: bool,
    ) -> Tuple[Optional[str], Optional[str], Optional[int], Optional[str], bool]:
        if nome_perfil:
            senha_com_sessao = senha_ssh if senha_ssh else contexto.obter_senha_sessao_perfil(nome_perfil)
            uri_res, chave_res, porta_res, senha_res, estrito_res = contexto.perfis_ssh.resolver_destino(
                str(nome_perfil).strip(),
                destino_ou_caminho=destino_informado,
                chave_ssh=chave_ssh,
                porta_ssh=porta_ssh,
                senha_ssh=senha_com_sessao,
            )
            chave_final = chave_res
            if chave_final:
                chave_final = validar_caminho_local_confinado(
                    contexto.config.raiz_local, str(chave_final), permitir_ssh=False
                )
            return uri_res, chave_final, porta_res, senha_res, bool(ssh_estrito or estrito_res)
        if chave_ssh:
            chave_ssh = validar_caminho_local_confinado(
                contexto.config.raiz_local, str(chave_ssh), permitir_ssh=False
            )
        return destino_informado, chave_ssh, porta_ssh, senha_ssh, ssh_estrito

    class _SafePatchUIHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def setup(self) -> None:
            super().setup()
            try:
                self.connection.settimeout(30.0)
            except OSError:
                pass

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _aplicar_headers_seguranca(self, content_type: str, content_length: Optional[int] = None) -> None:
            aplicar_headers_seguranca(self, content_type, content_length=content_length)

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
            return validar_host_e_origem(
                self.headers,
                contexto.hosts_permitidos,
                contexto.origens_permitidas,
                contexto.token,
                exigir_token,
                lambda st, tp, msg: self._enviar_erro(st, tp, msg),
            )

        def do_OPTIONS(self) -> None:
            self._enviar_erro(HTTPStatus.FORBIDDEN, "MetodoNaoPermitido", "CORS desabilitado.")

        def do_GET(self) -> None:
            if not self._validar_host_e_origem(exigir_token=False):
                return

            caminho = urllib.parse.urlparse(self.path).path
            if caminho in ("/", "/index.html"):
                arq_html = DIRETORIO_ASSETS / "index.html"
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

            if caminho in ASSETS_PERMITIDOS_UI:
                nome_arq, content_type = ASSETS_PERMITIDOS_UI[caminho]
                arq_asset = DIRETORIO_ASSETS / nome_arq
                if not arq_asset.is_file():
                    self._enviar_erro(HTTPStatus.NOT_FOUND, "AssetNaoEncontrado", f"{nome_arq} ausente.")
                    return
                self._enviar_bytes(HTTPStatus.OK, arq_asset.read_bytes(), content_type)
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
                payload = ler_json_corpo(self.headers, self.rfile, MAX_CORPO_JSON_BYTES)
            except ValueError as err:
                if str(err) == "CORPO_EXCEDIDO":
                    try:
                        restante = min(int(self.headers.get("Content-Length") or 0), 2 * MAX_CORPO_JSON_BYTES)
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
                rotas: Dict[str, Callable[[Dict[str, Any]], None]] = {
                    "/api/estado": lambda _p: self._enviar_json(HTTPStatus.OK, contexto.construir_estado_inicial()),
                    "/api/local/listar": self._tratar_local_listar,
                    "/api/remoto/listar": self._tratar_remoto_listar,
                    "/api/comparar": self._tratar_iniciar_comparacao,
                    "/api/tarefas/stream": self._tratar_stream_tarefa,
                    "/api/diff": self._tratar_diff,
                    "/api/exportar": self._tratar_exportar,
                    "/api/auditoria": self._tratar_auditoria,
                    "/api/publicar/preview": self._tratar_publicar_preview,
                    "/api/publicar/executar": self._tratar_publicar_executar,
                    "/api/perfis-ssh/listar": self._tratar_perfis_listar,
                    "/api/perfis-ssh/salvar": self._tratar_perfis_salvar,
                    "/api/perfis-ssh/senha-sessao": self._tratar_perfis_senha_sessao,
                    "/api/perfis-ssh/remover": self._tratar_perfis_remover,
                }
                tratador = rotas.get(caminho)
                if tratador is None:
                    self._enviar_erro(HTTPStatus.NOT_FOUND, "RotaNaoEncontrada", f"Endpoint '{caminho}' desconhecido.")
                    return
                tratador(payload)
            except ArquivoNaoEncontradoError as err:
                self._enviar_erro(HTTPStatus.NOT_FOUND, type(err).__name__, str(err))
            except (PacoteInvalidoError, ValueError) as err:
                self._enviar_erro(HTTPStatus.BAD_REQUEST, type(err).__name__, str(err))
            except SafePatchError as err:
                self._enviar_erro(HTTPStatus.UNPROCESSABLE_ENTITY, type(err).__name__, str(err))
            except Exception as err:
                self._enviar_erro(HTTPStatus.INTERNAL_SERVER_ERROR, "ErroInterno", str(err))

        def _tratar_local_listar(self, payload: Dict[str, Any]) -> None:
            caso = contexto.composicao.criar_caso_listar_local(raiz_confinada=contexto.config.raiz_local)
            resultado = caso.executar(
                caminho_dir=payload.get("caminho"),
                incluir_ocultos=bool(payload.get("incluir_ocultos", False)),
            )
            self._enviar_json(HTTPStatus.OK, {"status": "sucesso", **resultado})

        def _tratar_perfis_listar(self, _payload: Dict[str, Any]) -> None:
            self._enviar_json(
                HTTPStatus.OK,
                {"status": "sucesso", "perfis": contexto.listar_perfis_publicos_seguro()},
            )

        def _tratar_perfis_salvar(self, payload: Dict[str, Any]) -> None:
            dados_salvar = dict(payload)
            chave_raw = dados_salvar.get("chave_ssh")
            if chave_raw is not None and str(chave_raw).strip():
                dados_salvar["chave_ssh"] = validar_caminho_local_confinado(
                    contexto.config.raiz_local,
                    str(chave_raw).strip(),
                    permitir_ssh=False,
                )
            nome_norm = str(dados_salvar.get("nome") or "").strip()
            anterior = contexto.perfis_ssh.obter(nome_norm) if nome_norm else None
            perfil = contexto.perfis_ssh.salvar_payload(dados_salvar)
            if anterior is not None and (
                anterior.host != perfil.host or anterior.usuario != perfil.usuario
            ):
                contexto.definir_senha_sessao_perfil(perfil.nome, None)
            self._enviar_json(
                HTTPStatus.OK,
                {
                    "status": "sucesso",
                    "perfil": contexto.enriquecer_perfil_publico(
                        contexto.perfis_ssh.para_dict_publico(perfil)
                    ),
                    "perfis": contexto.listar_perfis_publicos_seguro(),
                },
            )

        def _tratar_perfis_senha_sessao(self, payload: Dict[str, Any]) -> None:
            nome = str(payload.get("nome") or "").strip()
            if not nome:
                raise PacoteInvalidoError("Informe o campo 'nome' do perfil SSH.")
            if contexto.perfis_ssh.obter(nome) is None:
                raise ArquivoNaoEncontradoError(f"Perfil SSH '{nome}' não encontrado.")
            senha_bruta = payload.get("senha")
            if senha_bruta is not None and not isinstance(senha_bruta, str):
                raise PacoteInvalidoError("Campo 'senha' deve ser textual.")
            if isinstance(senha_bruta, str) and "\x00" in senha_bruta:
                raise PacoteInvalidoError("Senha SSH contém caractere nulo inválido.")
            definida = contexto.definir_senha_sessao_perfil(nome, senha_bruta)
            self._enviar_json(
                HTTPStatus.OK,
                {
                    "status": "sucesso",
                    "nome": nome,
                    "senha_sessao_definida": definida,
                    "perfis": contexto.listar_perfis_publicos_seguro(),
                },
            )

        def _tratar_perfis_remover(self, payload: Dict[str, Any]) -> None:
            nome = str(payload.get("nome") or "").strip()
            if not nome:
                raise PacoteInvalidoError("Informe o campo 'nome' do perfil SSH.")
            removido = contexto.perfis_ssh.remover(nome)
            if not removido:
                raise ArquivoNaoEncontradoError(f"Perfil SSH '{nome}' não encontrado.")
            contexto.definir_senha_sessao_perfil(nome, None)
            self._enviar_json(
                HTTPStatus.OK,
                {
                    "status": "sucesso",
                    "removido": nome,
                    "perfis": contexto.listar_perfis_publicos_seguro(),
                },
            )

        def _tratar_remoto_listar(self, payload: Dict[str, Any]) -> None:
            destino_uri = str(payload.get("destino_uri") or "").strip()
            perfil_ssh = str(payload.get("perfil_ssh") or "").strip() or None
            if not destino_uri and not perfil_ssh:
                raise PacoteInvalidoError("Informe a URI SSH de destino ou 'perfil_ssh'.")

            porta_ssh = parsear_porta_opcional(payload.get("porta_ssh"))
            senha_ssh = payload.get("senha_ssh") or os.environ.get("SAFEPATCH_SSH_PASSWORD") or None
            chave_ssh_raw = payload.get("chave_ssh") or None
            ssh_estrito = bool(payload.get("ssh_estrito", False))

            destino_eff, chave_eff, porta_eff, senha_eff, estrito_eff = _resolver_ssh_com_perfil(
                destino_uri or None,
                perfil_ssh,
                str(chave_ssh_raw) if chave_ssh_raw else None,
                porta_ssh,
                senha_ssh,
                ssh_estrito,
            )

            caso = contexto.composicao.criar_caso_listar_remoto(ssh_estrito=estrito_eff)
            itens = caso.executar(
                destino_uri=destino_eff or "",
                chave_ssh=chave_eff,
                porta_ssh=porta_eff,
                senha_ssh=senha_eff,
            )
            self._enviar_json(
                HTTPStatus.OK,
                {
                    "status": "sucesso",
                    "destino": mascarar_uri_ssh(destino_eff or ""),
                    "itens": [i.to_dict() for i in itens],
                },
            )

        def _tratar_iniciar_comparacao(self, payload: Dict[str, Any]) -> None:
            caminho_base_raw = str(payload.get("caminho_base") or "").strip()
            caminho_alvo_raw = str(payload.get("caminho_alvo") or "").strip()
            perfil_geral = str(payload.get("perfil_ssh") or "").strip() or None
            perfil_base = str(payload.get("perfil_ssh_base") or "").strip() or None
            perfil_alvo = str(payload.get("perfil_ssh_alvo") or "").strip() or None

            porta_ssh = parsear_porta_opcional(payload.get("porta_ssh"))
            senha_ssh = payload.get("senha_ssh") or os.environ.get("SAFEPATCH_SSH_PASSWORD") or None
            senha_base_in = payload.get("senha_ssh_base") or senha_ssh
            senha_alvo_in = payload.get("senha_ssh_alvo") or senha_ssh
            chave_ssh_raw = payload.get("chave_ssh") or None
            ssh_estrito = bool(payload.get("ssh_estrito", False))

            chave_comum: Optional[str] = (
                validar_caminho_local_confinado(contexto.config.raiz_local, str(chave_ssh_raw), permitir_ssh=False)
                if chave_ssh_raw
                else None
            )
            chave_base: Optional[str] = chave_comum
            porta_base: Optional[int] = porta_ssh
            senha_base: Optional[str] = senha_base_in
            estrito_base = ssh_estrito

            chave_alvo: Optional[str] = chave_comum
            porta_alvo: Optional[int] = porta_ssh
            senha_alvo: Optional[str] = senha_alvo_in
            estrito_alvo = ssh_estrito

            caminho_base = caminho_base_raw
            caminho_alvo = caminho_alvo_raw

            if perfil_base:
                uri_b, chave_base, porta_base, senha_base, estrito_base = _resolver_ssh_com_perfil(
                    caminho_base or None, perfil_base, chave_base, porta_base, senha_base, estrito_base
                )
                caminho_base = uri_b or ""
            if perfil_alvo:
                uri_a, chave_alvo, porta_alvo, senha_alvo, estrito_alvo = _resolver_ssh_com_perfil(
                    caminho_alvo or None, perfil_alvo, chave_alvo, porta_alvo, senha_alvo, estrito_alvo
                )
                caminho_alvo = uri_a or ""
            if perfil_geral:
                if not caminho_base and not perfil_base:
                    uri_b, chave_base, porta_base, senha_base, estrito_base = _resolver_ssh_com_perfil(
                        None, perfil_geral, chave_base, porta_base, senha_base, estrito_base
                    )
                    caminho_base = uri_b or ""
                elif not caminho_alvo and not perfil_alvo:
                    uri_a, chave_alvo, porta_alvo, senha_alvo, estrito_alvo = _resolver_ssh_com_perfil(
                        None, perfil_geral, chave_alvo, porta_alvo, senha_alvo, estrito_alvo
                    )
                    caminho_alvo = uri_a or ""
                else:
                    base_local = bool(
                        caminho_base and not eh_destino_ssh(caminho_base) and Path(caminho_base).expanduser().exists()
                    )
                    alvo_local = bool(
                        caminho_alvo and not eh_destino_ssh(caminho_alvo) and Path(caminho_alvo).expanduser().exists()
                    )
                    if not base_local and not perfil_base:
                        uri_b, chave_base, porta_base, senha_base, estrito_base = _resolver_ssh_com_perfil(
                            caminho_base, perfil_geral, chave_base, porta_base, senha_base, estrito_base
                        )
                        caminho_base = uri_b or ""
                    if not alvo_local and not perfil_alvo:
                        uri_a, chave_alvo, porta_alvo, senha_alvo, estrito_alvo = _resolver_ssh_com_perfil(
                            caminho_alvo, perfil_geral, chave_alvo, porta_alvo, senha_alvo, estrito_alvo
                        )
                        caminho_alvo = uri_a or ""

            estrito_eff = bool(estrito_base or estrito_alvo)

            if not caminho_base or not caminho_alvo:
                raise PacoteInvalidoError("Os campos 'caminho_base' e 'caminho_alvo' são obrigatórios.")

            caminho_base = validar_caminho_local_confinado(contexto.config.raiz_local, caminho_base)
            caminho_alvo = validar_caminho_local_confinado(contexto.config.raiz_local, caminho_alvo)

            url_repo_raw = payload.get("url_repo_git")
            url_repo_validada = sanitizar_url_http(url_repo_raw) if url_repo_raw else None
            if url_repo_raw and not url_repo_validada:
                raise PacoteInvalidoError("URL de repositório inválida. Use http:// ou https:// sem credenciais.")

            filtros = [str(f).strip() for f in (payload.get("filtros") or []) if str(f).strip()]
            ignorar = [str(g).strip() for g in (payload.get("ignorar") or []) if str(g).strip()]
            incluir_commits = bool(payload.get("incluir_commits", False))
            limite_commits = max(1, min(100, int(payload.get("limite_commits") or 5)))
            caminho_repo_git = str(payload.get("caminho_repo_git") or "").strip() or None
            if caminho_repo_git:
                caminho_repo_git = validar_caminho_local_confinado(
                    contexto.config.raiz_local,
                    caminho_repo_git,
                    permitir_ssh=False,
                )
            desativar_commits_linha = bool(payload.get("desativar_commits_por_linha", False))
            analisar_risco = bool(payload.get("analisar_risco", True))
            desativar_risco = bool(payload.get("desativar_risco", False))
            desativar_cfr = bool(payload.get("desativar_cfr", False))
            idioma_norm = normalizar_idioma(payload.get("idioma") or contexto.config.idioma)
            if desativar_risco:
                analisar_risco = False

            def executar_tarefa(emitir: Callable[[Dict[str, Any]], None]) -> Dict[str, Any]:
                resolvedor = contexto.composicao.criar_resolvedor_remoto(
                    notificador=lambda msg: None,
                    notificador_evento=emitir,
                    ssh_estrito=estrito_eff,
                )
                if not contexto.sessoes.registrar_resolvedor_em_voo(resolvedor):
                    raise PacoteInvalidoError("Servidor encerrado durante a operação.")
                try:
                    base_resolvida = resolvedor.resolver(
                        caminho=caminho_base,
                        chave_ssh=chave_base,
                        porta_ssh=porta_base,
                        senha_ssh=senha_base,
                    )
                    alvo_resolvido = resolvedor.resolver(
                        caminho=caminho_alvo,
                        chave_ssh=chave_alvo,
                        porta_ssh=porta_alvo,
                        senha_ssh=senha_alvo,
                    )

                    rotulo_base = mascarar_uri_ssh(caminho_base)
                    rotulo_alvo = mascarar_uri_ssh(caminho_alvo)

                    caso = contexto.composicao.criar_caso_comparar(
                        notificador=lambda msg: None,
                        notificador_evento=emitir,
                        desativar_auditoria=False,
                        resolvedor_remoto=resolvedor,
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
                        desativar_cfr=desativar_cfr,
                        perfil_ssh=perfil_geral,
                        perfil_ssh_base=perfil_base,
                        perfil_ssh_alvo=perfil_alvo,
                        idioma=idioma_norm,
                        caminho_auditoria=contexto.config.caminho_auditoria,
                    )
                    relatorio = caso.executar(params)
                except Exception:
                    contexto.sessoes.desregistrar_resolvedor_em_voo(resolvedor)
                    limpar_fn = getattr(resolvedor, "limpar", None)
                    if callable(limpar_fn):
                        limpar_fn()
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
                    limpar_fn = getattr(resolvedor, "limpar", None)
                    if callable(limpar_fn):
                        limpar_fn()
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

            caso = contexto.composicao.criar_caso_auditoria(caminho_auditoria=contexto.config.caminho_auditoria)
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
            perfil_ssh = str(payload.get("perfil_ssh") or "").strip() or None
            if not origem_local or (not destino_uri and not perfil_ssh):
                raise PacoteInvalidoError("Informe 'caminho_origem_local' e 'destino_remoto' (ou 'perfil_ssh').")

            origem_local = validar_caminho_local_confinado(
                contexto.config.raiz_local, origem_local, permitir_ssh=False
            )
            caminho_origem = Path(origem_local).expanduser().resolve()
            if not caminho_origem.is_file():
                raise ArquivoNaoEncontradoError(str(caminho_origem))

            chave_raw = payload.get("chave_ssh") or None
            porta_raw = parsear_porta_opcional(payload.get("porta_ssh"))
            ssh_estrito = bool(payload.get("ssh_estrito", False))

            destino_eff, chave_eff, porta_eff, _, estrito_eff = _resolver_ssh_com_perfil(
                destino_uri or None,
                perfil_ssh,
                str(chave_raw) if chave_raw else None,
                porta_raw,
                None,
                ssh_estrito,
            )

            destino = parsear_destino_ssh(
                destino_eff or "",
                chave_privada=chave_eff,
                porta_padrao=porta_eff,
            )
            if destino is None:
                raise PacoteInvalidoError("Destino remoto SSH inválido.")

            sha256_local, tamanho_bytes = calcular_sha256_streaming(caminho_origem)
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
                    "ssh_estrito": estrito_eff,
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
            perfil_ssh = str(payload.get("perfil_ssh") or "").strip() or None
            if not origem_local or (not destino_uri and not perfil_ssh):
                raise PacoteInvalidoError("Informe 'caminho_origem_local' e 'destino_remoto' (ou 'perfil_ssh').")

            origem_local = validar_caminho_local_confinado(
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
            sha_atual, _ = calcular_sha256_streaming(caminho_origem)
            if sha_atual != sha256_esperado:
                raise PacoteInvalidoError(
                    "O arquivo local foi alterado após a revisão (SHA-256 divergente). Gere novo preview."
                )

            chave_raw = payload.get("chave_ssh") or None
            porta_ssh = parsear_porta_opcional(payload.get("porta_ssh"))
            senha_ssh = payload.get("senha_ssh") or os.environ.get("SAFEPATCH_SSH_PASSWORD") or None
            ssh_estrito = bool(payload.get("ssh_estrito", False))

            destino_eff, chave_eff, porta_eff, senha_eff, estrito_eff = _resolver_ssh_com_perfil(
                destino_uri or None,
                perfil_ssh,
                str(chave_raw) if chave_raw else None,
                porta_ssh,
                senha_ssh,
                ssh_estrito,
            )

            criar_backup = bool(payload.get("criar_backup", True))
            verificar_integridade = bool(payload.get("verificar_integridade", True))

            def executar_deploy(emitir: Callable[[Dict[str, Any]], None]) -> Dict[str, Any]:
                caso = contexto.composicao.criar_caso_publicar(
                    caminho_auditoria=contexto.config.caminho_auditoria,
                    notificador=lambda msg: None,
                    notificador_evento=emitir,
                    ssh_estrito=estrito_eff,
                )
                return caso.executar(
                    caminho_origem_local=str(caminho_origem),
                    destino_uri=destino_eff or "",
                    chave_ssh=chave_eff,
                    porta_ssh=porta_eff,
                    senha_ssh=senha_eff,
                    criar_backup=criar_backup,
                    verificar_integridade=verificar_integridade,
                    sha256_esperado=sha256_esperado or None,
                )

            job_id = contexto.tarefas.iniciar(executar_deploy)
            self._enviar_json(HTTPStatus.ACCEPTED, {"status": "aceito", "job_id": job_id})

    return _SafePatchUIHandler
