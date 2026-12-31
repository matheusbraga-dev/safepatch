"""Servidor HTTP local zero-dependências para a interface Web do SafePatch (fachada)."""

from http.server import ThreadingHTTPServer
from pathlib import Path
import threading
from typing import Optional
import webbrowser

from safepatch import __version__
from safepatch.config.configuracoes import CONFIGURACOES_PADRAO
from safepatch.presentation.ui.rotas_api import (
    DIRETORIO_ASSETS as _DIRETORIO_ASSETS,
    ConfiguracaoUI,
    ContextoAplicacaoUI as _ContextoAplicacaoUI,
    criar_handler as _criar_handler,
    resolver_capacidades_ambiente as _resolver_capacidades_ambiente,
)
from safepatch.presentation.ui.seguranca_http import (
    MAX_CORPO_JSON_BYTES as _MAX_CORPO_JSON_BYTES,
    calcular_sha256_streaming as _calcular_sha256_streaming,
    parsear_porta_opcional as _parsear_porta_opcional,
    validar_caminho_local_confinado as _validar_caminho_local_confinado,
)

__all__ = [
    "ConfiguracaoUI",
    "ServidorWebSafePatch",
    "criar_servidor_ui",
    "iniciar_servidor_ui",
    "_ContextoAplicacaoUI",
    "_DIRETORIO_ASSETS",
    "_MAX_CORPO_JSON_BYTES",
    "_calcular_sha256_streaming",
    "_criar_handler",
    "_parsear_porta_opcional",
    "_resolver_capacidades_ambiente",
    "_validar_caminho_local_confinado",
]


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
    idioma: str = CONFIGURACOES_PADRAO.idioma_padrao,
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
            idioma=idioma,
        )
    )


def iniciar_servidor_ui(
    porta: int = 0,
    abrir_navegador: bool = True,
    base_inicial: Optional[str] = None,
    alvo_inicial: Optional[str] = None,
    raiz_local: Optional[Path] = None,
    caminho_auditoria: Optional[Path] = None,
    idioma: str = CONFIGURACOES_PADRAO.idioma_padrao,
) -> int:
    """Inicia a Web UI em 127.0.0.1, abre o navegador se solicitado e aguarda Ctrl+C."""
    servidor = criar_servidor_ui(
        porta=porta,
        base_inicial=base_inicial,
        alvo_inicial=alvo_inicial,
        raiz_local=raiz_local,
        caminho_auditoria=caminho_auditoria,
        abrir_navegador=abrir_navegador,
        idioma=idioma,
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
