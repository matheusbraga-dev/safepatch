import argparse
import inspect
import io
import json
import os
import sys
from typing import Any, Optional, Sequence

from safepatch import __version__
from safepatch.application.casos_de_uso import (
    CompararPacotesCasoDeUso,
    ConsultarAuditoriaCasoDeUso,
    ListarRemotoCasoDeUso,
    PublicarPacoteCasoDeUso,
)
from safepatch.application.dtos import ParametrosComparacao
from safepatch.config.configuracoes import CONFIGURACOES_PADRAO
from safepatch.domain.excecoes import PacoteInvalidoError, SafePatchError
from safepatch.domain.modelos import normalizar_nivel_risco
from safepatch.infrastructure.sistema_arquivos.escritor_atomico import escrever_arquivo_atomico
from safepatch.presentation.console import RenderizadorConsole
from safepatch.shared.sanitizacao import mascarar_uri_ssh


_SUBCOMANDOS_COMPARAR = ("comparar", "compare")
_SUBCOMANDOS_REMOTO = ("remoto", "remote")
_SUBCOMANDOS_PUBLICAR = ("publicar", "deploy")
_SUBCOMANDOS_AUDITORIA = ("auditoria", "audit")
_SUBCOMANDOS_MCP = ("mcp",)
_SUBCOMANDOS_UI = ("ui",)
_TODOS_SUBCOMANDOS = (
    _SUBCOMANDOS_COMPARAR
    + _SUBCOMANDOS_REMOTO
    + _SUBCOMANDOS_PUBLICAR
    + _SUBCOMANDOS_AUDITORIA
    + _SUBCOMANDOS_MCP
    + _SUBCOMANDOS_UI
)


def _deve_usar_cores_help(tokens: Optional[Sequence[str]] = None) -> bool:
    """Determina se o --help deve emitir códigos ANSI (TTY ativo e sem --no-color/NO_COLOR)."""
    if os.environ.get("NO_COLOR"):
        return False
    if tokens and "--no-color" in tokens:
        return False
    return hasattr(sys.stdout, "isatty") and sys.stdout.isatty()


class _FormatadorHelpColorido(argparse.RawDescriptionHelpFormatter):
    """Formatador de ajuda com grupos bem espaçados e destaque ANSI opcional."""

    def __init__(self, prog: str, usar_cores: bool = False):
        super().__init__(prog, max_help_position=34, width=100)
        self._usar_cores = usar_cores

    def _c(self, codigo: str, texto: str) -> str:
        if not self._usar_cores:
            return texto
        return f"\033[{codigo}m{texto}\033[0m"

    def start_section(self, heading: Optional[str]) -> None:
        if heading:
            heading = self._c("1;36", heading)
        super().start_section(heading)

    def _format_usage(self, usage: Optional[str], actions: Any, groups: Any, prefix: Optional[str]) -> str:
        texto = super()._format_usage(usage, actions, groups, prefix or "uso: ")
        if self._usar_cores and texto.startswith("uso: "):
            texto = self._c("1;34", "uso:") + texto[4:]
        return texto

    def _format_action_invocation(self, action: argparse.Action) -> str:
        texto = super()._format_action_invocation(action)
        if self._usar_cores and action.option_strings:
            return self._c("32", texto)
        if self._usar_cores and not action.option_strings:
            return self._c("33", texto)
        return texto

    def _fill_text(self, text: str, width: int, indent: str) -> str:
        if not self._usar_cores:
            return super()._fill_text(text, width, indent)
        linhas_coloridas = []
        for linha in text.splitlines(keepends=True):
            limpa = linha.lstrip()
            if limpa.startswith(("Comandos disponíveis", "Exemplos rápidos")):
                linhas_coloridas.append(self._c("1;36", linha.rstrip("\r\n")) + ("\n" if linha.endswith("\n") else ""))
            elif limpa.startswith("safepatch "):
                prefixo = linha[: len(linha) - len(limpa)]
                linhas_coloridas.append(prefixo + self._c("36", limpa.rstrip("\r\n")) + ("\n" if linha.endswith("\n") else ""))
            else:
                linhas_coloridas.append(linha)
        return "".join(linhas_coloridas)


def _criar_formatador_help(usar_cores: bool = False):
    return lambda prog: _FormatadorHelpColorido(prog, usar_cores=usar_cores)


_ARGPARSE_SUPORTA_COLOR = "color" in inspect.signature(argparse.ArgumentParser.__init__).parameters


def _novo_arg_parser(**kwargs: Any) -> argparse.ArgumentParser:
    """Instancia ArgumentParser mantendo o controle de cores unificado em _FormatadorHelpColorido."""
    if _ARGPARSE_SUPORTA_COLOR:
        kwargs.setdefault("color", False)
    return argparse.ArgumentParser(**kwargs)


def _adicionar_opcoes_comparacao(alvo: argparse._ActionsContainer, incluir_base_alvo: bool = True) -> None:
    if incluir_base_alvo:
        alvo.add_argument(
            "--base",
            metavar="<caminho>",
            required=False,
            help="Pacote, pasta compilada, código-fonte .java ou URI SSH base",
        )
        alvo.add_argument(
            "--alvo",
            metavar="<caminho>",
            required=False,
            help="Pacote, pasta compilada, código-fonte .java ou URI SSH alvo",
        )
    alvo.add_argument(
        "-f",
        "--filtro",
        metavar="<glob>",
        action="append",
        default=[],
        help="Incluir apenas arquivos/classes compatíveis (ex: '*UserDTO*'). Repetível.",
    )
    alvo.add_argument(
        "-i",
        "--ignorar",
        metavar="<glob>",
        action="append",
        default=[],
        help="Ignorar arquivos/padrões (ex: 'META-INF/*'). Repetível.",
    )
    alvo.add_argument(
        "-d",
        "--diff",
        action="store_true",
        help="Exibe diff estilo Git (com descompilação Java automática via CFR)",
    )
    alvo.add_argument(
        "--diff-arquivo",
        "--diff-file",
        metavar="<arq>",
        dest="diff_arquivo",
        help="Gera diff sob demanda apenas para um arquivo interno específico",
    )
    alvo.add_argument(
        "--fail-on-conflict",
        action="store_true",
        help="Encerra com código 2 se houver arquivos modificados (ideal para CI/CD)",
    )
    alvo.add_argument(
        "--com-commits",
        "--with-commits",
        action="store_true",
        dest="com_commits",
        help="Correlaciona arquivos alterados com os últimos commits no Git local",
    )
    alvo.add_argument(
        "--limite-commits",
        "--commits-limit",
        metavar="<n>",
        type=int,
        default=5,
        dest="limite_commits",
        help="Quantidade máxima de commits por arquivo com --com-commits (padrão: 5)",
    )
    alvo.add_argument(
        "--repo-git",
        "--git-repo",
        metavar="<pasta>",
        dest="repo_git",
        help="Caminho do repositório Git local (quando diferente de --alvo/diretório atual)",
    )
    alvo.add_argument(
        "--commits-por-linha",
        "--line-commits",
        action="store_true",
        dest="commits_por_linha",
        help="Exibe rastreabilidade linha a linha também em Markdown e Console (implica --com-commits)",
    )
    alvo.add_argument(
        "--sem-commits-por-linha",
        "--no-line-commits",
        action="store_true",
        dest="sem_commits_por_linha",
        help="Desativa rastreabilidade por linha inclusive nos relatórios HTML e JSON",
    )
    alvo.add_argument(
        "--url-repo-git",
        "--git-repo-url",
        metavar="<url>",
        dest="url_repo_git",
        help="URL web base do repositório Git para links de commits e MRs (sobrescreve origin)",
    )
    alvo.add_argument(
        "--analisar-risco",
        "--analyze-risk",
        action="store_true",
        dest="analisar_risco",
        help="Mantida por compatibilidade (análise profunda de risco já ativa por padrão; use --sem-risco para desativar)",
    )
    alvo.add_argument(
        "--sem-risco",
        "--no-risk",
        action="store_true",
        dest="sem_risco",
        help="Desativa completamente a análise de risco e impacto",
    )
    alvo.add_argument(
        "--falhar-em-risco",
        "--fail-on-risk",
        metavar="<nivel>",
        dest="fail_on_risk",
        help="Encerra com código 2 se o risco atingir o nível (baixo, medio, alto, critico)",
    )


def _adicionar_opcoes_exportacao(alvo: argparse._ActionsContainer, completo: bool = True) -> None:
    if completo:
        alvo.add_argument("-v", "--verbose", action="store_true", help="Lista todos os arquivos sem limite")
        alvo.add_argument(
            "--limite",
            metavar="<n>",
            type=int,
            default=CONFIGURACOES_PADRAO.limite_padrao_console,
            help=f"Máximo de itens no console (padrão: {CONFIGURACOES_PADRAO.limite_padrao_console})",
        )
        alvo.add_argument("--no-color", action="store_true", help="Desativa cores ANSI no terminal")
    alvo.add_argument(
        "-s",
        "--silencioso",
        "--quiet",
        "-q",
        action="store_true",
        dest="silencioso",
        help="Suprime mensagens informativas no terminal",
    )
    alvo.add_argument(
        "--json",
        metavar="<arq>",
        dest="caminho_json",
        help="Exporta relatório em JSON (use '-' para stdout)",
    )
    alvo.add_argument(
        "--json-stdout",
        action="store_true",
        dest="json_stdout",
        help="Emite JSON estruturado diretamente no stdout",
    )
    alvo.add_argument(
        "--eventos-progresso",
        "--progress-events",
        action="store_true",
        dest="eventos_progresso",
        help="Emite eventos de progresso NDJSON no stderr",
    )
    if completo:
        alvo.add_argument("--markdown", "--md", metavar="<arq>", dest="caminho_md", help="Exporta relatório em Markdown")
        alvo.add_argument("--html", metavar="<arq>", dest="caminho_html", help="Exporta dashboard HTML interativo offline")


def _adicionar_opcoes_ssh(alvo: argparse._ActionsContainer, incluir_exploracao: bool = True) -> None:
    alvo.add_argument("--chave-ssh", "--ssh-key", metavar="<arq>", dest="chave_ssh", help="Chave privada SSH (ex: ~/.ssh/id_rsa)")
    alvo.add_argument("--porta-ssh", "--ssh-port", metavar="<n>", type=int, dest="porta_ssh", help="Porta SSH (padrão: 22)")
    alvo.add_argument(
        "--senha-ssh",
        "--ssh-password",
        metavar="<senha>",
        dest="senha_ssh",
        help="Senha SSH (prefira a variável SAFEPATCH_SSH_PASSWORD)",
    )
    alvo.add_argument(
        "--ssh-estrito",
        "--strict-ssh",
        action="store_true",
        dest="ssh_estrito",
        help="Exige chave de host já presente em known_hosts (StrictHostKeyChecking=yes)",
    )
    if incluir_exploracao:
        alvo.add_argument(
            "--salvar-copia-local",
            "--dir-backup",
            metavar="<pasta>",
            dest="dir_copia_local",
            help="Salva cópia local do pacote remoto baixado",
        )
        alvo.add_argument(
            "--listar-remoto",
            "--list-remote",
            metavar="<uri>",
            dest="listar_remoto",
            help="Lista arquivos/pastas em servidor SSH remoto",
        )
        alvo.add_argument(
            "--navegar-remoto",
            "--browse-remote",
            metavar="<uri>",
            dest="navegar_remoto",
            help="Abre navegador interativo pelo teclado no servidor SSH",
        )


def _adicionar_opcoes_auditoria(alvo: argparse._ActionsContainer, incluir_listar: bool = True) -> None:
    alvo.add_argument("--sem-auditoria", "--no-audit", action="store_true", dest="sem_auditoria", help="Desativa gravação no log de auditoria")
    alvo.add_argument(
        "--arquivo-auditoria",
        "--audit-file",
        metavar="<arq>",
        dest="arquivo_auditoria",
        help="Caminho personalizado para o arquivo JSONL de auditoria",
    )
    if incluir_listar:
        alvo.add_argument(
            "--listar-auditoria",
            "--list-audit",
            action="store_true",
            dest="listar_auditoria",
            help="Exibe registros recentes de auditoria",
        )


def _normalizar_namespace(ns: argparse.Namespace) -> argparse.Namespace:
    """Garante todos os atributos esperados por executar_cli mesmo em subparsers."""
    defaults: dict[str, object] = {
        "base": None,
        "alvo": None,
        "filtro": [],
        "ignorar": [],
        "diff": False,
        "diff_arquivo": None,
        "silencioso": False,
        "eventos_progresso": False,
        "verbose": False,
        "limite": CONFIGURACOES_PADRAO.limite_padrao_console,
        "no_color": False,
        "caminho_json": None,
        "json_stdout": False,
        "caminho_md": None,
        "caminho_html": None,
        "fail_on_conflict": False,
        "chave_ssh": None,
        "porta_ssh": None,
        "senha_ssh": None,
        "ssh_estrito": False,
        "dir_copia_local": None,
        "listar_remoto": None,
        "navegar_remoto": None,
        "publicar": None,
        "sem_backup": False,
        "sem_verificacao": False,
        "sem_auditoria": False,
        "arquivo_auditoria": None,
        "listar_auditoria": False,
        "mcp": False,
        "mcp_raiz": None,
        "ui": False,
        "porta_ui": 0,
        "sem_navegador": False,
        "ui_raiz": None,
        "com_commits": False,
        "limite_commits": 5,
        "repo_git": None,
        "commits_por_linha": False,
        "sem_commits_por_linha": False,
        "url_repo_git": None,
        "analisar_risco": False,
        "sem_risco": False,
        "fail_on_risk": None,
    }
    for chave, valor_padrao in defaults.items():
        if not hasattr(ns, chave):
            setattr(ns, chave, valor_padrao)
    return ns


def _parsear_subcomando(tokens: Sequence[str], usar_cores_help: bool = False) -> Optional[argparse.Namespace]:
    """Interpreta subcomandos modernos mantendo compatibilidade com o fluxo único."""
    if not tokens:
        return None
    cmd = tokens[0]
    resto = list(tokens[1:])
    fmt_help = _criar_formatador_help(usar_cores=usar_cores_help)

    if cmd in _SUBCOMANDOS_COMPARAR:
        p = _novo_arg_parser(
            prog=f"safepatch {cmd}",
            add_help=False,
            formatter_class=fmt_help,
            description="Compara pacotes (.jar/.war/.zip), pastas compiladas ou código-fonte .java.",
            epilog=(
                "Exemplos:\n"
                f"  safepatch {cmd} app-v1.jar app-v2.jar -d\n"
                f"  safepatch {cmd} prod.jar src/main/java -f '*Service*' --html relatorio.html"
            ),
        )
        p.add_argument("-h", "--help", action="help", help="Exibe esta mensagem de ajuda e encerra")
        p.add_argument("base_pos", metavar="base", nargs="?", help="Caminho base (opcional se usar --base)")
        p.add_argument("alvo_pos", metavar="alvo", nargs="?", help="Caminho alvo (opcional se usar --alvo)")
        _adicionar_opcoes_comparacao(p.add_argument_group("Comparação e Filtros"), incluir_base_alvo=True)
        _adicionar_opcoes_exportacao(p.add_argument_group("Exibição e Exportação"), completo=True)
        _adicionar_opcoes_ssh(p.add_argument_group("Conexão Remota SSH"), incluir_exploracao=False)
        p.add_argument("--salvar-copia-local", "--dir-backup", metavar="<pasta>", dest="dir_copia_local", help="Salva cópia local do pacote remoto")
        _adicionar_opcoes_auditoria(p.add_argument_group("Auditoria"), incluir_listar=False)
        ns = p.parse_args(resto)
        if ns.base and getattr(ns, "base_pos", None) and not ns.alvo and not getattr(ns, "alvo_pos", None):
            ns.alvo = ns.base_pos
            ns.base_pos = None
        elif (ns.base and getattr(ns, "base_pos", None)) or (ns.alvo and getattr(ns, "alvo_pos", None)):
            p.error("não misture argumentos posicionais com --base/--alvo já informados.")
        ns.base = ns.base or getattr(ns, "base_pos", None)
        ns.alvo = ns.alvo or getattr(ns, "alvo_pos", None)
        return _normalizar_namespace(ns)

    if cmd in _SUBCOMANDOS_REMOTO:
        p = _novo_arg_parser(
            prog=f"safepatch {cmd}",
            add_help=False,
            formatter_class=fmt_help,
            description="Explora e lista pacotes em servidores remotos via SSH/SFTP.",
        )
        p.add_argument("-h", "--help", action="help", help="Exibe esta mensagem de ajuda e encerra")
        sub = p.add_subparsers(dest="acao_remota", metavar="<ação>")
        extra_cor: dict[str, Any] = {"color": False} if _ARGPARSE_SUPORTA_COLOR else {}
        for acao, ajuda in (("listar", "Lista arquivos e pastas remotas"), ("list", "Alias para listar")):
            sp = sub.add_parser(acao, add_help=False, formatter_class=fmt_help, help=ajuda, **extra_cor)
            sp.add_argument("-h", "--help", action="help", help="Exibe esta mensagem de ajuda e encerra")
            sp.add_argument("uri", metavar="<uri>", help="Destino SSH (ex: usuario@servidor:/opt/app)")
            _adicionar_opcoes_ssh(sp, incluir_exploracao=False)
            _adicionar_opcoes_exportacao(sp, completo=False)
        for acao, ajuda in (("navegar", "Navegador interativo pelo teclado"), ("browse", "Alias para navegar")):
            sp = sub.add_parser(acao, add_help=False, formatter_class=fmt_help, help=ajuda, **extra_cor)
            sp.add_argument("-h", "--help", action="help", help="Exibe esta mensagem de ajuda e encerra")
            sp.add_argument("uri", metavar="<uri>", help="Destino SSH (ex: usuario@servidor:/opt/app)")
            _adicionar_opcoes_ssh(sp, incluir_exploracao=False)
            _adicionar_opcoes_exportacao(sp, completo=False)
        ns = p.parse_args(resto)
        if not getattr(ns, "acao_remota", None):
            p.print_help(sys.stderr)
            raise SystemExit(2)
        if ns.acao_remota in ("listar", "list"):
            ns.listar_remoto = ns.uri
        else:
            ns.navegar_remoto = ns.uri
        return _normalizar_namespace(ns)

    if cmd in _SUBCOMANDOS_PUBLICAR:
        p = _novo_arg_parser(
            prog=f"safepatch {cmd}",
            add_help=False,
            formatter_class=fmt_help,
            description="Publica pacote local em servidor SSH com backup .bak, validação SHA-256 e rollback automático.",
            epilog=f"Exemplo:\n  safepatch {cmd} ./dist/app.jar deploy@servidor:/opt/app/app.jar",
        )
        p.add_argument("-h", "--help", action="help", help="Exibe esta mensagem de ajuda e encerra")
        p.add_argument("arquivo_local", metavar="<arquivo_local>", help="Pacote local aprovado para envio")
        p.add_argument("destino_remoto", metavar="<destino_remoto>", help="Destino SSH (ex: deploy@srv:/opt/app.jar)")
        p.add_argument("--sem-backup", "--no-backup", action="store_true", dest="sem_backup", help="Não cria cópia .bak antes do deploy")
        p.add_argument("--sem-verificacao", "--no-verify", action="store_true", dest="sem_verificacao", help="Desativa validação SHA-256 pós-deploy")
        _adicionar_opcoes_ssh(p.add_argument_group("Conexão Remota SSH"), incluir_exploracao=False)
        _adicionar_opcoes_auditoria(p.add_argument_group("Auditoria"), incluir_listar=False)
        _adicionar_opcoes_exportacao(p.add_argument_group("Saída"), completo=False)
        ns = p.parse_args(resto)
        ns.publicar = [ns.arquivo_local, ns.destino_remoto]
        return _normalizar_namespace(ns)

    if cmd in _SUBCOMANDOS_AUDITORIA:
        p = _novo_arg_parser(
            prog=f"safepatch {cmd}",
            add_help=False,
            formatter_class=fmt_help,
            description="Consulta os registros de auditoria e compliance (~/.safepatch/.auditoria.jsonl).",
        )
        p.add_argument("-h", "--help", action="help", help="Exibe esta mensagem de ajuda e encerra")
        p.add_argument("--limite", metavar="<n>", type=int, default=50, help="Quantidade máxima de registros (padrão: 50)")
        p.add_argument("--arquivo-auditoria", "--audit-file", metavar="<arq>", dest="arquivo_auditoria", help="Arquivo JSONL personalizado")
        p.add_argument("--json", metavar="<arq>", dest="caminho_json", help="Use '-' para emitir JSON no stdout")
        p.add_argument("--json-stdout", action="store_true", dest="json_stdout", help="Emite JSON no stdout")
        ns = p.parse_args(resto)
        ns.listar_auditoria = True
        return _normalizar_namespace(ns)

    if cmd in _SUBCOMANDOS_MCP:
        p = _novo_arg_parser(
            prog="safepatch mcp",
            add_help=False,
            formatter_class=fmt_help,
            description="Inicia o servidor MCP sobre stdio para integração com IDEs e agentes.",
        )
        p.add_argument("-h", "--help", action="help", help="Exibe esta mensagem de ajuda e encerra")
        p.add_argument("--mcp-raiz", "--mcp-root", metavar="<pasta>", dest="mcp_raiz", help="Diretório raiz permitido para leitura e relatórios")
        ns = p.parse_args(resto)
        ns.mcp = True
        return _normalizar_namespace(ns)

    if cmd in _SUBCOMANDOS_UI:
        p = _novo_arg_parser(
            prog="safepatch ui",
            add_help=False,
            formatter_class=fmt_help,
            description="Inicia a interface Web local (127.0.0.1) zero-dependências para comparar, navegar SSH e publicar.",
            epilog=(
                "Exemplos:\n"
                "  safepatch ui\n"
                "  safepatch ui --porta 8765 --sem-navegador\n"
                "  safepatch ui --base prod.jar --alvo src/main/java"
            ),
        )
        p.add_argument("-h", "--help", action="help", help="Exibe esta mensagem de ajuda e encerra")
        p.add_argument("--porta", "--port", metavar="<n>", type=int, default=0, dest="porta_ui", help="Porta HTTP em 127.0.0.1 (padrão: livre automática)")
        p.add_argument("--sem-navegador", "--no-browser", action="store_true", dest="sem_navegador", help="Não abre o navegador automaticamente")
        p.add_argument("--base", metavar="<caminho>", required=False, help="Pacote/pasta/URI SSH inicial Base")
        p.add_argument("--alvo", metavar="<caminho>", required=False, help="Pacote/pasta/URI SSH inicial Alvo")
        p.add_argument("--arquivo-auditoria", "--audit-file", metavar="<arq>", dest="arquivo_auditoria", help="Arquivo JSONL de auditoria personalizado")
        p.add_argument("--ui-raiz", "--ui-root", metavar="<pasta>", dest="ui_raiz", help="Diretório raiz permitido para navegação/leitura local na Web UI")
        ns = p.parse_args(resto)
        ns.ui = True
        return _normalizar_namespace(ns)

    return None


def criar_parser(usar_cores: Optional[bool] = None) -> argparse.ArgumentParser:
    """Cria e configura o analisador de argumentos principal (organizado e retrocompatível)."""
    cores_efetivas = _deve_usar_cores_help() if usar_cores is None else usar_cores
    parser = _novo_arg_parser(
        prog="safepatch",
        usage="safepatch <comando> [opções]\n       safepatch --base <base> --alvo <alvo> [opções]",
        add_help=False,
        formatter_class=_criar_formatador_help(usar_cores=cores_efetivas),
        description=(
            "SafePatch: Auditoria, Comparação e Publicação Segura de Pacotes (.jar, .war, .zip)\n\n"
            "Comandos disponíveis (use 'safepatch <comando> --help' para detalhes):\n"
            "  comparar (compare)   Compara pacotes, pastas compiladas ou código-fonte .java\n"
            "  remoto   (remote)    Lista ou navega diretórios remotos via SSH (listar | navegar)\n"
            "  publicar (deploy)    Envia pacote ao servidor com backup, SHA-256 e rollback\n"
            "  auditoria (audit)    Consulta o histórico oculto de auditoria (.auditoria.jsonl)\n"
            "  ui                   Abre a interface Web local interativa (127.0.0.1)\n"
            "  mcp                  Inicia o servidor MCP sobre stdio (requer safepatch[mcp])"
        ),
        epilog=(
            "Exemplos rápidos:\n"
            "  safepatch comparar app-v1.jar app-v2.jar -d\n"
            "  safepatch comparar prod.jar src/main/java -f '*UserDTO*' --html relatorio.html\n"
            "  safepatch remoto listar deploy@servidor:/opt/app\n"
            "  safepatch publicar dist/app.jar deploy@servidor:/opt/app/app.jar\n"
            "  safepatch auditoria --limite 20\n"
            "  safepatch ui\n"
            "  safepatch mcp --mcp-raiz ."
        ),
    )

    geral = parser.add_argument_group("Geral")
    geral.add_argument("-h", "--help", action="help", help="Exibe esta mensagem de ajuda e encerra")
    geral.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}", help="Exibe a versão do SafePatch e encerra")

    _adicionar_opcoes_comparacao(parser.add_argument_group("Comparação e Filtros"), incluir_base_alvo=True)
    _adicionar_opcoes_exportacao(parser.add_argument_group("Exibição e Exportação"), completo=True)
    _adicionar_opcoes_ssh(parser.add_argument_group("Conexão Remota SSH"), incluir_exploracao=True)

    grupo_pub = parser.add_argument_group("Publicação Segura (--publicar)")
    grupo_pub.add_argument(
        "--publicar",
        "--deploy",
        nargs=2,
        metavar=("<local>", "<remoto>"),
        dest="publicar",
        help="Publica pacote local no servidor remoto com backup e rollback SHA-256",
    )
    grupo_pub.add_argument("--sem-backup", "--no-backup", action="store_true", dest="sem_backup", help="Desativa backup remoto .bak antes do deploy")
    grupo_pub.add_argument("--sem-verificacao", "--no-verify", action="store_true", dest="sem_verificacao", help="Desativa validação SHA-256 pós-deploy")

    _adicionar_opcoes_auditoria(parser.add_argument_group("Auditoria"), incluir_listar=True)

    grupo_mcp = parser.add_argument_group("Servidor MCP (extra safepatch[mcp])")
    grupo_mcp.add_argument("--mcp", action="store_true", dest="mcp", help="Inicia servidor MCP sobre stdio")
    grupo_mcp.add_argument("--mcp-raiz", "--mcp-root", metavar="<pasta>", dest="mcp_raiz", help="Diretório raiz permitido no modo MCP")

    grupo_ui = parser.add_argument_group("Interface Web Local (safepatch ui)")
    grupo_ui.add_argument("--ui", action="store_true", dest="ui", help="Inicia a interface Web local em 127.0.0.1")
    grupo_ui.add_argument("--porta", "--port", metavar="<n>", type=int, default=0, dest="porta_ui", help="Porta HTTP local para --ui (padrão: automática)")
    grupo_ui.add_argument("--sem-navegador", "--no-browser", action="store_true", dest="sem_navegador", help="Não abre o navegador automaticamente com --ui")
    grupo_ui.add_argument("--ui-raiz", "--ui-root", metavar="<pasta>", dest="ui_raiz", help="Diretório raiz permitido para navegação/leitura local na Web UI")

    return parser


def executar_cli(argv: Optional[Sequence[str]] = None) -> int:
    """Executa o ciclo da CLI e retorna o código de saída apropriado (0, 1 ou 2)."""
    tokens = list(argv) if argv is not None else sys.argv[1:]
    if not tokens:
        sys.stderr.write(
            "Uso: safepatch <comando> [opções] | safepatch --base <base> --alvo <alvo> [opções]\n"
            "Comandos: comparar, remoto, publicar, auditoria, ui, mcp\n"
            "Execute 'safepatch --help' para ver todos os comandos e exemplos.\n"
        )
        return 2

    usar_cores_help = _deve_usar_cores_help(tokens)
    parser = criar_parser(usar_cores=usar_cores_help)
    try:
        if tokens[0] in _TODOS_SUBCOMANDOS:
            args = _parsear_subcomando(tokens, usar_cores_help=usar_cores_help)
        else:
            args = _normalizar_namespace(parser.parse_args(tokens))
    except SystemExit as err:
        return err.code if isinstance(err.code, int) else 0
    if args is None:
        return 2

    eh_stdout_json = args.json_stdout or (args.caminho_json and str(args.caminho_json).strip() == "-")
    senha_ssh_efetiva = args.senha_ssh or os.environ.get("SAFEPATCH_SSH_PASSWORD")

    # 0. Modo Servidor MCP (stdio puro)
    if args.mcp:
        from safepatch.presentation.mcp_server import executar_servidor_mcp
        return executar_servidor_mcp(raiz=args.mcp_raiz)

    # 0b. Modo Interface Web Local (127.0.0.1)
    if args.ui:
        from pathlib import Path as _Path
        from safepatch.presentation.ui import iniciar_servidor_ui
        try:
            raiz_ui = _Path(args.ui_raiz).expanduser().resolve() if args.ui_raiz else None
            return iniciar_servidor_ui(
                porta=args.porta_ui,
                abrir_navegador=not args.sem_navegador,
                base_inicial=args.base,
                alvo_inicial=args.alvo,
                raiz_local=raiz_ui,
                caminho_auditoria=args.arquivo_auditoria,
            )
        except (OSError, ValueError, OverflowError) as err:
            sys.stderr.write(f"Erro ao iniciar interface Web local: {err}\n")
            return 1

    # Configuração do canal de notificação textual
    def _notificador_nulo(msg: str) -> None:
        return None

    def _notificador_stderr(msg: str) -> None:
        sys.stderr.write(msg + "\n")

    def _notificador_stdout(msg: str) -> None:
        print(msg)

    if args.silencioso:
        notificador_texto = _notificador_nulo
    elif eh_stdout_json:
        notificador_texto = _notificador_stderr
    else:
        notificador_texto = _notificador_stdout

    # Configuração de streaming de eventos de progresso (NDJSON no stderr)
    def _evento_nulo(evento: dict) -> None:
        return None

    def _evento_stderr(evento: dict) -> None:
        sys.stderr.write(json.dumps(evento, ensure_ascii=False) + "\n")
        sys.stderr.flush()

    notificar_evento = _evento_stderr if args.eventos_progresso else _evento_nulo

    # 1. Modo de Consulta ao Histórico de Auditoria
    if args.listar_auditoria:
        caso_auditoria = ConsultarAuditoriaCasoDeUso(caminho_auditoria=args.arquivo_auditoria)
        historico = caso_auditoria.executar(limite=args.limite or 50)
        if eh_stdout_json:
            sys.stdout.write(json.dumps(historico, indent=2, ensure_ascii=False) + "\n")
        else:
            if not historico:
                print("Nenhum registro de auditoria encontrado.")
            else:
                print(f"=== HISTÓRICO DE AUDITORIA ({len(historico)} registros) ===")
                for reg in historico:
                    status = "OK" if reg.get("sucesso") else "FALHA"
                    operacao_nome = (reg.get("operacao") or "desconhecida").upper()
                    print(f"[{reg.get('timestamp')}] {reg.get('usuario')}@{reg.get('maquina')} - {operacao_nome} ({status})")
                    detalhes = reg.get("detalhes", {})
                    if "pacote_base" in detalhes:
                        print(f"    Base: {mascarar_uri_ssh(str(detalhes['pacote_base']))} | Alvo: {mascarar_uri_ssh(str(detalhes.get('pacote_alvo', '')))}")
                    if "total_modificados" in detalhes:
                        print(f"    Modificados: {detalhes['total_modificados']} | Conflitos: {detalhes.get('tem_conflitos')}")
                    if "origem_local" in detalhes:
                        print(f"    Origem: {detalhes['origem_local']} -> Remoto: {mascarar_uri_ssh(str(detalhes.get('destino_remoto', '')))}")
        return 0

    # 2. Modo de Exploração de Diretório Remoto SSH
    if args.listar_remoto:
        from safepatch.presentation.navegador_cli import NavegadorRemotoTerminal

        kwargs_listar: dict = {
            "notificador": notificador_texto,
            "notificador_evento": notificar_evento,
        }
        if args.ssh_estrito:
            from safepatch.infrastructure.remoto.resolvedor_ssh import ResolvedorCaminhoRemoto
            kwargs_listar["resolvedor_remoto"] = ResolvedorCaminhoRemoto(
                notificador=notificador_texto,
                notificador_evento=notificar_evento,
                ssh_estrito=True,
            )
        caso_listar = ListarRemotoCasoDeUso(**kwargs_listar)
        try:
            itens = caso_listar.executar(
                destino_uri=args.listar_remoto,
                chave_ssh=args.chave_ssh,
                porta_ssh=args.porta_ssh,
                senha_ssh=senha_ssh_efetiva,
            )
            if eh_stdout_json:
                resultado = {
                    "status": "sucesso",
                    "destino": mascarar_uri_ssh(args.listar_remoto),
                    "total": len(itens),
                    "itens": [item.to_dict() for item in itens],
                }
                sys.stdout.write(json.dumps(resultado, indent=2, ensure_ascii=False) + "\n")
            else:
                navegador = NavegadorRemotoTerminal(caso_listar.resolvedor_remoto)
                navegador.exibir_listagem(
                    destino_uri=args.listar_remoto,
                    chave_ssh=args.chave_ssh,
                    porta_ssh=args.porta_ssh,
                    senha_ssh=senha_ssh_efetiva,
                )
            return 0
        except Exception as err:
            msg_erro = mascarar_uri_ssh(str(err))
            if eh_stdout_json:
                sys.stdout.write(
                    json.dumps(
                        {"status": "erro", "tipo": type(err).__name__, "mensagem": msg_erro},
                        ensure_ascii=False,
                    )
                    + "\n"
                )
            else:
                print(f"Erro ao listar destino remoto: {msg_erro}")
            return 1

    # 3. Modo de Navegação Interativa no Terminal
    if args.navegar_remoto:
        from safepatch.presentation.navegador_cli import NavegadorRemotoTerminal

        kwargs_nav: dict = {
            "notificador": notificador_texto,
            "notificador_evento": notificar_evento,
        }
        if args.ssh_estrito:
            from safepatch.infrastructure.remoto.resolvedor_ssh import ResolvedorCaminhoRemoto
            kwargs_nav["resolvedor_remoto"] = ResolvedorCaminhoRemoto(
                notificador=notificador_texto,
                notificador_evento=notificar_evento,
                ssh_estrito=True,
            )
        caso_nav = ListarRemotoCasoDeUso(**kwargs_nav)
        navegador = NavegadorRemotoTerminal(caso_nav.resolvedor_remoto)
        try:
            selecionado = navegador.navegar_interativo(
                destino_uri=args.navegar_remoto,
                chave_ssh=args.chave_ssh,
                porta_ssh=args.porta_ssh,
                senha_ssh=senha_ssh_efetiva,
            )
            if selecionado:
                if eh_stdout_json:
                    sys.stdout.write(
                        json.dumps({"status": "sucesso", "selecionado": selecionado}, ensure_ascii=False)
                        + "\n"
                    )
            return 0
        except Exception as err:
            if eh_stdout_json:
                sys.stdout.write(
                    json.dumps(
                        {"status": "erro", "tipo": type(err).__name__, "mensagem": mascarar_uri_ssh(str(err))},
                        ensure_ascii=False,
                    )
                    + "\n"
                )
            else:
                print(f"Erro na navegação remota: {mascarar_uri_ssh(str(err))}")
            return 1

    # 4. Modo de Publicação / Deploy Reverso Seguro (Passo 6)
    if args.publicar:
        arquivo_local, destino_remoto = args.publicar[0], args.publicar[1]
        kwargs_pub: dict = {
            "desativar_auditoria": args.sem_auditoria,
            "caminho_auditoria": args.arquivo_auditoria,
            "notificador": notificador_texto,
            "notificador_evento": notificar_evento,
        }
        if args.ssh_estrito:
            from safepatch.infrastructure.remoto.resolvedor_ssh import ResolvedorCaminhoRemoto
            kwargs_pub["resolvedor_remoto"] = ResolvedorCaminhoRemoto(
                notificador=notificador_texto,
                notificador_evento=notificar_evento,
                ssh_estrito=True,
            )
        caso_publicar = PublicarPacoteCasoDeUso(**kwargs_pub)
        try:
            resultado_deploy = caso_publicar.executar(
                caminho_origem_local=arquivo_local,
                destino_uri=destino_remoto,
                chave_ssh=args.chave_ssh,
                porta_ssh=args.porta_ssh,
                senha_ssh=senha_ssh_efetiva,
                criar_backup=not args.sem_backup,
                verificar_integridade=not args.sem_verificacao,
            )
            if eh_stdout_json:
                sys.stdout.write(json.dumps(resultado_deploy, indent=2, ensure_ascii=False) + "\n")
            else:
                print("\n[OK] Publicação remota concluída com sucesso!")
                print(f"    Origem:   {resultado_deploy['origem_local']}")
                print(f"    Destino:  {resultado_deploy['destino_remoto']}")
                if resultado_deploy.get("backup_remoto"):
                    print(f"    Backup:   {resultado_deploy['backup_remoto']}")
                print(f"    SHA-256:  {resultado_deploy['sha256']}")
            return 0
        except Exception as err:
            msg_erro = mascarar_uri_ssh(str(err))
            if eh_stdout_json:
                sys.stdout.write(
                    json.dumps(
                        {"status": "erro", "tipo": type(err).__name__, "mensagem": msg_erro},
                        ensure_ascii=False,
                    )
                    + "\n"
                )
            else:
                print(f"Erro na publicação remota: {msg_erro}")
            return 1

    # Validação dos caminhos obrigatórios quando não for nenhum modo especial
    if not args.base or not args.alvo:
        if eh_stdout_json:
            sys.stdout.write(
                json.dumps(
                    {
                        "status": "erro",
                        "tipo": "ArgumentoObrigatorio",
                        "mensagem": "Os seguintes argumentos são obrigatórios: --base, --alvo",
                    },
                    ensure_ascii=False,
                )
                + "\n"
            )
            return 2
        try:
            parser.error("os seguintes argumentos são obrigatórios: --base, --alvo")
        except SystemExit as err:
            return err.code if isinstance(err.code, int) else 2

    kwargs_caso: dict = {
        "notificador": notificador_texto,
        "notificador_evento": notificar_evento,
        "desativar_auditoria": args.sem_auditoria,
    }
    if args.ssh_estrito:
        from safepatch.infrastructure.remoto.resolvedor_ssh import ResolvedorCaminhoRemoto
        kwargs_caso["resolvedor_remoto"] = ResolvedorCaminhoRemoto(
            notificador=notificador_texto,
            notificador_evento=notificar_evento,
            ssh_estrito=True,
        )
    caso_de_uso = CompararPacotesCasoDeUso(**kwargs_caso)

    # 2. Modo Diff Sob Demanda para Arquivo Único
    if args.diff_arquivo:
        try:
            resultado_diff = caso_de_uso.obter_diff_arquivo(
                caminho_base=args.base,
                caminho_alvo=args.alvo,
                caminho_interno=args.diff_arquivo,
                chave_ssh=args.chave_ssh,
                porta_ssh=args.porta_ssh,
                senha_ssh=senha_ssh_efetiva,
                desativar_auditoria=args.sem_auditoria,
                caminho_auditoria=args.arquivo_auditoria,
            )
        except SafePatchError as err:
            msg_erro = mascarar_uri_ssh(str(err))
            if eh_stdout_json:
                sys.stdout.write(
                    json.dumps(
                        {"status": "erro", "tipo": type(err).__name__, "mensagem": msg_erro},
                        ensure_ascii=False,
                    )
                    + "\n"
                )
            else:
                print(f"Erro: {msg_erro}")
            return 1
        except Exception as err:
            msg_erro = mascarar_uri_ssh(str(err))
            if eh_stdout_json:
                sys.stdout.write(
                    json.dumps(
                        {"status": "erro", "tipo": "ErroInesperado", "mensagem": msg_erro},
                        ensure_ascii=False,
                    )
                    + "\n"
                )
            else:
                print(f"Erro inesperado: {msg_erro}")
            return 1

        if eh_stdout_json:
            sys.stdout.write(json.dumps(resultado_diff, indent=2, ensure_ascii=False) + "\n")
            return 0
        elif args.caminho_json:
            escrever_arquivo_atomico(args.caminho_json, json.dumps(resultado_diff, indent=2, ensure_ascii=False))
            notificador_texto(f"[OK] Diff exportado para: {args.caminho_json}")
            return 0
        else:
            if resultado_diff["status"] == "inalterado":
                print(f"Arquivo '{resultado_diff['caminho']}' está inalterado.")
            else:
                from safepatch.shared.formatacao import formatar_diff_colorido
                is_tty = hasattr(sys.stdout, "isatty") and sys.stdout.isatty() and not args.no_color
                texto_colorido = formatar_diff_colorido(resultado_diff["linhas"], usar_cores=is_tty)
                if texto_colorido:
                    print(texto_colorido, end="" if texto_colorido.endswith("\n") else "\n")
            return 0

    # 3. Modo Comparação Completa de Pacotes
    caminho_json_efetivo = "-" if args.json_stdout else args.caminho_json
    from safepatch.infrastructure.remoto.uri_ssh import eh_destino_ssh as _eh_destino_ssh
    nome_exibicao_base = mascarar_uri_ssh(args.base) if _eh_destino_ssh(args.base) else None
    nome_exibicao_alvo = mascarar_uri_ssh(args.alvo) if _eh_destino_ssh(args.alvo) else None
    parametros = ParametrosComparacao(
        caminho_base=args.base,
        caminho_alvo=args.alvo,
        nome_exibicao_base=nome_exibicao_base,
        nome_exibicao_alvo=nome_exibicao_alvo,
        padroes_ignorar=args.ignorar,
        padroes_filtro=args.filtro,
        incluir_diff=args.diff,
        caminho_json=caminho_json_efetivo,
        caminho_md=args.caminho_md,
        caminho_html=args.caminho_html,
        chave_ssh=args.chave_ssh,
        porta_ssh=args.porta_ssh,
        senha_ssh=senha_ssh_efetiva,
        dir_copia_local=args.dir_copia_local,
        desativar_auditoria=args.sem_auditoria,
        caminho_auditoria=args.arquivo_auditoria,
        incluir_commits=args.com_commits,
        limite_commits=args.limite_commits,
        caminho_repo_git=args.repo_git,
        commits_por_linha=args.commits_por_linha,
        desativar_commits_por_linha=args.sem_commits_por_linha,
        url_repo_git=args.url_repo_git,
        analisar_risco=args.analisar_risco,
        desativar_risco=args.sem_risco,
        nivel_falha_risco=args.fail_on_risk,
    )

    try:
        relatorio = caso_de_uso.executar(parametros)
    except PacoteInvalidoError as err:
        msg_err = mascarar_uri_ssh(str(err))
        if eh_stdout_json:
            sys.stdout.write(
                json.dumps(
                    {"status": "erro", "tipo": type(err).__name__, "mensagem": msg_err},
                    ensure_ascii=False,
                )
                + "\n"
            )
        else:
            print(f"Erro: {msg_err}")
        return 1
    except SafePatchError as err:
        msg_err = mascarar_uri_ssh(str(err))
        if eh_stdout_json:
            sys.stdout.write(
                json.dumps(
                    {"status": "erro", "tipo": type(err).__name__, "mensagem": msg_err},
                    ensure_ascii=False,
                )
                + "\n"
            )
        else:
            print(f"Erro operacional: {msg_err}")
        return 1
    except Exception as err:
        msg_err = mascarar_uri_ssh(str(err))
        if eh_stdout_json:
            sys.stdout.write(
                json.dumps(
                    {"status": "erro", "tipo": "ErroInesperado", "mensagem": msg_err},
                    ensure_ascii=False,
                )
                + "\n"
            )
        else:
            print(f"Erro inesperado: {msg_err}")
        return 1

    # Renderiza o resultado no console se não estiver em modo JSON stdout
    if not eh_stdout_json and not args.silencioso:
        renderizador = RenderizadorConsole(
            usar_cores=not args.no_color,
            limite=args.limite,
            verbose=args.verbose,
            mostrar_diff=args.diff,
            caminho_base=mascarar_uri_ssh(args.base),
            caminho_alvo=mascarar_uri_ssh(args.alvo),
            mostrar_commits_por_linha=(args.commits_por_linha and not args.sem_commits_por_linha),
        )
        renderizador.renderizar(relatorio)

    # Códigos de saída para CI/CD
    if args.fail_on_risk and relatorio.risco is not None and relatorio.risco.atinge_nivel(args.fail_on_risk):
        if not eh_stdout_json and not args.silencioso:
            nivel_lim = normalizar_nivel_risco(args.fail_on_risk) or args.fail_on_risk
            print(
                f"\n[FALHA CI/CD] Risco geral '{relatorio.risco.nivel_geral.upper()}' "
                f"atingiu o limite '{nivel_lim.upper()}'."
            )
        return 2

    if args.fail_on_conflict and relatorio.tem_conflitos:
        if not eh_stdout_json and not args.silencioso:
            print(f"\n[FALHA CI/CD] {relatorio.total_modificados} conflito(s) detectado(s).")
        return 2

    return 0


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
