"""Analisador de argumentos, grupos temáticos, subcomandos e ajuda colorida da CLI."""

import argparse
import inspect
import os
import sys
from typing import Any, Optional, Sequence

from safepatch import __version__
from safepatch.config.configuracoes import CONFIGURACOES_PADRAO

_SUBCOMANDOS_COMPARAR = ("comparar", "compare")
_SUBCOMANDOS_REMOTO = ("remoto", "remote")
_SUBCOMANDOS_PUBLICAR = ("publicar", "deploy")
_SUBCOMANDOS_AUDITORIA = ("auditoria", "audit")
_SUBCOMANDOS_PERFIL = ("perfil", "profile")
_SUBCOMANDOS_MCP = ("mcp",)
_SUBCOMANDOS_UI = ("ui",)
_TODOS_SUBCOMANDOS = (
    _SUBCOMANDOS_COMPARAR
    + _SUBCOMANDOS_REMOTO
    + _SUBCOMANDOS_PUBLICAR
    + _SUBCOMANDOS_AUDITORIA
    + _SUBCOMANDOS_PERFIL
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


def _criar_formatador_help(usar_cores: bool = False) -> Any:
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
        "--sem-cfr",
        "--no-cfr",
        action="store_true",
        dest="sem_cfr",
        help="Desativa execução de CFR/Java na análise de risco, usando apenas parser binário puro-Python",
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
    alvo.add_argument(
        "--idioma",
        "--lang",
        metavar="<idioma>",
        dest="idioma",
        help="Idioma da interface/mensagens (pt-BR ou en-US; padrão: pt-BR)",
    )
    if completo:
        alvo.add_argument("--markdown", "--md", metavar="<arq>", dest="caminho_md", help="Exporta relatório em Markdown")
        alvo.add_argument("--html", metavar="<arq>", dest="caminho_html", help="Exporta dashboard HTML interativo offline")


def _adicionar_opcoes_ssh(
    alvo: argparse._ActionsContainer,
    incluir_exploracao: bool = True,
    incluir_perfis_comparacao: bool = False,
) -> None:
    alvo.add_argument(
        "--perfil",
        "--profile",
        metavar="<nome>",
        dest="perfil_ssh",
        help="Nome do perfil SSH salvo (~/.safepatch/perfis_ssh.json)",
    )
    if incluir_perfis_comparacao:
        alvo.add_argument(
            "--perfil-base",
            "--profile-base",
            metavar="<nome>",
            dest="perfil_base",
            help="Nome do perfil SSH salvo para resolver --base",
        )
        alvo.add_argument(
            "--perfil-alvo",
            "--profile-alvo",
            metavar="<nome>",
            dest="perfil_alvo",
            help="Nome do perfil SSH salvo para resolver --alvo",
        )
    alvo.add_argument("--chave-ssh", "--ssh-key", metavar="<arq>", dest="chave_ssh", help="Chave privada SSH (ex: ~/.ssh/id_rsa)")
    alvo.add_argument("--porta-ssh", "--ssh-port", metavar="<n>", type=int, dest="porta_ssh", help="Porta SSH (padrão: 22)")
    alvo.add_argument(
        "--senha-ssh",
        "--ssh-password",
        metavar="<senha>",
        dest="senha_ssh",
        help="Senha SSH (prefira --pedir-senha ou SAFEPATCH_SSH_PASSWORD)",
    )
    alvo.add_argument(
        "--pedir-senha",
        "--ask-password",
        action="store_true",
        dest="pedir_senha",
        help="Solicita a senha SSH no terminal sem expô-la no histórico de comandos",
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
        "idioma": None,
        "verbose": False,
        "limite": CONFIGURACOES_PADRAO.limite_padrao_console,
        "no_color": False,
        "caminho_json": None,
        "json_stdout": False,
        "caminho_md": None,
        "caminho_html": None,
        "fail_on_conflict": False,
        "perfil_ssh": None,
        "perfil_base": None,
        "perfil_alvo": None,
        "acao_perfil": None,
        "chave_ssh": None,
        "porta_ssh": None,
        "senha_ssh": None,
        "pedir_senha": False,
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
        "sem_cfr": False,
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
    extra_cor: dict[str, Any] = {"color": False} if _ARGPARSE_SUPORTA_COLOR else {}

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
        _adicionar_opcoes_ssh(
            p.add_argument_group("Conexão Remota SSH"),
            incluir_exploracao=False,
            incluir_perfis_comparacao=True,
        )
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
        for acao, ajuda in (("listar", "Lista arquivos e pastas remotas"), ("list", "Alias para listar")):
            sp = sub.add_parser(acao, add_help=False, formatter_class=fmt_help, help=ajuda, **extra_cor)
            sp.add_argument("-h", "--help", action="help", help="Exibe esta mensagem de ajuda e encerra")
            sp.add_argument("uri", metavar="<uri>", nargs="?", help="Destino SSH ou caminho remoto quando combinado com --perfil")
            _adicionar_opcoes_ssh(sp, incluir_exploracao=False)
            _adicionar_opcoes_exportacao(sp, completo=False)
        for acao, ajuda in (("navegar", "Navegador interativo pelo teclado"), ("browse", "Alias para navegar")):
            sp = sub.add_parser(acao, add_help=False, formatter_class=fmt_help, help=ajuda, **extra_cor)
            sp.add_argument("-h", "--help", action="help", help="Exibe esta mensagem de ajuda e encerra")
            sp.add_argument("uri", metavar="<uri>", nargs="?", help="Destino SSH ou caminho remoto quando combinado com --perfil")
            _adicionar_opcoes_ssh(sp, incluir_exploracao=False)
            _adicionar_opcoes_exportacao(sp, completo=False)
        ns = p.parse_args(resto)
        if not getattr(ns, "acao_remota", None):
            p.print_help(sys.stderr)
            raise SystemExit(2)
        if not ns.uri and not ns.perfil_ssh:
            p.error("informe <uri> ou --perfil <nome>.")
        destino_eff = ns.uri or ""
        if ns.acao_remota in ("listar", "list"):
            ns.listar_remoto = destino_eff
        else:
            ns.navegar_remoto = destino_eff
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
        p.add_argument("destino_remoto", metavar="<destino_remoto>", nargs="?", help="Destino SSH (ou caminho remoto com --perfil)")
        p.add_argument("--sem-backup", "--no-backup", action="store_true", dest="sem_backup", help="Não cria cópia .bak antes do deploy")
        p.add_argument("--sem-verificacao", "--no-verify", action="store_true", dest="sem_verificacao", help="Desativa validação SHA-256 pós-deploy")
        _adicionar_opcoes_ssh(p.add_argument_group("Conexão Remota SSH"), incluir_exploracao=False)
        _adicionar_opcoes_auditoria(p.add_argument_group("Auditoria"), incluir_listar=False)
        _adicionar_opcoes_exportacao(p.add_argument_group("Saída"), completo=False)
        ns = p.parse_args(resto)
        if not ns.destino_remoto and not ns.perfil_ssh:
            p.error("informe <destino_remoto> ou --perfil <nome>.")
        ns.publicar = [ns.arquivo_local, ns.destino_remoto or ""]
        return _normalizar_namespace(ns)

    if cmd in _SUBCOMANDOS_PERFIL:
        p = _novo_arg_parser(
            prog=f"safepatch {cmd}",
            add_help=False,
            formatter_class=fmt_help,
            description="Gerencia perfis SSH seguros (~/.safepatch/perfis_ssh.json) sem armazenar senhas em texto puro.",
        )
        p.add_argument("-h", "--help", action="help", help="Exibe esta mensagem de ajuda e encerra")
        sub = p.add_subparsers(dest="acao_perfil", metavar="<ação>")

        for acao, ajuda in (("listar", "Lista perfis SSH salvos"), ("list", "Alias para listar")):
            sp = sub.add_parser(acao, add_help=False, formatter_class=fmt_help, help=ajuda, **extra_cor)
            sp.add_argument("-h", "--help", action="help", help="Exibe esta mensagem de ajuda e encerra")
            _adicionar_opcoes_exportacao(sp, completo=False)

        for acao, ajuda in (("adicionar", "Salva ou atualiza um perfil SSH"), ("add", "Alias para adicionar")):
            sp = sub.add_parser(acao, add_help=False, formatter_class=fmt_help, help=ajuda, **extra_cor)
            sp.add_argument("-h", "--help", action="help", help="Exibe esta mensagem de ajuda e encerra")
            sp.add_argument("nome_pos", metavar="nome", nargs="?", help="Nome do perfil SSH (ex: prod)")
            sp.add_argument("--nome", "--name", dest="nome_perfil_arg", help="Nome do perfil SSH")
            sp.add_argument("--host", required=True, help="Hostname ou IP do servidor SSH")
            sp.add_argument("--usuario", "--user", dest="usuario_perfil", required=True, help="Usuário SSH")
            sp.add_argument("--porta", "--port", dest="porta_perfil", type=int, default=22, help="Porta SSH (padrão: 22)")
            sp.add_argument("--chave-ssh", "--ssh-key", dest="chave_perfil", help="Caminho para chave privada SSH")
            sp.add_argument("--caminho-padrao", "--remote-path", dest="caminho_padrao_perfil", help="Diretório remoto padrão")
            sp.add_argument(
                "--env-senha",
                "--password-env",
                dest="env_senha_perfil",
                help="Nome da variável de ambiente autorizada (SAFEPATCH_SSH_*) com a senha",
            )
            sp.add_argument("--descricao", "--description", dest="descricao_perfil", help="Descrição opcional do perfil")
            sp.add_argument("--ssh-estrito", "--strict-ssh", action="store_true", dest="ssh_estrito_perfil", help="Exige known_hosts (padrão: ativo)")
            sp.add_argument("--sem-ssh-estrito", "--no-strict-ssh", action="store_true", dest="sem_ssh_estrito_perfil", help="Permite StrictHostKeyChecking=accept-new")
            _adicionar_opcoes_exportacao(sp, completo=False)

        for acao, ajuda in (("remover", "Remove um perfil SSH salvo"), ("remove", "Alias para remover")):
            sp = sub.add_parser(acao, add_help=False, formatter_class=fmt_help, help=ajuda, **extra_cor)
            sp.add_argument("-h", "--help", action="help", help="Exibe esta mensagem de ajuda e encerra")
            sp.add_argument("nome_pos", metavar="nome", nargs="?", help="Nome do perfil SSH a remover")
            sp.add_argument("--nome", "--name", dest="nome_perfil_arg", help="Nome do perfil SSH a remover")
            _adicionar_opcoes_exportacao(sp, completo=False)

        ns = p.parse_args(resto)
        if not getattr(ns, "acao_perfil", None):
            p.print_help(sys.stderr)
            raise SystemExit(2)
        if ns.acao_perfil in ("adicionar", "add", "remover", "remove"):
            nome_escolhido = getattr(ns, "nome_perfil_arg", None) or getattr(ns, "nome_pos", None)
            if not nome_escolhido:
                p.error("informe o nome do perfil via argumento posicional ou --nome.")
            ns.nome_perfil_final = nome_escolhido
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
        p.add_argument("--idioma", "--lang", metavar="<idioma>", dest="idioma", help="Idioma da interface/mensagens (pt-BR ou en-US)")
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
        p.add_argument("--idioma", "--lang", metavar="<idioma>", dest="idioma", help="Idioma inicial da interface Web (pt-BR ou en-US)")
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
            "  perfil   (profile)   Gerencia perfis SSH seguros (~/.safepatch/perfis_ssh.json)\n"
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
            "  safepatch perfil listar\n"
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
    _adicionar_opcoes_ssh(
        parser.add_argument_group("Conexão Remota SSH"),
        incluir_exploracao=True,
        incluir_perfis_comparacao=True,
    )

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
