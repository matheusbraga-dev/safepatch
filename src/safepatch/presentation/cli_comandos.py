"""Orquestradores de comandos da CLI do SafePatch."""

import argparse
import getpass
import inspect
import json
import os
import sys
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Sequence, Tuple

from safepatch.application.casos_de_uso import (
    CompararPacotesCasoDeUso,
    ConsultarAuditoriaCasoDeUso,
    GerenciarPerfisSSHCasoDeUso,
    ListarRemotoCasoDeUso,
    PublicarPacoteCasoDeUso,
)
from safepatch.application.dtos import ParametrosComparacao, ParametrosPerfilSSH
from safepatch.composicao import ContextoComposicao
from safepatch.domain.excecoes import PacoteInvalidoError, SafePatchError
from safepatch.domain.modelos import normalizar_nivel_risco
from safepatch.infrastructure.remoto.uri_ssh import eh_destino_ssh
from safepatch.infrastructure.sistema_arquivos.escritor_atomico import escrever_arquivo_atomico
from safepatch.presentation.cli_parser import (
    _TODOS_SUBCOMANDOS,
    _deve_usar_cores_help,
    _normalizar_namespace,
    _parsear_subcomando,
    criar_parser,
)
from safepatch.presentation.console import RenderizadorConsole
from safepatch.shared.i18n import normalizar_idioma, traduzir
from safepatch.shared.sanitizacao import mascarar_uri_ssh, sanitizar_texto_console


def _emitir_json_erro(eh_stdout_json: bool, tipo: str, mensagem: str) -> None:
    """Emite erro estruturado no stdout JSON quando ativo."""
    if eh_stdout_json:
        sys.stdout.write(
            json.dumps({"status": "erro", "tipo": tipo, "mensagem": mensagem}, ensure_ascii=False) + "\n"
        )


def _obter_classes_fachada_cli() -> Any:
    """Resolve referência ao módulo fachada cli para preservar patches em testes."""
    from safepatch.presentation import cli as cli_facade

    return cli_facade


def _criar_caso_listar_remoto(
    ctx: ContextoComposicao,
    notificador_texto: Callable[[str], None],
    notificar_evento: Callable[[Dict[str, Any]], None],
    ssh_estrito: bool,
) -> ListarRemotoCasoDeUso:
    """Instancia ListarRemotoCasoDeUso respeitando patches em cli.ListarRemotoCasoDeUso e ResolvedorCaminhoRemoto."""
    cli_mod = _obter_classes_fachada_cli()
    cls_listar = getattr(cli_mod, "ListarRemotoCasoDeUso", ListarRemotoCasoDeUso)
    if cls_listar is not ListarRemotoCasoDeUso:
        kwargs: Dict[str, Any] = {
            "notificador": notificador_texto,
            "notificador_evento": notificar_evento,
        }
        if ssh_estrito:
            kwargs["resolvedor_remoto"] = ctx.criar_resolvedor_remoto(
                notificador=notificador_texto,
                notificador_evento=notificar_evento,
                ssh_estrito=True,
            )
        return cls_listar(**kwargs)
    return ctx.criar_caso_listar_remoto(
        notificador=notificador_texto,
        notificador_evento=notificar_evento,
        ssh_estrito=ssh_estrito,
    )


def _executar_subcomando_perfil(
    args: argparse.Namespace,
    ctx: ContextoComposicao,
    eh_stdout_json: bool,
    idioma_norm: str,
) -> int:
    """Executa ações de gerenciamento de perfis SSH (`perfil listar|adicionar|remover`)."""
    caso_perfis: GerenciarPerfisSSHCasoDeUso = ctx.criar_caso_perfis_ssh()
    acao = args.acao_perfil

    if acao in ("listar", "list"):
        perfis_pub = caso_perfis.listar_publicos()
        if eh_stdout_json:
            sys.stdout.write(
                json.dumps(
                    {
                        "status": "sucesso",
                        "total": len(perfis_pub),
                        "perfis": perfis_pub,
                    },
                    indent=2,
                    ensure_ascii=False,
                )
                + "\n"
            )
        else:
            if not perfis_pub:
                print(
                    traduzir(
                        "perfil_lista_vazia",
                        idioma_norm,
                        caminho=str(getattr(caso_perfis.repositorio, "caminho_arquivo", "~/.safepatch/perfis_ssh.json")),
                    )
                )
            else:
                print(traduzir("perfil_cabecalho", idioma_norm, total=len(perfis_pub)))
                for p in perfis_pub:
                    nome_limpo = sanitizar_texto_console(str(p.get("nome", "")))
                    usuario_limpo = sanitizar_texto_console(str(p.get("usuario", "")))
                    host_limpo = sanitizar_texto_console(str(p.get("host", "")))
                    porta = p.get("porta", 22)
                    cam_limpo = sanitizar_texto_console(str(p.get("caminho_padrao", "/")))
                    estrito_txt = "ssh-estrito" if p.get("ssh_estrito") else "accept-new"
                    extras: list[str] = [estrito_txt]
                    if p.get("chave_ssh"):
                        extras.append(f"chave={sanitizar_texto_console(str(p['chave_ssh']))}")
                    if p.get("env_senha"):
                        status_env = "definida" if p.get("env_definida") else "ausente"
                        extras.append(f"env={sanitizar_texto_console(str(p['env_senha']))}({status_env})")
                    print(f"  - {nome_limpo}: {usuario_limpo}@{host_limpo}:{porta}{cam_limpo} [{', '.join(extras)}]")
        return 0

    if acao in ("adicionar", "add"):
        ssh_estrito_val = False if getattr(args, "sem_ssh_estrito_perfil", False) else True
        dados = ParametrosPerfilSSH(
            nome=args.nome_perfil_final,
            host=args.host,
            usuario=args.usuario_perfil,
            porta=args.porta_perfil,
            chave_ssh=args.chave_perfil,
            caminho_padrao=args.caminho_padrao_perfil,
            ssh_estrito=ssh_estrito_val,
            env_senha=args.env_senha_perfil,
            descricao=getattr(args, "descricao_perfil", None),
        )
        try:
            salvo = caso_perfis.salvar(dados)
            pub = caso_perfis.para_dict_publico(salvo)
            if eh_stdout_json:
                sys.stdout.write(
                    json.dumps({"status": "sucesso", "perfil": pub}, indent=2, ensure_ascii=False) + "\n"
                )
            else:
                print(
                    traduzir(
                        "perfil_salvo",
                        idioma_norm,
                        nome=sanitizar_texto_console(salvo.nome),
                        caminho=str(getattr(caso_perfis.repositorio, "caminho_arquivo", "~/.safepatch/perfis_ssh.json")),
                    )
                )
                if not salvo.chave_ssh and not salvo.env_senha:
                    print(traduzir("perfil_dica_senha", idioma_norm))
            return 0
        except (PacoteInvalidoError, ValueError) as err:
            msg = mascarar_uri_ssh(str(err))
            if eh_stdout_json:
                _emitir_json_erro(True, type(err).__name__, msg)
            else:
                print(traduzir("perfil_erro", idioma_norm, detalhe=sanitizar_texto_console(msg)))
            return 1

    if acao in ("remover", "remove"):
        try:
            removido = caso_perfis.remover(args.nome_perfil_final)
            if not removido:
                msg_nf = traduzir(
                    "perfil_nao_encontrado",
                    idioma_norm,
                    nome=sanitizar_texto_console(args.nome_perfil_final),
                )
                if eh_stdout_json:
                    _emitir_json_erro(True, "PerfilNaoEncontrado", msg_nf)
                else:
                    print(msg_nf)
                return 1
            if eh_stdout_json:
                sys.stdout.write(
                    json.dumps(
                        {"status": "sucesso", "removido": args.nome_perfil_final},
                        indent=2,
                        ensure_ascii=False,
                    )
                    + "\n"
                )
            else:
                print(
                    traduzir(
                        "perfil_removido",
                        idioma_norm,
                        nome=sanitizar_texto_console(args.nome_perfil_final),
                    )
                )
            return 0
        except (PacoteInvalidoError, ValueError) as err:
            msg = mascarar_uri_ssh(str(err))
            if eh_stdout_json:
                _emitir_json_erro(True, type(err).__name__, msg)
            else:
                print(traduzir("perfil_erro", idioma_norm, detalhe=sanitizar_texto_console(msg)))
            return 1

    return 2


def _combinar_credenciais_ssh(
    destino_ou_caminho: Optional[str],
    nome_perfil: Optional[str],
    chave_ssh: Optional[str],
    porta_ssh: Optional[int],
    senha_ssh: Optional[str],
    ssh_estrito: bool,
    caso_perfis: GerenciarPerfisSSHCasoDeUso,
) -> Tuple[Optional[str], Optional[str], Optional[int], Optional[str], bool]:
    """Resolve destino/credenciais de SSH via perfil salvo sem perder overrides explícitos."""
    if not nome_perfil:
        return destino_ou_caminho, chave_ssh, porta_ssh, senha_ssh, ssh_estrito
    uri_res, chave_res, porta_res, senha_res, estrito_res = caso_perfis.resolver_destino(
        nome_perfil,
        destino_ou_caminho=destino_ou_caminho,
        chave_ssh=chave_ssh,
        porta_ssh=porta_ssh,
        senha_ssh=senha_ssh,
    )
    return uri_res, chave_res, porta_res, senha_res, bool(ssh_estrito or estrito_res)


def _resolver_alvos_comparacao_detalhado(
    args: argparse.Namespace,
    senha_ssh_efetiva: Optional[str],
    ctx: ContextoComposicao,
) -> Tuple[
    Optional[str],
    Optional[str],
    Optional[str],
    Optional[int],
    Optional[str],
    Optional[str],
    Optional[int],
    Optional[str],
    bool,
]:
    """Resolve destinos e credenciais independentes para Base e Alvo via perfis SSH."""
    base_val: Optional[str] = args.base
    alvo_val: Optional[str] = args.alvo
    chave_base: Optional[str] = args.chave_ssh
    porta_base: Optional[int] = args.porta_ssh
    senha_base: Optional[str] = senha_ssh_efetiva
    chave_alvo: Optional[str] = args.chave_ssh
    porta_alvo: Optional[int] = args.porta_ssh
    senha_alvo: Optional[str] = senha_ssh_efetiva
    estrito_val: bool = bool(args.ssh_estrito)

    perfil_geral = getattr(args, "perfil_ssh", None)
    perfil_base = getattr(args, "perfil_base", None)
    perfil_alvo = getattr(args, "perfil_alvo", None)

    if not (perfil_geral or perfil_base or perfil_alvo):
        return (
            base_val,
            alvo_val,
            chave_base,
            porta_base,
            senha_base,
            chave_alvo,
            porta_alvo,
            senha_alvo,
            estrito_val,
        )

    caso_perfis = ctx.criar_caso_perfis_ssh()

    if perfil_base:
        base_val, chave_base, porta_base, senha_base, estrito_b = _combinar_credenciais_ssh(
            base_val, perfil_base, chave_base, porta_base, senha_base, estrito_val, caso_perfis
        )
        estrito_val = bool(estrito_val or estrito_b)

    if perfil_alvo:
        alvo_val, chave_alvo, porta_alvo, senha_alvo, estrito_a = _combinar_credenciais_ssh(
            alvo_val, perfil_alvo, chave_alvo, porta_alvo, senha_alvo, estrito_val, caso_perfis
        )
        estrito_val = bool(estrito_val or estrito_a)

    if perfil_geral:
        if not base_val and not perfil_base:
            base_val, chave_base, porta_base, senha_base, estrito_b = _combinar_credenciais_ssh(
                None, perfil_geral, chave_base, porta_base, senha_base, estrito_val, caso_perfis
            )
            estrito_val = bool(estrito_val or estrito_b)
        elif not alvo_val and not perfil_alvo:
            alvo_val, chave_alvo, porta_alvo, senha_alvo, estrito_a = _combinar_credenciais_ssh(
                None, perfil_geral, chave_alvo, porta_alvo, senha_alvo, estrito_val, caso_perfis
            )
            estrito_val = bool(estrito_val or estrito_a)
        else:
            base_local = bool(base_val and not eh_destino_ssh(base_val) and Path(base_val).expanduser().exists())
            alvo_local = bool(alvo_val and not eh_destino_ssh(alvo_val) and Path(alvo_val).expanduser().exists())
            if not base_local and not perfil_base:
                base_val, chave_base, porta_base, senha_base, estrito_b = _combinar_credenciais_ssh(
                    base_val, perfil_geral, chave_base, porta_base, senha_base, estrito_val, caso_perfis
                )
                estrito_val = bool(estrito_val or estrito_b)
            if not alvo_local and not perfil_alvo:
                alvo_val, chave_alvo, porta_alvo, senha_alvo, estrito_a = _combinar_credenciais_ssh(
                    alvo_val, perfil_geral, chave_alvo, porta_alvo, senha_alvo, estrito_val, caso_perfis
                )
                estrito_val = bool(estrito_val or estrito_a)

    return (
        base_val,
        alvo_val,
        chave_base,
        porta_base,
        senha_base,
        chave_alvo,
        porta_alvo,
        senha_alvo,
        estrito_val,
    )


def _resolver_alvos_comparacao_com_perfis(
    args: argparse.Namespace,
    senha_ssh_efetiva: Optional[str],
    ctx: ContextoComposicao,
) -> Tuple[Optional[str], Optional[str], Optional[str], Optional[int], Optional[str], bool]:
    """Compatível com chamadores antigos retornando credenciais consolidadas."""
    (
        base_val,
        alvo_val,
        chave_base,
        porta_base,
        senha_base,
        chave_alvo,
        porta_alvo,
        senha_alvo,
        estrito_val,
    ) = _resolver_alvos_comparacao_detalhado(args, senha_ssh_efetiva, ctx)
    return (
        base_val,
        alvo_val,
        chave_base or chave_alvo,
        porta_base if porta_base is not None else porta_alvo,
        senha_base if senha_base is not None else senha_alvo,
        estrito_val,
    )


def executar_cli(argv: Optional[Sequence[str]] = None) -> int:
    """Executa o ciclo da CLI e retorna o código de saída apropriado (0, 1 ou 2)."""
    tokens = list(argv) if argv is not None else sys.argv[1:]
    if not tokens:
        sys.stderr.write(
            "Uso: safepatch <comando> [opções] | safepatch --base <base> --alvo <alvo> [opções]\n"
            "Comandos: comparar, remoto, publicar, perfil, auditoria, ui, mcp\n"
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

    eh_stdout_json = bool(args.json_stdout or (args.caminho_json and str(args.caminho_json).strip() == "-"))
    senha_ssh_efetiva = args.senha_ssh or os.environ.get("SAFEPATCH_SSH_PASSWORD")

    try:
        idioma_norm = normalizar_idioma(getattr(args, "idioma", None), estrito=True)
    except ValueError as err_idioma:
        if eh_stdout_json:
            _emitir_json_erro(True, "IdiomaInvalido", str(err_idioma))
        else:
            sys.stderr.write(f"Erro: {err_idioma}\n")
        return 2

    ctx = ContextoComposicao()

    # 0. Modo Servidor MCP (stdio puro)
    if args.mcp:
        from safepatch.presentation.mcp_server import executar_servidor_mcp
        return executar_servidor_mcp(raiz=args.mcp_raiz)

    # 0b. Modo Interface Web Local (127.0.0.1)
    if args.ui:
        from safepatch.presentation.ui import iniciar_servidor_ui
        try:
            raiz_ui = Path(args.ui_raiz).expanduser().resolve() if args.ui_raiz else None
            kwargs_ui: Dict[str, Any] = {
                "porta": args.porta_ui,
                "abrir_navegador": not args.sem_navegador,
                "base_inicial": args.base,
                "alvo_inicial": args.alvo,
                "raiz_local": raiz_ui,
                "caminho_auditoria": args.arquivo_auditoria,
            }
            if getattr(args, "idioma", None) is not None and (
                "idioma" in inspect.signature(iniciar_servidor_ui).parameters
            ):
                kwargs_ui["idioma"] = idioma_norm
            return iniciar_servidor_ui(**kwargs_ui)
        except (OSError, ValueError, OverflowError) as err:
            sys.stderr.write(f"Erro ao iniciar interface Web local: {err}\n")
            return 1

    # 0c. Subcomando Perfis SSH
    if getattr(args, "acao_perfil", None):
        return _executar_subcomando_perfil(args, ctx, eh_stdout_json, idioma_norm)

    if getattr(args, "pedir_senha", False) and not senha_ssh_efetiva:
        try:
            senha_ssh_efetiva = getpass.getpass(
                traduzir("prompt_senha_ssh", idioma_norm),
                stream=sys.stderr,
            ) or None
        except (EOFError, KeyboardInterrupt):
            msg_cancel = traduzir("erro_leitura_senha", idioma_norm)
            if eh_stdout_json:
                _emitir_json_erro(True, "AutenticacaoSSHError", msg_cancel)
            else:
                sys.stderr.write(f"\n{msg_cancel}\n")
            return 1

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

    def _evento_nulo(evento: dict[str, Any]) -> None:
        return None

    def _evento_stderr(evento: dict[str, Any]) -> None:
        sys.stderr.write(json.dumps(evento, ensure_ascii=False) + "\n")
        sys.stderr.flush()

    notificar_evento = _evento_stderr if args.eventos_progresso else _evento_nulo

    # 1. Modo de Consulta ao Histórico de Auditoria
    if args.listar_auditoria:
        cli_mod = _obter_classes_fachada_cli()
        cls_aud = getattr(cli_mod, "ConsultarAuditoriaCasoDeUso", ConsultarAuditoriaCasoDeUso)
        caso_auditoria = (
            cls_aud(caminho_auditoria=args.arquivo_auditoria)
            if cls_aud is not ConsultarAuditoriaCasoDeUso
            else ctx.criar_caso_auditoria(caminho_auditoria=args.arquivo_auditoria)
        )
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
    if args.listar_remoto is not None:
        from safepatch.presentation.navegador_cli import NavegadorRemotoTerminal

        try:
            destino_rem, chave_eff, porta_eff, senha_eff, estrito_eff = _combinar_credenciais_ssh(
                args.listar_remoto,
                getattr(args, "perfil_ssh", None),
                args.chave_ssh,
                args.porta_ssh,
                senha_ssh_efetiva,
                bool(args.ssh_estrito),
                ctx.criar_caso_perfis_ssh(),
            )
            caso_listar = _criar_caso_listar_remoto(ctx, notificador_texto, notificar_evento, estrito_eff)
            itens = caso_listar.executar(
                destino_uri=destino_rem or "",
                chave_ssh=chave_eff,
                porta_ssh=porta_eff,
                senha_ssh=senha_eff,
            )
            if eh_stdout_json:
                resultado = {
                    "status": "sucesso",
                    "destino": mascarar_uri_ssh(destino_rem or ""),
                    "total": len(itens),
                    "itens": [item.to_dict() for item in itens],
                }
                sys.stdout.write(json.dumps(resultado, indent=2, ensure_ascii=False) + "\n")
            else:
                navegador = NavegadorRemotoTerminal(caso_listar.resolvedor_remoto)
                navegador.exibir_listagem(
                    destino_uri=destino_rem or "",
                    chave_ssh=chave_eff,
                    porta_ssh=porta_eff,
                    senha_ssh=senha_eff,
                )
            return 0
        except Exception as err:
            msg_erro = mascarar_uri_ssh(str(err))
            if eh_stdout_json:
                _emitir_json_erro(True, type(err).__name__, msg_erro)
            else:
                print(f"Erro ao listar destino remoto: {msg_erro}")
            return 1

    # 3. Modo de Navegação Interativa no Terminal
    if args.navegar_remoto is not None:
        from safepatch.presentation.navegador_cli import NavegadorRemotoTerminal

        try:
            destino_nav, chave_eff, porta_eff, senha_eff, estrito_eff = _combinar_credenciais_ssh(
                args.navegar_remoto,
                getattr(args, "perfil_ssh", None),
                args.chave_ssh,
                args.porta_ssh,
                senha_ssh_efetiva,
                bool(args.ssh_estrito),
                ctx.criar_caso_perfis_ssh(),
            )
            caso_nav = _criar_caso_listar_remoto(ctx, notificador_texto, notificar_evento, estrito_eff)
            navegador = NavegadorRemotoTerminal(caso_nav.resolvedor_remoto)
            selecionado = navegador.navegar_interativo(
                destino_uri=destino_nav or "",
                chave_ssh=chave_eff,
                porta_ssh=porta_eff,
                senha_ssh=senha_eff,
            )
            if selecionado and eh_stdout_json:
                sys.stdout.write(
                    json.dumps({"status": "sucesso", "selecionado": selecionado}, ensure_ascii=False) + "\n"
                )
            return 0
        except Exception as err:
            if eh_stdout_json:
                _emitir_json_erro(True, type(err).__name__, mascarar_uri_ssh(str(err)))
            else:
                print(f"Erro na navegação remota: {mascarar_uri_ssh(str(err))}")
            return 1

    # 4. Modo de Publicação / Deploy Reverso Seguro
    if args.publicar:
        arquivo_local, destino_remoto = args.publicar[0], args.publicar[1]
        try:
            destino_pub, chave_eff, porta_eff, senha_eff, estrito_eff = _combinar_credenciais_ssh(
                destino_remoto,
                getattr(args, "perfil_ssh", None),
                args.chave_ssh,
                args.porta_ssh,
                senha_ssh_efetiva,
                bool(args.ssh_estrito),
                ctx.criar_caso_perfis_ssh(),
            )
            cli_mod = _obter_classes_fachada_cli()
            cls_pub = getattr(cli_mod, "PublicarPacoteCasoDeUso", PublicarPacoteCasoDeUso)
            if cls_pub is not PublicarPacoteCasoDeUso:
                kwargs_pub: Dict[str, Any] = {
                    "desativar_auditoria": args.sem_auditoria,
                    "caminho_auditoria": args.arquivo_auditoria,
                    "notificador": notificador_texto,
                    "notificador_evento": notificar_evento,
                }
                if estrito_eff:
                    kwargs_pub["resolvedor_remoto"] = ctx.criar_resolvedor_remoto(
                        notificador=notificador_texto,
                        notificador_evento=notificar_evento,
                        ssh_estrito=True,
                    )
                caso_publicar = cls_pub(**kwargs_pub)
            else:
                caso_publicar = ctx.criar_caso_publicar(
                    desativar_auditoria=args.sem_auditoria,
                    caminho_auditoria=args.arquivo_auditoria,
                    notificador=notificador_texto,
                    notificador_evento=notificar_evento,
                    ssh_estrito=estrito_eff,
                )
            resultado_deploy = caso_publicar.executar(
                caminho_origem_local=arquivo_local,
                destino_uri=destino_pub or "",
                chave_ssh=chave_eff,
                porta_ssh=porta_eff,
                senha_ssh=senha_eff,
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
                _emitir_json_erro(True, type(err).__name__, msg_erro)
            else:
                print(f"Erro na publicação remota: {msg_erro}")
            return 1

    # Resolve eventuais perfis SSH informados na comparação
    try:
        (
            base_eff,
            alvo_eff,
            chave_base,
            porta_base,
            senha_base,
            chave_alvo,
            porta_alvo,
            senha_alvo,
            estrito_eff,
        ) = _resolver_alvos_comparacao_detalhado(args, senha_ssh_efetiva, ctx)
        chave_eff = chave_base or chave_alvo
        porta_eff = porta_base if porta_base is not None else porta_alvo
        senha_eff = senha_base if senha_base is not None else senha_alvo
    except Exception as err:
        msg_erro = mascarar_uri_ssh(str(err))
        if eh_stdout_json:
            _emitir_json_erro(True, type(err).__name__, msg_erro)
        else:
            print(f"Erro: {msg_erro}")
        return 1

    # Validação dos caminhos obrigatórios quando não for nenhum modo especial
    if not base_eff or not alvo_eff:
        if eh_stdout_json:
            _emitir_json_erro(
                True,
                "ArgumentoObrigatorio",
                "Os seguintes argumentos são obrigatórios: --base, --alvo",
            )
            return 2
        try:
            parser.error("os seguintes argumentos são obrigatórios: --base, --alvo")
        except SystemExit as err:
            return err.code if isinstance(err.code, int) else 2

    cli_mod = _obter_classes_fachada_cli()
    cls_comp = getattr(cli_mod, "CompararPacotesCasoDeUso", CompararPacotesCasoDeUso)
    if cls_comp is not CompararPacotesCasoDeUso:
        kwargs_caso: Dict[str, Any] = {
            "notificador": notificador_texto,
            "notificador_evento": notificar_evento,
            "desativar_auditoria": args.sem_auditoria,
        }
        if estrito_eff:
            kwargs_caso["resolvedor_remoto"] = ctx.criar_resolvedor_remoto(
                notificador=notificador_texto,
                notificador_evento=notificar_evento,
                ssh_estrito=True,
            )
        caso_de_uso = cls_comp(**kwargs_caso)
    else:
        caso_de_uso = ctx.criar_caso_comparar(
            notificador=notificador_texto,
            notificador_evento=notificar_evento,
            desativar_auditoria=args.sem_auditoria,
            ssh_estrito=estrito_eff,
        )

    # 2. Modo Diff Sob Demanda para Arquivo Único
    if args.diff_arquivo:
        try:
            resultado_diff = caso_de_uso.obter_diff_arquivo(
                caminho_base=base_eff,
                caminho_alvo=alvo_eff,
                caminho_interno=args.diff_arquivo,
                chave_ssh=chave_eff,
                porta_ssh=porta_eff,
                senha_ssh=senha_eff,
                chave_ssh_base=chave_base,
                porta_ssh_base=porta_base,
                senha_ssh_base=senha_base,
                chave_ssh_alvo=chave_alvo,
                porta_ssh_alvo=porta_alvo,
                senha_ssh_alvo=senha_alvo,
                desativar_auditoria=args.sem_auditoria,
                caminho_auditoria=args.arquivo_auditoria,
            )
        except SafePatchError as err:
            msg_erro = mascarar_uri_ssh(str(err))
            if eh_stdout_json:
                _emitir_json_erro(True, type(err).__name__, msg_erro)
            else:
                print(f"Erro: {msg_erro}")
            return 1
        except Exception as err:
            msg_erro = mascarar_uri_ssh(str(err))
            if eh_stdout_json:
                _emitir_json_erro(True, "ErroInesperado", msg_erro)
            else:
                print(f"Erro inesperado: {msg_erro}")
            return 1

        if eh_stdout_json:
            sys.stdout.write(json.dumps(resultado_diff, indent=2, ensure_ascii=False) + "\n")
            return 0
        if args.caminho_json:
            escrever_arquivo_atomico(args.caminho_json, json.dumps(resultado_diff, indent=2, ensure_ascii=False))
            notificador_texto(f"[OK] Diff exportado para: {args.caminho_json}")
            return 0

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
    nome_exibicao_base = mascarar_uri_ssh(base_eff) if eh_destino_ssh(base_eff) else None
    nome_exibicao_alvo = mascarar_uri_ssh(alvo_eff) if eh_destino_ssh(alvo_eff) else None
    parametros = ParametrosComparacao(
        caminho_base=base_eff,
        caminho_alvo=alvo_eff,
        nome_exibicao_base=nome_exibicao_base,
        nome_exibicao_alvo=nome_exibicao_alvo,
        padroes_ignorar=args.ignorar,
        padroes_filtro=args.filtro,
        incluir_diff=args.diff,
        caminho_json=caminho_json_efetivo,
        caminho_md=args.caminho_md,
        caminho_html=args.caminho_html,
        chave_ssh=chave_eff,
        porta_ssh=porta_eff,
        senha_ssh=senha_eff,
        chave_ssh_base=chave_base,
        porta_ssh_base=porta_base,
        senha_ssh_base=senha_base,
        chave_ssh_alvo=chave_alvo,
        porta_ssh_alvo=porta_alvo,
        senha_ssh_alvo=senha_alvo,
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
        perfil_ssh=getattr(args, "perfil_ssh", None),
        perfil_ssh_base=getattr(args, "perfil_base", None),
        perfil_ssh_alvo=getattr(args, "perfil_alvo", None),
        desativar_cfr=bool(getattr(args, "sem_cfr", False)),
        idioma=idioma_norm,
    )

    try:
        relatorio = caso_de_uso.executar(parametros)
    except PacoteInvalidoError as err:
        msg_err = mascarar_uri_ssh(str(err))
        if eh_stdout_json:
            _emitir_json_erro(True, type(err).__name__, msg_err)
        else:
            print(f"Erro: {msg_err}")
        return 1
    except SafePatchError as err:
        msg_err = mascarar_uri_ssh(str(err))
        if eh_stdout_json:
            _emitir_json_erro(True, type(err).__name__, msg_err)
        else:
            print(f"Erro operacional: {msg_err}")
        return 1
    except Exception as err:
        msg_err = mascarar_uri_ssh(str(err))
        if eh_stdout_json:
            _emitir_json_erro(True, "ErroInesperado", msg_err)
        else:
            print(f"Erro inesperado: {msg_err}")
        return 1

    if not eh_stdout_json and not args.silencioso:
        renderizador = RenderizadorConsole(
            usar_cores=not args.no_color,
            limite=args.limite,
            verbose=args.verbose,
            mostrar_diff=args.diff,
            caminho_base=mascarar_uri_ssh(base_eff),
            caminho_alvo=mascarar_uri_ssh(alvo_eff),
            mostrar_commits_por_linha=(args.commits_por_linha and not args.sem_commits_por_linha),
        )
        renderizador.renderizar(relatorio)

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
