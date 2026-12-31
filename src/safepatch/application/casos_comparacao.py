"""Caso de uso principal para comparação de pacotes, código-fonte e diffs sob demanda."""

import inspect
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, Union

from safepatch.application._provedores_padrao import (
    criar_analisador_risco_padrao,
    criar_auditor_padrao,
    criar_comparador_padrao,
    criar_exportador_html_padrao,
    criar_exportador_json_padrao,
    criar_exportador_md_padrao,
    criar_leitor_padrao,
    criar_motor_diff_padrao,
    criar_rastreador_git_padrao,
    criar_resolvedor_padrao,
)
from safepatch.application.dtos import ParametrosComparacao
from safepatch.domain.excecoes import ArquivoNaoEncontradoError, PacoteInvalidoError
from safepatch.domain.modelos import (
    RelatorioComparacao,
    ResumoRiscoPacote,
    normalizar_nivel_risco,
)
from safepatch.domain.protocolos import (
    ProtocoloAnalisadorRisco,
    ProtocoloAuditoria,
    ProtocoloComparador,
    ProtocoloDiferenciador,
    ProtocoloExportador,
    ProtocoloLeitor,
    ProtocoloRastreadorGit,
    ProtocoloResolvedorRemoto,
)
from safepatch.infrastructure.diff.motor_diff import (
    chamar_diferenciador_diff_adicionado,
    chamar_diferenciador_diff_modificado,
    chamar_diferenciador_diff_removido,
    chamar_diferenciador_obter_linhas,
)
from safepatch.shared.normalizador_java import (
    candidatos_caminho_interno,
    remover_prefixo_container_java,
    sao_codigos_java_equivalentes,
)
from safepatch.shared.sanitizacao import mascarar_uri_ssh

CaminhoPath = Union[str, Path]
_MAX_DIFF_PRECOMP_ENTRADA_BYTES = 2 * 1024 * 1024
_MAX_DIFF_PRECOMP_TOTAL_BYTES = 32 * 1024 * 1024
_MAX_CLASSES_PRE_AQUECIMENTO = 250


class CompararPacotesCasoDeUso:
    """Orquestra a leitura, confronto, enriquecimento e exportação de pacotes e diretórios."""

    def __init__(
        self,
        leitor: Optional[ProtocoloLeitor] = None,
        comparador_factory: Optional[Callable[..., ProtocoloComparador]] = None,
        exportador_json: Optional[ProtocoloExportador] = None,
        exportador_md: Optional[ProtocoloExportador] = None,
        exportador_html: Optional[ProtocoloExportador] = None,
        notificador: Optional[Callable[[str], None]] = None,
        notificador_evento: Optional[Callable[[Dict[str, Any]], None]] = None,
        motor_diff: Optional[ProtocoloDiferenciador] = None,
        resolvedor_remoto: Optional[ProtocoloResolvedorRemoto] = None,
        auditor: Optional[ProtocoloAuditoria] = None,
        desativar_auditoria: bool = False,
        rastreador_git: Optional[ProtocoloRastreadorGit] = None,
        analisador_risco: Optional[ProtocoloAnalisadorRisco] = None,
    ):
        self.leitor = leitor or criar_leitor_padrao()
        self.motor_diff = motor_diff or criar_motor_diff_padrao()
        self.comparador_factory = comparador_factory or (
            lambda ignorar, filtro: criar_comparador_padrao(
                ignorar=ignorar,
                filtro=filtro,
                diferenciador=self.motor_diff,
            )
        )
        self.exportador_json = exportador_json or criar_exportador_json_padrao(self.motor_diff)
        self.exportador_md = exportador_md or criar_exportador_md_padrao()
        self.exportador_html = exportador_html or criar_exportador_html_padrao()
        self.notificador = notificador or (lambda msg: None)
        self.notificador_evento = notificador_evento or (lambda evt: None)
        self.resolvedor_remoto = resolvedor_remoto or criar_resolvedor_padrao(
            notificador=self.notificador,
            notificador_evento=self.notificador_evento,
        )
        self.auditor = auditor if auditor is not None else (None if desativar_auditoria else criar_auditor_padrao())
        self.rastreador_git = rastreador_git or criar_rastreador_git_padrao(notificador=self.notificador)
        self.analisador_risco = analisador_risco or criar_analisador_risco_padrao(self.motor_diff)

    def _notificar_etapa(self, etapa: str, percentual: float, mensagem: str) -> None:
        """Emite notificação de texto e evento estruturado para a GUI."""
        self.notificador(mensagem)
        self.notificador_evento({
            "evento": "progresso",
            "etapa": etapa,
            "percentual": percentual,
            "mensagem": mensagem,
        })

    def executar(self, parametros: ParametrosComparacao) -> RelatorioComparacao:
        """Executa o ciclo completo de ingestão, comparação e exportação condicional."""
        if parametros.desativar_risco and parametros.nivel_falha_risco:
            raise PacoteInvalidoError(
                "Combinação inválida: não é permitido usar --sem-risco junto com --falhar-em-risco."
            )
        if parametros.nivel_falha_risco is not None and not normalizar_nivel_risco(parametros.nivel_falha_risco):
            raise PacoteInvalidoError(
                f"Nível de risco inválido para --falhar-em-risco: '{parametros.nivel_falha_risco}'. "
                "Use: baixo, medio, alto ou critico."
            )

        auditor: Optional[ProtocoloAuditoria] = None
        if not parametros.desativar_auditoria:
            if parametros.caminho_auditoria:
                auditor = criar_auditor_padrao(caminho_arquivo=parametros.caminho_auditoria)
            else:
                auditor = self.auditor

        try:
            chave_base = parametros.chave_ssh_base or parametros.chave_ssh
            porta_base = (
                parametros.porta_ssh_base
                if parametros.porta_ssh_base is not None
                else parametros.porta_ssh
            )
            senha_base = (
                parametros.senha_ssh_base
                if parametros.senha_ssh_base is not None
                else parametros.senha_ssh
            )
            chave_alvo = parametros.chave_ssh_alvo or parametros.chave_ssh
            porta_alvo = (
                parametros.porta_ssh_alvo
                if parametros.porta_ssh_alvo is not None
                else parametros.porta_ssh
            )
            senha_alvo = (
                parametros.senha_ssh_alvo
                if parametros.senha_ssh_alvo is not None
                else parametros.senha_ssh
            )
            with self.resolvedor_remoto as resolvedor:
                base_path = resolvedor.resolver(
                    caminho=parametros.caminho_base,
                    chave_ssh=chave_base,
                    porta_ssh=porta_base,
                    senha_ssh=senha_base,
                    dir_copia_local=parametros.dir_copia_local,
                )
                alvo_path = resolvedor.resolver(
                    caminho=parametros.caminho_alvo,
                    chave_ssh=chave_alvo,
                    porta_ssh=porta_alvo,
                    senha_ssh=senha_alvo,
                )

                self._notificar_etapa("inicio", 0.0, "Iniciando varredura dos pacotes...")

                # 1. Ingestão da base
                self._notificar_etapa("leitura_base", 20.0, f"Lendo pacote base: {base_path.name}...")
                inventario_base = self.leitor.mapear(base_path)

                # 2. Ingestão do alvo
                self._notificar_etapa("leitura_alvo", 50.0, f"Lendo pacote alvo: {alvo_path.name}...")
                inventario_alvo = self.leitor.mapear(alvo_path)

                # 3. Comparação de inventários
                self._notificar_etapa("comparacao", 75.0, "Analisando diferenças e detectando conflitos...")
                try:
                    comparador = self.comparador_factory(
                        tuple(parametros.padroes_ignorar), tuple(parametros.padroes_filtro)
                    )
                except TypeError:
                    factory_unaria: Any = self.comparador_factory
                    comparador = factory_unaria(tuple(parametros.padroes_ignorar))

                rotulo_base = (
                    mascarar_uri_ssh(parametros.nome_exibicao_base)
                    if parametros.nome_exibicao_base
                    else base_path.name
                )
                rotulo_alvo = (
                    mascarar_uri_ssh(parametros.nome_exibicao_alvo)
                    if parametros.nome_exibicao_alvo
                    else alvo_path.name
                )

                try:
                    relatorio = comparador.comparar(
                        nome_base=rotulo_base,
                        inventario_base=inventario_base,
                        nome_alvo=rotulo_alvo,
                        inventario_alvo=inventario_alvo,
                        caminho_base=base_path,
                        caminho_alvo=alvo_path,
                    )
                except TypeError:
                    relatorio = comparador.comparar(
                        nome_base=rotulo_base,
                        inventario_base=inventario_base,
                        nome_alvo=rotulo_alvo,
                        inventario_alvo=inventario_alvo,
                    )

                # 3b. Correlação opcional com histórico Git local (antes das exportações)
                rastreabilidade_habilitada = not parametros.desativar_commits_por_linha
                incluir_commits_efetivo = parametros.incluir_commits or (
                    parametros.commits_por_linha and rastreabilidade_habilitada
                )
                precisa_linhas = rastreabilidade_habilitada and (
                    parametros.commits_por_linha
                    or bool(parametros.caminho_html)
                    or bool(parametros.caminho_json)
                    or parametros.incluir_diff
                )

                if incluir_commits_efetivo and (
                    relatorio.modificados or relatorio.adicionados or relatorio.removidos
                ):
                    self._notificar_etapa("git", 82.0, "Correlacionando arquivos e trechos com histórico Git...")
                    caminhos_git = (
                        [m.caminho for m in relatorio.modificados]
                        + [a.caminho for a in relatorio.adicionados]
                        + [r.caminho for r in relatorio.removidos]
                    )
                    mapa_origens: Dict[str, str] = {}
                    for m in relatorio.modificados:
                        if m.alvo.caminho_origem:
                            mapa_origens[m.caminho] = m.alvo.caminho_origem
                    for a in relatorio.adicionados:
                        if a.caminho_origem:
                            mapa_origens[a.caminho] = a.caminho_origem
                    for r in relatorio.removidos:
                        if r.caminho_origem:
                            mapa_origens[r.caminho] = r.caminho_origem

                    pre_aquecer = getattr(self.motor_diff, "pre_aquecer_descompilacao", None)
                    if callable(pre_aquecer):
                        if relatorio.modificados:
                            pre_aquecer(base_path, [m.base.caminho for m in relatorio.modificados if not m.base.eh_fonte_java])
                            pre_aquecer(alvo_path, [m.alvo.caminho for m in relatorio.modificados if not m.alvo.eh_fonte_java])
                        if precisa_linhas and relatorio.adicionados:
                            pre_aquecer(alvo_path, [a.caminho for a in relatorio.adicionados if not a.eh_fonte_java])
                        if precisa_linhas and relatorio.removidos:
                            pre_aquecer(base_path, [r.caminho for r in relatorio.removidos if not r.eh_fonte_java])

                    diffs_git: Dict[str, Sequence[str]] = {}
                    bytes_precomp = 0

                    def _armazenar_diff_precomputado(chave: str, linhas_d: Sequence[str]) -> None:
                        nonlocal bytes_precomp
                        lista = list(linhas_d)
                        if parametros.incluir_diff:
                            relatorio.diffs_precomputados[chave] = lista
                            return
                        tam_est = sum(len(ln.encode("utf-8", errors="replace")) for ln in lista)
                        if (
                            tam_est <= _MAX_DIFF_PRECOMP_ENTRADA_BYTES
                            and bytes_precomp + tam_est <= _MAX_DIFF_PRECOMP_TOTAL_BYTES
                        ):
                            relatorio.diffs_precomputados[chave] = lista
                            bytes_precomp += tam_est

                    for m in relatorio.modificados:
                        if m.caminho in relatorio.diffs_precomputados:
                            diffs_git[m.caminho] = relatorio.diffs_precomputados[m.caminho]
                        else:
                            diff_linhas = chamar_diferenciador_diff_modificado(
                                self.motor_diff,
                                base_path,
                                alvo_path,
                                m.caminho,
                                caminho_interno_base=m.base.caminho,
                                caminho_interno_alvo=m.alvo.caminho,
                                caminho_origem_base=m.base.caminho_origem,
                                caminho_origem_alvo=m.alvo.caminho_origem,
                            )
                            diffs_git[m.caminho] = diff_linhas
                            _armazenar_diff_precomputado(m.caminho, diff_linhas)

                    if precisa_linhas:
                        for a in relatorio.adicionados:
                            if a.caminho in relatorio.diffs_precomputados:
                                diffs_git[a.caminho] = relatorio.diffs_precomputados[a.caminho]
                            else:
                                diff_linhas = chamar_diferenciador_diff_adicionado(
                                    self.motor_diff,
                                    alvo_path,
                                    a.caminho,
                                    caminho_origem=a.caminho_origem,
                                )
                                diffs_git[a.caminho] = diff_linhas
                                _armazenar_diff_precomputado(a.caminho, diff_linhas)

                        for r in relatorio.removidos:
                            if r.caminho in relatorio.diffs_precomputados:
                                diffs_git[r.caminho] = relatorio.diffs_precomputados[r.caminho]
                            else:
                                diff_linhas = chamar_diferenciador_diff_removido(
                                    self.motor_diff,
                                    base_path,
                                    r.caminho,
                                    caminho_origem=r.caminho_origem,
                                )
                                diffs_git[r.caminho] = diff_linhas
                                _armazenar_diff_precomputado(r.caminho, diff_linhas)

                    kwargs_git: Dict[str, Any] = {
                        "caminhos": caminhos_git,
                        "caminho_repo": parametros.caminho_repo_git,
                        "caminhos_referencia": (alvo_path, base_path),
                        "limite_commits": parametros.limite_commits,
                        "mapa_origens": mapa_origens,
                    }
                    if diffs_git:
                        kwargs_git["diffs_por_arquivo"] = diffs_git

                    sig_git = inspect.signature(self.rastreador_git.obter_commits_arquivos).parameters
                    aceita_kwargs_git = any(
                        p.kind == inspect.Parameter.VAR_KEYWORD for p in sig_git.values()
                    )
                    if aceita_kwargs_git or "rastreabilidade_saida" in sig_git:
                        kwargs_git["rastreabilidade_saida"] = (
                            relatorio.rastreabilidade_por_arquivo if precisa_linhas else None
                        )
                    if aceita_kwargs_git or "url_repo" in sig_git:
                        kwargs_git["url_repo"] = parametros.url_repo_git
                    if aceita_kwargs_git or "incluir_linhas" in sig_git:
                        kwargs_git["incluir_linhas"] = precisa_linhas
                    if (
                        (aceita_kwargs_git or "raiz_confinada" in sig_git)
                        and parametros.raiz_local_confinada is not None
                    ):
                        kwargs_git["raiz_confinada"] = parametros.raiz_local_confinada

                    relatorio.commits_por_arquivo.update(
                        self.rastreador_git.obter_commits_arquivos(**kwargs_git)
                    )

                # 3c. Análise de Risco e Impacto (análise profunda ativa sempre que risco não estiver desativado)
                if not parametros.desativar_risco:
                    analise_profunda = True
                    pre_aquecer = getattr(self.motor_diff, "pre_aquecer_descompilacao", None)
                    if (
                        callable(pre_aquecer)
                        and not parametros.desativar_cfr
                        and (relatorio.modificados or relatorio.adicionados)
                    ):
                        limite_arq_pre = 2 * 1024 * 1024
                        orcamento_pre = 32 * 1024 * 1024

                        def _selecionar_pre(infos: Sequence[Any], max_qtd: int, orc_rest: int) -> Tuple[List[str], int]:
                            caminhos_sel: List[str] = []
                            usado = 0
                            for info in infos:
                                if len(caminhos_sel) >= max_qtd:
                                    break
                                if (
                                    info.eh_fonte_java
                                    or not info.caminho.endswith(".class")
                                    or "/lib/" in f"/{info.caminho.lower()}"
                                    or info.tamanho_bytes > limite_arq_pre
                                ):
                                    continue
                                if usado + info.tamanho_bytes > orc_rest:
                                    continue
                                caminhos_sel.append(info.caminho)
                                usado += info.tamanho_bytes
                            return caminhos_sel, orc_rest - usado

                        classes_mod_base, _ = _selecionar_pre(
                            [m.base for m in relatorio.modificados],
                            _MAX_CLASSES_PRE_AQUECIMENTO,
                            orcamento_pre,
                        )
                        classes_mod_alvo, orc_rest_alvo = _selecionar_pre(
                            [m.alvo for m in relatorio.modificados],
                            _MAX_CLASSES_PRE_AQUECIMENTO,
                            orcamento_pre,
                        )
                        restante_pre = max(0, _MAX_CLASSES_PRE_AQUECIMENTO - len(classes_mod_alvo))
                        classes_add_alvo, _ = _selecionar_pre(
                            relatorio.adicionados,
                            restante_pre,
                            orc_rest_alvo,
                        )
                        if classes_mod_base:
                            pre_aquecer(base_path, classes_mod_base)
                        if classes_mod_alvo or classes_add_alvo:
                            pre_aquecer(alvo_path, classes_mod_alvo + classes_add_alvo)

                    self._notificar_etapa("risco", 86.0, "Avaliando risco e impacto do patch...")
                    kwargs_risco: Dict[str, Any] = {
                        "relatorio": relatorio,
                        "caminho_base": base_path,
                        "caminho_alvo": alvo_path,
                        "analise_profunda": analise_profunda,
                    }
                    sig_risco = inspect.signature(self.analisador_risco.analisar).parameters
                    aceita_kwargs_risco = any(
                        p.kind == inspect.Parameter.VAR_KEYWORD for p in sig_risco.values()
                    )
                    if (aceita_kwargs_risco or "desativar_cfr" in sig_risco) and parametros.desativar_cfr:
                        kwargs_risco["desativar_cfr"] = True
                    relatorio.risco = self.analisador_risco.analisar(**kwargs_risco)

                # 4. Exportações condicionais
                if parametros.caminho_json or parametros.caminho_md or parametros.caminho_html:
                    pre_aquecer = getattr(self.motor_diff, "pre_aquecer_descompilacao", None)
                    if callable(pre_aquecer) and parametros.incluir_diff and relatorio.modificados:
                        pre_aquecer(base_path, [m.base.caminho for m in relatorio.modificados if not m.base.eh_fonte_java])
                        pre_aquecer(alvo_path, [m.alvo.caminho for m in relatorio.modificados if not m.alvo.eh_fonte_java])
                    self._notificar_etapa("exportacao", 90.0, "Exportando relatórios...")

                if parametros.caminho_json:
                    kwargs_json: Dict[str, Any] = {
                        "caminho_arquivo": parametros.caminho_json,
                        "incluir_diff": parametros.incluir_diff,
                        "caminho_base": base_path,
                        "caminho_alvo": alvo_path,
                    }
                    sig_json = inspect.signature(self.exportador_json.exportar).parameters
                    if "incluir_rastreabilidade_linhas" in sig_json or any(
                        p.kind == inspect.Parameter.VAR_KEYWORD for p in sig_json.values()
                    ):
                        kwargs_json["incluir_rastreabilidade_linhas"] = rastreabilidade_habilitada
                    self.exportador_json.exportar(relatorio, **kwargs_json)
                    if str(parametros.caminho_json).strip() != "-":
                        self.notificador(f"[OK] Relatório JSON exportado para: {parametros.caminho_json}")

                if parametros.caminho_md:
                    kwargs_md: Dict[str, Any] = {
                        "caminho_arquivo": parametros.caminho_md,
                        "incluir_diff": parametros.incluir_diff,
                        "caminho_base": base_path,
                        "caminho_alvo": alvo_path,
                    }
                    sig_md = inspect.signature(self.exportador_md.exportar).parameters
                    if "incluir_commits_por_linha" in sig_md or any(
                        p.kind == inspect.Parameter.VAR_KEYWORD for p in sig_md.values()
                    ):
                        kwargs_md["incluir_commits_por_linha"] = (
                            parametros.commits_por_linha and rastreabilidade_habilitada
                        )
                    self.exportador_md.exportar(relatorio, **kwargs_md)
                    self.notificador(f"[OK] Relatório Markdown exportado para: {parametros.caminho_md}")

                if parametros.caminho_html:
                    kwargs_html: Dict[str, Any] = {
                        "caminho_arquivo": parametros.caminho_html,
                        "incluir_diff": parametros.incluir_diff,
                        "caminho_base": base_path,
                        "caminho_alvo": alvo_path,
                    }
                    sig_html = inspect.signature(self.exportador_html.exportar).parameters
                    if "incluir_rastreabilidade_linhas" in sig_html or any(
                        p.kind == inspect.Parameter.VAR_KEYWORD for p in sig_html.values()
                    ):
                        kwargs_html["incluir_rastreabilidade_linhas"] = rastreabilidade_habilitada
                    self.exportador_html.exportar(relatorio, **kwargs_html)
                    self.notificador(f"[OK] Relatório HTML exportado para: {parametros.caminho_html}")

                # Pré-computa diffs quando há origem remota SSH (antes do cleanup do resolvedor)
                if parametros.incluir_diff and (
                    resolvedor.eh_remoto(parametros.caminho_base)
                    or resolvedor.eh_remoto(parametros.caminho_alvo)
                ):
                    for m in relatorio.modificados:
                        if m.caminho not in relatorio.diffs_precomputados:
                            relatorio.diffs_precomputados[m.caminho] = chamar_diferenciador_diff_modificado(
                                self.motor_diff,
                                base_path,
                                alvo_path,
                                m.caminho,
                                caminho_interno_base=m.base.caminho,
                                caminho_interno_alvo=m.alvo.caminho,
                                caminho_origem_base=m.base.caminho_origem,
                                caminho_origem_alvo=m.alvo.caminho_origem,
                            )
                    for a in relatorio.adicionados:
                        if a.caminho not in relatorio.diffs_precomputados:
                            relatorio.diffs_precomputados[a.caminho] = chamar_diferenciador_diff_adicionado(
                                self.motor_diff,
                                alvo_path,
                                a.caminho,
                                caminho_origem=a.caminho_origem,
                            )
                    for r in relatorio.removidos:
                        if r.caminho not in relatorio.diffs_precomputados:
                            relatorio.diffs_precomputados[r.caminho] = chamar_diferenciador_diff_removido(
                                self.motor_diff,
                                base_path,
                                r.caminho,
                                caminho_origem=r.caminho_origem,
                            )

                self._notificar_etapa("concluido", 100.0, "Comparação concluída com sucesso.")

                if auditor:
                    auditor.registrar(
                        operacao="comparacao",
                        detalhes={
                            "pacote_base": mascarar_uri_ssh(str(parametros.nome_exibicao_base or parametros.caminho_base)),
                            "pacote_alvo": mascarar_uri_ssh(str(parametros.nome_exibicao_alvo or parametros.caminho_alvo)),
                            "total_modificados": relatorio.total_modificados,
                            "total_adicionados": relatorio.total_adicionados,
                            "total_removidos": relatorio.total_removidos,
                            "total_inalterados": relatorio.total_inalterados,
                            "arquivos_modificados": [m.caminho for m in relatorio.modificados],
                            "tem_conflitos": relatorio.tem_conflitos,
                            "risco_geral": relatorio.risco.nivel_geral if isinstance(relatorio.risco, ResumoRiscoPacote) else "desativado",
                            "totais_risco": dict(relatorio.risco.totais_por_nivel) if isinstance(relatorio.risco, ResumoRiscoPacote) else {},
                        },
                        sucesso=True,
                    )

                return relatorio
        except Exception as err:
            if auditor:
                auditor.registrar(
                    operacao="comparacao",
                    detalhes={
                        "pacote_base": mascarar_uri_ssh(str(parametros.nome_exibicao_base or parametros.caminho_base)),
                        "pacote_alvo": mascarar_uri_ssh(str(parametros.nome_exibicao_alvo or parametros.caminho_alvo)),
                    },
                    sucesso=False,
                    erro=mascarar_uri_ssh(str(err)),
                )
            raise

    def obter_diff_arquivo(
        self,
        caminho_base: CaminhoPath,
        caminho_alvo: CaminhoPath,
        caminho_interno: str,
        chave_ssh: Optional[str] = None,
        porta_ssh: Optional[int] = None,
        senha_ssh: Optional[str] = None,
        desativar_auditoria: bool = False,
        caminho_auditoria: Optional[CaminhoPath] = None,
        chave_ssh_base: Optional[str] = None,
        porta_ssh_base: Optional[int] = None,
        senha_ssh_base: Optional[str] = None,
        chave_ssh_alvo: Optional[str] = None,
        porta_ssh_alvo: Optional[int] = None,
        senha_ssh_alvo: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Obtém o diff sob demanda para um arquivo individual (útil para inspeção em GUIs)."""
        auditor: Optional[ProtocoloAuditoria] = None
        if desativar_auditoria:
            auditor = None
        elif caminho_auditoria:
            auditor = criar_auditor_padrao(caminho_arquivo=caminho_auditoria)
        else:
            auditor = self.auditor

        try:
            chave_b = chave_ssh_base or chave_ssh
            porta_b = porta_ssh_base if porta_ssh_base is not None else porta_ssh
            senha_b = senha_ssh_base if senha_ssh_base is not None else senha_ssh
            chave_a = chave_ssh_alvo or chave_ssh
            porta_a = porta_ssh_alvo if porta_ssh_alvo is not None else porta_ssh
            senha_a = senha_ssh_alvo if senha_ssh_alvo is not None else senha_ssh
            with self.resolvedor_remoto as resolvedor:
                base_path = resolvedor.resolver(
                    caminho=caminho_base,
                    chave_ssh=chave_b,
                    porta_ssh=porta_b,
                    senha_ssh=senha_b,
                )
                alvo_path = resolvedor.resolver(
                    caminho=caminho_alvo,
                    chave_ssh=chave_a,
                    porta_ssh=porta_a,
                    senha_ssh=senha_a,
                )

                self._notificar_etapa("inicio_diff", 10.0, f"Obtendo inventários para inspecionar '{caminho_interno}'...")
                inventario_base = self.leitor.mapear(base_path)
                inventario_alvo = self.leitor.mapear(alvo_path)

                caminho_normalizado = caminho_interno.replace("\\", "/").lstrip("/")

                def _localizar_no_inventario(inventario: Dict[str, Any]) -> Optional[str]:
                    for cand in candidatos_caminho_interno(caminho_normalizado):
                        if cand in inventario:
                            return cand
                    alvo_sem_pref = remover_prefixo_container_java(caminho_normalizado).lower()
                    for k in inventario:
                        k_sem_pref = remover_prefixo_container_java(k).lower()
                        if k_sem_pref == alvo_sem_pref or k.lower().endswith("/" + caminho_normalizado.lower()):
                            return k
                    return None

                candidato_base = _localizar_no_inventario(inventario_base)
                candidato_alvo = _localizar_no_inventario(inventario_alvo)

                if not candidato_base and not candidato_alvo:
                    raise ArquivoNaoEncontradoError(
                        f"O arquivo '{caminho_interno}' não foi encontrado no pacote base nem no pacote alvo."
                    )

                caminho_resolvido = remover_prefixo_container_java(candidato_alvo or candidato_base or caminho_normalizado)
                self._notificar_etapa("descompilando", 50.0, f"Gerando diff para '{caminho_resolvido}'...")

                origem_base: Optional[str] = (
                    inventario_base[candidato_base].caminho_origem if candidato_base else None
                )
                origem_alvo: Optional[str] = (
                    inventario_alvo[candidato_alvo].caminho_origem if candidato_alvo else None
                )

                if candidato_base and candidato_alvo:
                    arq_base = inventario_base[candidato_base]
                    arq_alvo = inventario_alvo[candidato_alvo]
                    eh_igual = arq_base.hash_sha256 == arq_alvo.hash_sha256
                    if not eh_igual and (arq_base.eh_fonte_java or arq_alvo.eh_fonte_java):
                        linhas_b = chamar_diferenciador_obter_linhas(
                            self.motor_diff,
                            base_path,
                            candidato_base,
                            caminho_origem=arq_base.caminho_origem,
                        )
                        linhas_a = chamar_diferenciador_obter_linhas(
                            self.motor_diff,
                            alvo_path,
                            candidato_alvo,
                            caminho_origem=arq_alvo.caminho_origem,
                        )
                        if linhas_b is not None and linhas_a is not None:
                            eh_igual = sao_codigos_java_equivalentes("".join(linhas_b), "".join(linhas_a))
                    if eh_igual:
                        resultado: Dict[str, Any] = {
                            "caminho": caminho_resolvido,
                            "status": "inalterado",
                            "diff": "",
                            "linhas": [],
                        }
                    else:
                        linhas = chamar_diferenciador_diff_modificado(
                            self.motor_diff,
                            base_path,
                            alvo_path,
                            caminho_resolvido,
                            caminho_interno_base=arq_base.caminho,
                            caminho_interno_alvo=arq_alvo.caminho,
                            caminho_origem_base=arq_base.caminho_origem,
                            caminho_origem_alvo=arq_alvo.caminho_origem,
                        )
                        resultado = {
                            "caminho": caminho_resolvido,
                            "status": "modificado",
                            "diff": "".join(linhas),
                            "linhas": linhas,
                        }
                elif candidato_alvo:
                    arq_alvo = inventario_alvo[candidato_alvo]
                    linhas = chamar_diferenciador_diff_adicionado(
                        self.motor_diff,
                        alvo_path,
                        candidato_alvo,
                        caminho_origem=arq_alvo.caminho_origem,
                    )
                    resultado = {
                        "caminho": candidato_alvo,
                        "status": "adicionado",
                        "diff": "".join(linhas),
                        "linhas": linhas,
                    }
                else:
                    assert candidato_base is not None
                    arq_base = inventario_base[candidato_base]
                    linhas = chamar_diferenciador_diff_removido(
                        self.motor_diff,
                        base_path,
                        candidato_base,
                        caminho_origem=arq_base.caminho_origem,
                    )
                    resultado = {
                        "caminho": candidato_base,
                        "status": "removido",
                        "diff": "".join(linhas),
                        "linhas": linhas,
                    }

                resultado["caminho_origem"] = origem_alvo or origem_base
                resultado["caminho_origem_base"] = origem_base
                resultado["caminho_origem_alvo"] = origem_alvo
                resultado["caminho_interno_base"] = candidato_base
                resultado["caminho_interno_alvo"] = candidato_alvo

                self._notificar_etapa("concluido_diff", 100.0, f"Diff gerado para '{caminho_resolvido}'.")

                if auditor:
                    auditor.registrar(
                        operacao="diff_arquivo",
                        detalhes={
                            "pacote_base": mascarar_uri_ssh(str(caminho_base)),
                            "pacote_alvo": mascarar_uri_ssh(str(caminho_alvo)),
                            "caminho_interno": caminho_resolvido,
                            "status": resultado["status"],
                        },
                        sucesso=True,
                    )

                return resultado
        except Exception as err:
            if auditor:
                auditor.registrar(
                    operacao="diff_arquivo",
                    detalhes={
                        "pacote_base": mascarar_uri_ssh(str(caminho_base)),
                        "pacote_alvo": mascarar_uri_ssh(str(caminho_alvo)),
                        "caminho_interno": caminho_interno,
                    },
                    sucesso=False,
                    erro=mascarar_uri_ssh(str(err)),
                )
            raise
