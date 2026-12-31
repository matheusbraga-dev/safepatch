"""Casos de uso para listagem remota, publicação via SSH e gestão segura de perfis SSH."""

import os
import re
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Union

from safepatch.application._provedores_padrao import (
    criar_auditor_padrao,
    criar_repositorio_perfis_ssh_padrao,
    criar_resolvedor_padrao,
)
from safepatch.application.dtos import ParametrosPerfilSSH
from safepatch.domain.modelos import PerfilSSH
from safepatch.infrastructure.remoto.repositorio_perfis_ssh import (
    resolver_destino_com_perfil,
    validar_payload_cru_perfil,
)
from safepatch.domain.protocolos import (
    PerfilSSHPublicoDict,
    ProtocoloAuditoria,
    ProtocoloRepositorioPerfisSSH,
    ProtocoloResolvedorRemoto,
)

CaminhoPath = Union[str, Path]
_REGEX_ENV_SENHA_SEGURA = re.compile(r"^SAFEPATCH_SSH_[A-Z0-9_]{1,48}$")


class ListarRemotoCasoDeUso:
    """Lista arquivos e diretórios em um destino remoto SSH."""

    def __init__(
        self,
        resolvedor_remoto: Optional[ProtocoloResolvedorRemoto] = None,
        notificador: Optional[Callable[[str], None]] = None,
        notificador_evento: Optional[Callable[[Dict[str, Any]], None]] = None,
    ):
        self.notificador = notificador or (lambda msg: None)
        self.notificador_evento = notificador_evento or (lambda evt: None)
        self.resolvedor_remoto = resolvedor_remoto or criar_resolvedor_padrao(
            notificador=self.notificador,
            notificador_evento=self.notificador_evento,
        )

    def executar(
        self,
        destino_uri: CaminhoPath,
        caminho_dir: Optional[str] = None,
        chave_ssh: Optional[str] = None,
        porta_ssh: Optional[int] = None,
        senha_ssh: Optional[str] = None,
    ) -> List[Any]:
        """Executa a listagem do diretório remoto."""
        return self.resolvedor_remoto.listar_remoto(
            destino_uri=destino_uri,
            caminho_dir=caminho_dir,
            chave_ssh=chave_ssh,
            porta_ssh=porta_ssh,
            senha_ssh=senha_ssh,
        )


class PublicarPacoteCasoDeUso:
    """Orquestra a publicação segura de pacote local em destino remoto SSH."""

    def __init__(
        self,
        resolvedor_remoto: Optional[ProtocoloResolvedorRemoto] = None,
        auditor: Optional[ProtocoloAuditoria] = None,
        desativar_auditoria: bool = False,
        caminho_auditoria: Optional[CaminhoPath] = None,
        notificador: Optional[Callable[[str], None]] = None,
        notificador_evento: Optional[Callable[[Dict[str, Any]], None]] = None,
    ):
        self.notificador = notificador or (lambda msg: None)
        self.notificador_evento = notificador_evento or (lambda evt: None)
        self.resolvedor_remoto = resolvedor_remoto or criar_resolvedor_padrao(
            notificador=self.notificador,
            notificador_evento=self.notificador_evento,
        )
        if auditor is not None:
            self.auditor: Optional[ProtocoloAuditoria] = auditor
        elif desativar_auditoria:
            self.auditor = None
        else:
            self.auditor = criar_auditor_padrao(caminho_arquivo=caminho_auditoria)

    def executar(
        self,
        caminho_origem_local: CaminhoPath,
        destino_uri: CaminhoPath,
        chave_ssh: Optional[str] = None,
        porta_ssh: Optional[int] = None,
        senha_ssh: Optional[str] = None,
        criar_backup: bool = True,
        verificar_integridade: bool = True,
        sha256_esperado: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Executa o deploy com backup, validação SHA-256 e auditoria."""
        return self.resolvedor_remoto.publicar_remoto(
            caminho_origem_local=caminho_origem_local,
            destino_uri=destino_uri,
            chave_ssh=chave_ssh,
            porta_ssh=porta_ssh,
            senha_ssh=senha_ssh,
            criar_backup=criar_backup,
            verificar_integridade=verificar_integridade,
            auditor=self.auditor,
            sha256_esperado=sha256_esperado,
        )


class GerenciarPerfisSSHCasoDeUso:
    """Orquestra listagem, consulta, gravação e remoção segura de perfis SSH."""

    def __init__(
        self,
        repositorio: Optional[ProtocoloRepositorioPerfisSSH] = None,
        caminho_arquivo: Optional[CaminhoPath] = None,
    ):
        self.repositorio = repositorio or criar_repositorio_perfis_ssh_padrao(
            caminho_arquivo=caminho_arquivo
        )

    @staticmethod
    def para_dict_publico(perfil: PerfilSSH) -> PerfilSSHPublicoDict:
        """Retorna visão segura do perfil (nunca expõe valor da env var)."""
        dados: PerfilSSHPublicoDict = {
            "nome": perfil.nome,
            "host": perfil.host,
            "porta": perfil.porta,
            "ssh_estrito": perfil.ssh_estrito,
        }
        if perfil.usuario:
            dados["usuario"] = perfil.usuario
        if perfil.chave_ssh:
            dados["chave_ssh"] = perfil.chave_ssh
        if perfil.caminho_padrao:
            dados["caminho_padrao"] = perfil.caminho_padrao
        if perfil.env_senha:
            dados["env_senha"] = perfil.env_senha
            if (
                _REGEX_ENV_SENHA_SEGURA.match(perfil.env_senha)
                and perfil.env_senha != "SAFEPATCH_ASKPASS_SECRET"
            ):
                dados["env_definida"] = bool(os.environ.get(perfil.env_senha))
            else:
                dados["env_definida"] = False
        if perfil.descricao:
            dados["descricao"] = perfil.descricao
        return dados

    def listar(self) -> List[PerfilSSH]:
        return self.repositorio.listar()

    def listar_publicos(self) -> List[PerfilSSHPublicoDict]:
        return [self.para_dict_publico(p) for p in self.repositorio.listar()]

    def obter(self, nome: str) -> Optional[PerfilSSH]:
        return self.repositorio.obter(nome)

    def salvar(self, dados: ParametrosPerfilSSH) -> PerfilSSH:
        perfil = PerfilSSH(
            nome=dados.nome,
            host=dados.host,
            usuario=dados.usuario,
            porta=dados.porta,
            chave_ssh=dados.chave_ssh,
            caminho_padrao=dados.caminho_padrao,
            ssh_estrito=dados.ssh_estrito,
            env_senha=dados.env_senha,
            descricao=dados.descricao,
        )
        return self.repositorio.salvar(perfil)

    def salvar_payload(self, payload: Dict[str, Any]) -> PerfilSSH:
        """Valida payload JSON cru (proibindo senhas) e persiste o perfil SSH."""
        validar_payload_cru_perfil(payload)
        dados = ParametrosPerfilSSH(
            nome=payload.get("nome", ""),
            host=payload.get("host", ""),
            usuario=payload.get("usuario"),
            porta=payload.get("porta", 22),
            chave_ssh=payload.get("chave_ssh"),
            caminho_padrao=payload.get("caminho_padrao"),
            ssh_estrito=payload.get("ssh_estrito", True),
            env_senha=payload.get("env_senha"),
            descricao=payload.get("descricao"),
        )
        return self.salvar(dados)

    def resolver_destino(
        self,
        nome_perfil: str,
        destino_ou_caminho: Optional[str] = None,
        chave_ssh: Optional[str] = None,
        porta_ssh: Optional[int] = None,
        senha_ssh: Optional[str] = None,
    ) -> tuple[str, Optional[str], Optional[int], Optional[str], bool]:
        """Resolve URI SSH e credenciais em memória a partir de um perfil salvo."""
        perfil = self.obter(nome_perfil)
        if perfil is None:
            from safepatch.domain.excecoes import PacoteInvalidoError

            raise PacoteInvalidoError(f"Perfil SSH '{nome_perfil}' não encontrado.")
        return resolver_destino_com_perfil(
            perfil,
            destino_ou_caminho=destino_ou_caminho,
            chave_ssh=chave_ssh,
            porta_ssh=porta_ssh,
            senha_ssh=senha_ssh,
        )

    def remover(self, nome: str) -> bool:
        return self.repositorio.remover(nome)
