"""Resolvedor de caminhos remotos que orquestra download transparente, exploração de diretórios e publicação segura."""

import hashlib
import os
import shlex
import shutil
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Union

from safepatch.domain.excecoes import TransferenciaRemotaError
from safepatch.domain.protocolos import ProtocoloAuditoria
from safepatch.infrastructure.remoto.transporte import ItemRemotoInfo, ProtocoloTransporteSSH
from safepatch.infrastructure.remoto.transporte_nativo import TransporteNativoOpenSSH
from safepatch.infrastructure.remoto.transporte_paramiko import TEM_PARAMIKO, TransporteParamiko
from safepatch.infrastructure.remoto.uri_ssh import InfoDestinoSSH, eh_destino_ssh, parsear_destino_ssh
from safepatch.shared.sanitizacao import mascarar_uri_ssh

CaminhoPath = Union[str, Path]


class ResolvedorCaminhoRemoto:
    """Detecta, transfere, lista e publica pacotes em destinos remotos SSH de forma transparente."""

    def __init__(
        self,
        transporte: Optional[ProtocoloTransporteSSH] = None,
        notificador: Optional[Callable[[str], None]] = None,
        notificador_evento: Optional[Callable[[Dict], None]] = None,
        ssh_estrito: bool = False,
    ):
        self.notificador = notificador or (lambda msg: None)
        self.notificador_evento = notificador_evento or (lambda evt: None)
        self.ssh_estrito = ssh_estrito
        self.transporte = transporte or self._selecionar_transporte_padrao()
        self._diretorios_temporarios: List[str] = []

    def _selecionar_transporte_padrao(self) -> ProtocoloTransporteSSH:
        """Seleciona automaticamente o melhor transporte disponível (Híbrido: Paramiko ou OpenSSH nativo)."""
        if TEM_PARAMIKO:
            try:
                return TransporteParamiko()
            except Exception:
                pass
        return TransporteNativoOpenSSH(ssh_estrito=self.ssh_estrito)

    def eh_remoto(self, caminho: CaminhoPath) -> bool:
        """Determina se o caminho aponta para um destino remoto via SSH."""
        return eh_destino_ssh(caminho)

    def resolver(
        self,
        caminho: CaminhoPath,
        chave_ssh: Optional[str] = None,
        porta_ssh: Optional[int] = None,
        senha_ssh: Optional[str] = None,
        dir_copia_local: Optional[CaminhoPath] = None,
    ) -> Path:
        """Se o caminho for remoto, baixa o arquivo para um diretório local seguro e retorna o Path resolvido.

        Se já for um caminho local, retorna o próprio Path sem modificações.
        """
        destino = parsear_destino_ssh(
            caminho=caminho,
            chave_privada=chave_ssh,
            porta_padrao=porta_ssh,
            senha_padrao=senha_ssh,
        )

        if not destino:
            return Path(caminho)

        self.notificador(f"Conectando ao servidor remoto: {destino.uri_segura}...")
        self.notificador_evento({
            "evento": "progresso",
            "etapa": "download_ssh_inicio",
            "percentual": 5.0,
            "mensagem": f"Iniciando transferência remota de {destino.nome_arquivo}...",
            "destino": destino.uri_segura,
        })

        # Cria pasta temporária isolada para o arquivo baixado
        temp_dir = tempfile.mkdtemp(prefix="safepatch_ssh_")
        self._diretorios_temporarios.append(temp_dir)
        temp_dir_resolvido = Path(temp_dir).resolve()
        destino_local = (temp_dir_resolvido / destino.nome_arquivo).resolve()
        if temp_dir_resolvido not in destino_local.parents:
            raise TransferenciaRemotaError("Nome de arquivo remoto inválido (tentativa de path traversal).")

        def callback_progresso(bytes_transferidos: int, total_bytes: int) -> None:
            if total_bytes > 0:
                pct = round((bytes_transferidos / total_bytes) * 100, 1)
                msg = f"Baixando pacote via SSH: {destino.nome_arquivo} ({pct}%)..."
            else:
                pct = 10.0
                msg = f"Baixando pacote via SSH: {destino.nome_arquivo} ({bytes_transferidos} bytes)..."

            self.notificador_evento({
                "evento": "progresso",
                "etapa": "download_ssh_progresso",
                "percentual": pct,
                "mensagem": msg,
                "transferidos": bytes_transferidos,
                "total": total_bytes,
            })

        caminho_baixado = self.transporte.baixar_arquivo(
            destino=destino,
            caminho_destino_local=destino_local,
            notificador_progresso=callback_progresso,
        )

        self.notificador(f"[OK] Pacote remoto baixado com sucesso: {destino.nome_arquivo}")
        self.notificador_evento({
            "evento": "progresso",
            "etapa": "download_ssh_concluido",
            "percentual": 15.0,
            "mensagem": f"Download de {destino.nome_arquivo} concluído com sucesso.",
        })

        # Se solicitado diretório de cópia local (para manter cópia inalterada de backup)
        if dir_copia_local:
            dir_destino = Path(dir_copia_local).resolve()
            dir_destino.mkdir(parents=True, exist_ok=True)
            copia_persistente = (dir_destino / destino.nome_arquivo).resolve()
            if dir_destino not in copia_persistente.parents:
                raise TransferenciaRemotaError("Nome de arquivo remoto inválido para backup local.")
            shutil.copy2(caminho_baixado, copia_persistente)
            self.notificador(f"[BACKUP] Cópia local do pacote original salva em: {copia_persistente}")

        return caminho_baixado

    def listar_remoto(
        self,
        destino_uri: CaminhoPath,
        caminho_dir: Optional[str] = None,
        chave_ssh: Optional[str] = None,
        porta_ssh: Optional[int] = None,
        senha_ssh: Optional[str] = None,
    ) -> List[ItemRemotoInfo]:
        """Lista os arquivos e pastas do diretório remoto especificado."""
        destino = parsear_destino_ssh(
            caminho=destino_uri,
            chave_privada=chave_ssh,
            porta_padrao=porta_ssh,
            senha_padrao=senha_ssh,
        )
        if not destino:
            raise TransferenciaRemotaError(
                f"O caminho informado não é um destino SSH válido: {mascarar_uri_ssh(str(destino_uri))}"
            )

        self.notificador_evento({
            "evento": "progresso",
            "etapa": "listar_remoto",
            "mensagem": f"Listando diretório remoto em {destino.uri_segura}...",
        })

        return self.transporte.listar_diretorio(destino, caminho_dir=caminho_dir)

    def publicar_remoto(
        self,
        caminho_origem_local: CaminhoPath,
        destino_uri: CaminhoPath,
        chave_ssh: Optional[str] = None,
        porta_ssh: Optional[int] = None,
        senha_ssh: Optional[str] = None,
        criar_backup: bool = True,
        verificar_integridade: bool = True,
        auditor: Optional[ProtocoloAuditoria] = None,
        sha256_esperado: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Publica o arquivo local no destino remoto com backup automático, verificação sha256 e auditoria."""
        origem = Path(caminho_origem_local).resolve()
        if not origem.is_file():
            raise TransferenciaRemotaError(f"Arquivo local para publicação não encontrado: {origem}")

        destino = parsear_destino_ssh(
            caminho=destino_uri,
            chave_privada=chave_ssh,
            porta_padrao=porta_ssh,
            senha_padrao=senha_ssh,
        )
        if not destino:
            raise TransferenciaRemotaError(
                f"Destino remoto SSH inválido: {mascarar_uri_ssh(str(destino_uri))}"
            )

        hasher = hashlib.sha256()
        with open(origem, "rb") as fp:
            while True:
                bloco = fp.read(65536)
                if not bloco:
                    break
                hasher.update(bloco)
        sha_local = hasher.hexdigest().lower()
        tamanho_origem = origem.stat().st_size

        if sha256_esperado and sha_local != sha256_esperado.strip().lower():
            raise TransferenciaRemotaError(
                "O arquivo local foi modificado após a revisão (SHA-256 divergente). Gere novo preview antes de publicar."
            )

        self.notificador(f"Iniciando deploy de '{origem.name}' para '{destino.uri_segura}'...")
        self.notificador_evento({
            "evento": "progresso",
            "etapa": "deploy_inicio",
            "percentual": 0.0,
            "mensagem": f"Iniciando publicação de {origem.name}...",
            "destino": destino.uri_segura,
        })

        # 1. Criação de backup remoto pré-substituição
        caminho_backup: Optional[str] = None
        backup_criado = False
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        if criar_backup:
            caminho_backup = f"{destino.caminho_remoto}.bak_{timestamp}_{os.getpid()}"
            self.notificador(f"Criando backup de segurança no servidor remoto: {caminho_backup}...")
            self.notificador_evento({
                "evento": "progresso",
                "etapa": "deploy_backup",
                "percentual": 20.0,
                "mensagem": f"Criando backup em {caminho_backup}...",
            })
            try:
                alvo_q = shlex.quote(destino.caminho_remoto)
                bak_q = shlex.quote(caminho_backup)
                cmd_backup = (
                    f"if [ -L {alvo_q} ]; then exit 43; "
                    f"elif [ -e {alvo_q} ]; then cp -p {alvo_q} {bak_q}; "
                    "else exit 42; fi"
                )
                codigo, _, stderr_bak = self.transporte.executar_comando(destino, cmd_backup)
                if codigo == 0:
                    backup_criado = True
                    self.notificador(f"[BACKUP] Backup remoto concluído com sucesso: {caminho_backup}")
                elif codigo == 42:
                    self.notificador("[BACKUP] Aviso: O arquivo remoto ainda não existe; prosseguindo com upload direto.")
                elif codigo == 43:
                    raise TransferenciaRemotaError(
                        f"Destino remoto '{destino.caminho_remoto}' é um link simbólico e foi bloqueado por segurança."
                    )
                else:
                    raise TransferenciaRemotaError(
                        f"Falha ao criar backup remoto de '{destino.caminho_remoto}' (código {codigo}): {mascarar_uri_ssh(stderr_bak.strip())}"
                    )
            except TransferenciaRemotaError as err:
                if auditor:
                    auditor.registrar(
                        operacao="deploy",
                        sucesso=False,
                        detalhes={
                            "origem_local": str(origem),
                            "destino_remoto": destino.uri_segura,
                            "erro": mascarar_uri_ssh(str(err)),
                            "rollback_executado": False,
                        },
                    )
                raise
            except Exception as err:
                msg_err = f"Não foi possível criar backup remoto prévio: {mascarar_uri_ssh(str(err))}"
                if auditor:
                    auditor.registrar(
                        operacao="deploy",
                        sucesso=False,
                        detalhes={
                            "origem_local": str(origem),
                            "destino_remoto": destino.uri_segura,
                            "erro": msg_err,
                            "rollback_executado": False,
                        },
                    )
                raise TransferenciaRemotaError(msg_err) from err

        def _executar_rollback() -> bool:
            if not (backup_criado and caminho_backup):
                return False
            self.notificador("[ROLLBACK] ALERTA: Restaurando backup remoto original...")
            try:
                cmd_rollback = f"cp -p {shlex.quote(caminho_backup)} {shlex.quote(destino.caminho_remoto)}"
                codigo_rb, _, stderr_rb = self.transporte.executar_comando(destino, cmd_rollback)
                if codigo_rb == 0:
                    self.notificador("[ROLLBACK] Backup original restaurado com sucesso.")
                    return True
                self.notificador(
                    f"[ROLLBACK] Falha ao restaurar backup (código {codigo_rb}): {mascarar_uri_ssh(stderr_rb.strip())}"
                )
                return False
            except Exception as err_rollback:
                self.notificador(f"[ROLLBACK] Falha ao restaurar backup: {mascarar_uri_ssh(str(err_rollback))}")
                return False

        def _limpar_staging(caminho_tmp: str) -> None:
            try:
                self.transporte.executar_comando(destino, f"rm -f {shlex.quote(caminho_tmp)}")
            except Exception:
                pass

        # 2. Upload seguro (em staging temporário antes de promover quando backup+validação estiverem ativos)
        usar_staging_atomico = bool(verificar_integridade and criar_backup)
        caminho_staging = f"{destino.caminho_remoto}.safepatch_tmp_{timestamp}_{os.getpid()}"
        destino_envio = (
            InfoDestinoSSH(
                host=destino.host,
                caminho_remoto=caminho_staging,
                usuario=destino.usuario,
                senha=destino.senha,
                porta=destino.porta,
                chave_privada=destino.chave_privada,
            )
            if usar_staging_atomico
            else destino
        )
        self.notificador(f"Enviando pacote aprovado para o servidor: {destino.caminho_remoto}...")

        def callback_progresso(transferidos: int, total: int) -> None:
            pct = round((transferidos / total) * 100, 1) if total > 0 else 50.0
            self.notificador_evento({
                "evento": "progresso",
                "etapa": "deploy_upload",
                "percentual": 20.0 + (pct * 0.5),  # 20% a 70%
                "mensagem": f"Enviando pacote: {pct}%...",
                "transferidos": transferidos,
                "total": total,
            })

        try:
            self.transporte.enviar_arquivo(origem, destino_envio, notificador_progresso=callback_progresso)
        except Exception as err:
            if usar_staging_atomico:
                _limpar_staging(caminho_staging)
                rollback_ok = False
            else:
                rollback_ok = _executar_rollback()
            if auditor:
                auditor.registrar(
                    operacao="deploy",
                    sucesso=False,
                    detalhes={
                        "origem_local": str(origem),
                        "destino_remoto": destino.uri_segura,
                        "erro": mascarar_uri_ssh(str(err)),
                        "rollback_executado": rollback_ok,
                        "staging_descartado": usar_staging_atomico,
                    },
                )
            raise

        # 3. Verificação de integridade pós-transferência (SHA-256)
        if verificar_integridade:
            self.notificador("Verificando integridade remota pós-transferência (SHA-256)...")
            self.notificador_evento({
                "evento": "progresso",
                "etapa": "deploy_verificacao",
                "percentual": 80.0,
                "mensagem": "Validando checksum SHA-256 remoto...",
            })
            try:
                sha_remoto = self.transporte.calcular_sha256(destino_envio)
            except Exception as err:
                err_seguro = mascarar_uri_ssh(str(err))
                if usar_staging_atomico:
                    _limpar_staging(caminho_staging)
                    rollback_ok = False
                    sufixo_msg = "Arquivo remoto original preservado intacto."
                else:
                    rollback_ok = _executar_rollback()
                    sufixo_msg = (
                        "Rollback executado com sucesso a partir do backup."
                        if rollback_ok
                        else "Rollback não pôde ser confirmado."
                    )
                if auditor:
                    auditor.registrar(
                        operacao="deploy",
                        sucesso=False,
                        detalhes={
                            "origem_local": str(origem),
                            "destino_remoto": destino.uri_segura,
                            "erro": f"Falha na validação SHA-256 remota: {err_seguro}",
                            "rollback_executado": rollback_ok,
                            "staging_descartado": usar_staging_atomico,
                        },
                    )
                raise TransferenciaRemotaError(
                    f"Não foi possível validar a integridade SHA-256 pós-deploy ({err_seguro}). {sufixo_msg}"
                ) from err

            if sha_remoto != sha_local:
                if usar_staging_atomico:
                    _limpar_staging(caminho_staging)
                    rollback_ok = False
                    sufixo_msg = "Arquivo remoto original preservado intacto."
                else:
                    rollback_ok = _executar_rollback()
                    sufixo_msg = (
                        "Rollback executado com sucesso a partir do backup."
                        if rollback_ok
                        else "Nenhum backup disponível ou falha no rollback."
                    )

                if auditor:
                    auditor.registrar(
                        operacao="deploy",
                        sucesso=False,
                        detalhes={
                            "origem_local": str(origem),
                            "destino_remoto": destino.uri_segura,
                            "erro": f"Checksum mismatch: local={sha_local}, remoto={sha_remoto}",
                            "rollback_executado": rollback_ok,
                            "staging_descartado": usar_staging_atomico,
                        },
                    )

                raise TransferenciaRemotaError(
                    f"Integridade violada pós-deploy! Hash local ({sha_local}) diverge do hash remoto ({sha_remoto}). {sufixo_msg}"
                )

        if usar_staging_atomico:
            try:
                cmd_promover = f"mv -f {shlex.quote(caminho_staging)} {shlex.quote(destino.caminho_remoto)}"
                cod_mv, _, err_mv = self.transporte.executar_comando(destino, cmd_promover)
                if cod_mv != 0:
                    raise TransferenciaRemotaError(
                        f"Falha ao promover arquivo temporário remoto (código {cod_mv}): {mascarar_uri_ssh(err_mv.strip())}"
                    )
            except Exception as err:
                _limpar_staging(caminho_staging)
                rollback_ok = _executar_rollback()
                err_seguro = mascarar_uri_ssh(str(err))
                if auditor:
                    auditor.registrar(
                        operacao="deploy",
                        sucesso=False,
                        detalhes={
                            "origem_local": str(origem),
                            "destino_remoto": destino.uri_segura,
                            "erro": err_seguro,
                            "rollback_executado": rollback_ok,
                        },
                    )
                if isinstance(err, TransferenciaRemotaError):
                    raise
                raise TransferenciaRemotaError(f"Falha ao promover pacote remoto: {err_seguro}") from err

        self.notificador(f"[OK] Publicação concluída com sucesso! Pacote ativo: {destino.caminho_remoto}")
        self.notificador_evento({
            "evento": "progresso",
            "etapa": "deploy_concluido",
            "percentual": 100.0,
            "mensagem": f"Publicação de {origem.name} concluída com sucesso.",
        })

        # 4. Registro no log oculto de auditoria
        if auditor:
            auditor.registrar(
                operacao="deploy",
                sucesso=True,
                detalhes={
                    "origem_local": str(origem),
                    "destino_remoto": destino.uri_segura,
                    "caminho_remoto": destino.caminho_remoto,
                    "backup_remoto": caminho_backup if backup_criado else None,
                    "sha256": sha_local,
                    "tamanho_bytes": tamanho_origem,
                },
            )

        return {
            "status": "sucesso",
            "origem_local": str(origem),
            "destino_remoto": destino.uri_segura,
            "caminho_remoto": destino.caminho_remoto,
            "backup_remoto": caminho_backup if backup_criado else None,
            "sha256": sha_local,
            "tamanho_bytes": tamanho_origem,
        }

    def limpar(self) -> None:
        """Descarta com segurança todos os diretórios temporários gerados pelas transferências."""
        for temp_dir in self._diretorios_temporarios:
            try:
                shutil.rmtree(temp_dir, ignore_errors=True)
            except Exception:
                pass
        self._diretorios_temporarios.clear()

    def __enter__(self) -> "ResolvedorCaminhoRemoto":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.limpar()

