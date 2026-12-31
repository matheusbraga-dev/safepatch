"""Transporte SSH nativo do sistema operacional (utiliza binários OpenSSH como scp e ssh)."""

from contextlib import contextmanager
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

from safepatch.domain.excecoes import AutenticacaoSSHError, TransferenciaRemotaError
from safepatch.infrastructure.remoto.transporte import (
    CallbackProgressoBytes,
    ItemRemotoInfo,
    ProtocoloTransporteSSH,
    montar_comando_sha256_remoto,
)
from safepatch.infrastructure.remoto.uri_ssh import InfoDestinoSSH

_PADROES_ERRO_AUTENTICACAO = (
    "Permission denied",
    "Authentication failed",
    "Host key verification failed",
    "Too many authentication failures",
)
_PADROES_ERRO_CONEXAO = (
    "Could not resolve hostname",
    "Connection refused",
    "Connection timed out",
    "Operation timed out",
    "No route to host",
    "Connection closed",
    "Network is unreachable",
)


_SEQ_SCP_INSEGURAS = (";", "`", "$(", "|", "&", "<", ">", "\n", "\r")


def _validar_caminho_scp_seguro(caminho_remoto: str) -> None:
    """Bloqueia caracteres de controle e metacaracteres de shell no caminho remoto do scp."""
    if not caminho_remoto or any(ord(ch) < 32 or ord(ch) == 127 for ch in caminho_remoto):
        raise TransferenciaRemotaError("Caminho remoto SSH contém caracteres de controle inválidos.")
    if caminho_remoto.startswith("-") or any(seq in caminho_remoto for seq in _SEQ_SCP_INSEGURAS):
        raise TransferenciaRemotaError("Caminho remoto SSH contém caracteres não permitidos para transferência SCP.")


class TransporteNativoOpenSSH(ProtocoloTransporteSSH):
    """Implementação do transporte SSH utilizando o cliente OpenSSH (scp/ssh) nativo do SO.

    Mantém a filosofia de Zero Dependências Externas do SafePatch.
    """

    def __init__(
        self,
        binario_scp: Optional[str] = None,
        binario_ssh: Optional[str] = None,
        ssh_estrito: bool = False,
    ):
        self.binario_scp = binario_scp or shutil.which("scp")
        self.binario_ssh = binario_ssh or shutil.which("ssh")
        self.ssh_estrito = ssh_estrito

    def _verificar_scp(self) -> None:
        """Verifica se o cliente OpenSSH (scp) está presente no PATH do sistema."""
        if not self.binario_scp:
            raise TransferenciaRemotaError(
                "O binário 'scp' do OpenSSH não foi encontrado no PATH do sistema operacional. "
                "Instale o cliente OpenSSH ou utilize 'pip install safepatch[ssh]' para transporte via Paramiko."
            )

    def _verificar_ssh(self) -> None:
        """Verifica se o cliente OpenSSH (ssh) está presente no PATH do sistema."""
        if not self.binario_ssh:
            raise TransferenciaRemotaError(
                "O binário 'ssh' do OpenSSH não foi encontrado no PATH do sistema operacional. "
                "Instale o cliente OpenSSH ou utilize 'pip install safepatch[ssh]' para transporte via Paramiko."
            )

    def _montar_opcoes_comuns(self, destino: InfoDestinoSSH, flag_porta: str = "-P") -> List[str]:
        """Monta argumentos comuns para scp (-P) e ssh (-p)."""
        opts: List[str] = []
        if destino.porta and destino.porta != 22:
            opts.extend([flag_porta, str(destino.porta)])

        if destino.chave_privada:
            caminho_chave = Path(destino.chave_privada).expanduser().resolve()
            if not caminho_chave.is_file():
                raise TransferenciaRemotaError(f"Arquivo de chave privada não encontrado: {destino.chave_privada}")
            opts.extend(["-i", str(caminho_chave)])

        politica_host_key = "yes" if self.ssh_estrito else "accept-new"
        opts.extend([
            "-o", f"StrictHostKeyChecking={politica_host_key}",
            "-o", "GSSAPIAuthentication=no",
            "-o", "ConnectTimeout=15",
            "-o", "ServerAliveInterval=15",
            "-o", "ServerAliveCountMax=3",
            "-o", "NumberOfPasswordPrompts=1",
        ])
        if self._eh_posix() and not destino.senha:
            mux_path = self._obter_control_path_posix()
            if mux_path:
                opts.extend([
                    "-o", "ControlMaster=auto",
                    "-o", "ControlPersist=90s",
                    "-o", f"ControlPath={mux_path}",
                ])
        if not destino.senha:
            opts.extend(["-o", "BatchMode=yes"])

        return opts

    @staticmethod
    def _eh_posix() -> bool:
        return os.name == "posix"

    @staticmethod
    def _obter_control_path_posix() -> Optional[str]:
        """Retorna ControlPath curto, dono único e permissão 0o700 (sem symlinks) para OpenSSH POSIX."""
        uid = getattr(os, "getuid", lambda: 0)()
        candidatos: List[Path] = [Path.home() / ".safepatch" / "ssh_mux"]
        xdg_runtime = os.environ.get("XDG_RUNTIME_DIR", "").strip()
        if xdg_runtime:
            candidatos.append(Path(xdg_runtime) / "safepatch_mux")
        candidatos.extend([
            Path(tempfile.gettempdir()) / f"safepatch_mux_{uid}",
            Path("/tmp") / f"safepatch_mux_{uid}",
        ])

        for pasta in candidatos:
            control_pattern = f"{pasta}/sp-%C"
            if len(control_pattern.encode("utf-8", errors="ignore")) > 60:
                continue
            try:
                try:
                    st = os.lstat(pasta)
                except FileNotFoundError:
                    pasta.mkdir(mode=0o700, parents=True, exist_ok=True)
                    st = os.lstat(pasta)

                if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                    continue
                if st.st_uid != uid:
                    continue
                if (st.st_mode & 0o777) != 0o700:
                    os.chmod(pasta, 0o700)
                return control_pattern
            except OSError:
                continue
        return None

    @staticmethod
    def _resolver_python_askpass() -> str:
        """Retorna caminho de executável Python capaz de escrever no stdout (evita pythonw.exe)."""
        exe = Path(sys.executable)
        if sys.platform == "win32" and exe.name.lower() == "pythonw.exe":
            candidato = exe.with_name("python.exe")
            if candidato.is_file():
                return str(candidato)
        return str(exe)

    @contextmanager
    def _contexto_askpass(self, senha: Optional[str]) -> Iterator[Optional[Dict[str, str]]]:
        """Prepara SSH_ASKPASS temporário sem gravar senha em disco nem em argumentos."""
        if not senha:
            yield None
            return

        with tempfile.TemporaryDirectory(
            prefix="safepatch_askpass_", ignore_cleanup_errors=True
        ) as tmp_dir:
            tmp_path = Path(tmp_dir)
            snippet_py = (
                "import os,sys;"
                "sys.stdout.buffer.write(os.environ.get('SAFEPATCH_ASKPASS_SECRET','').encode('utf-8')+b'\\n')"
            )
            if sys.platform == "win32":
                script = tmp_path / "askpass.cmd"
                script.write_text(
                    f'@echo off\r\n"%SAFEPATCH_ASKPASS_PYTHON%" -c "{snippet_py}"\r\n',
                    encoding="utf-8",
                )
            else:
                script = tmp_path / "askpass.sh"
                script.write_text(
                    f'#!/bin/sh\nexec "$SAFEPATCH_ASKPASS_PYTHON" -c "{snippet_py}"\n',
                    encoding="utf-8",
                )
                os.chmod(script, 0o700)

            env = os.environ.copy()
            env["SSH_ASKPASS"] = str(script)
            env["SSH_ASKPASS_REQUIRE"] = "force"
            env["DISPLAY"] = env.get("DISPLAY") or "safepatch:0"
            env["SAFEPATCH_ASKPASS_PYTHON"] = self._resolver_python_askpass()
            env["SAFEPATCH_ASKPASS_SECRET"] = senha
            yield env

    def _executar_subprocesso(
        self,
        comando: List[str],
        destino: InfoDestinoSSH,
        timeout: Optional[int] = 60,
        contexto_erro: str = "executar comando via SSH",
    ) -> subprocess.CompletedProcess:
        """Executa ssh/scp desacoplado do terminal (sem travar nem entrar em loop de senha)."""
        kwargs: Dict[str, Any] = {
            "capture_output": True,
            "text": True,
            "check": False,
            "stdin": subprocess.DEVNULL,
        }
        if timeout is not None:
            kwargs["timeout"] = timeout
        if os.name == "posix":
            kwargs["start_new_session"] = True
        elif sys.platform == "win32":
            create_no_window = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            if create_no_window:
                kwargs["creationflags"] = create_no_window

        try:
            with self._contexto_askpass(destino.senha) as env:
                if env is not None:
                    kwargs["env"] = env
                return subprocess.run(comando, **kwargs)
        except subprocess.TimeoutExpired as err:
            raise TransferenciaRemotaError(
                f"Tempo limite excedido ({timeout}s) ao {contexto_erro} em '{destino.uri_segura}'."
            ) from err
        except Exception as err:
            raise TransferenciaRemotaError(f"Erro ao {contexto_erro}: {err}") from err

    @staticmethod
    def _lancar_erro_autenticacao_ou_conexao(
        destino: InfoDestinoSSH, codigo: int, detalhe: str
    ) -> None:
        """Dispara imediatamente erros de autenticação ou falha de conexão de rede."""
        texto = detalhe or ""
        if any(p in texto for p in _PADROES_ERRO_AUTENTICACAO):
            raise AutenticacaoSSHError(
                f"Falha de autenticação SSH no servidor '{destino.host}': {texto}"
            )
        if codigo == 255 and any(p in texto for p in _PADROES_ERRO_CONEXAO):
            raise TransferenciaRemotaError(
                f"Falha de conexão SSH com '{destino.uri_segura}': {texto}"
            )

    def baixar_arquivo(
        self,
        destino: InfoDestinoSSH,
        caminho_destino_local: Path,
        notificador_progresso: Optional[CallbackProgressoBytes] = None,
    ) -> Path:
        """Transfere o arquivo remoto utilizando o utilitário nativo scp."""
        self._verificar_scp()
        _validar_caminho_scp_seguro(destino.caminho_remoto)
        caminho_destino_local.parent.mkdir(parents=True, exist_ok=True)
        if not self.binario_scp:
            raise TransferenciaRemotaError("Utilitário 'scp' não encontrado.")

        comando: List[str] = [self.binario_scp]
        comando.extend(self._montar_opcoes_comuns(destino, flag_porta="-P"))
        comando.append("--")
        comando.append(destino.especificador_scp)
        comando.append(str(caminho_destino_local))

        resultado = self._executar_subprocesso(
            comando, destino, timeout=600, contexto_erro="executar o comando 'scp'"
        )

        if resultado.returncode != 0:
            detalhe = resultado.stderr.strip() or resultado.stdout.strip() or f"Código de saída {resultado.returncode}"
            self._lancar_erro_autenticacao_ou_conexao(destino, resultado.returncode, detalhe)
            if "No such file" in detalhe or "does not exist" in detalhe:
                raise TransferenciaRemotaError(
                    f"O arquivo remoto '{destino.caminho_remoto}' não foi encontrado no servidor '{destino.host}'."
                )
            raise TransferenciaRemotaError(f"Falha na transferência remota via SCP de '{destino.uri_segura}': {detalhe}")

        if not caminho_destino_local.is_file():
            raise TransferenciaRemotaError(
                f"A transferência SCP concluiu mas o arquivo de destino não foi gerado: {caminho_destino_local}"
            )

        if notificador_progresso:
            tamanho = caminho_destino_local.stat().st_size
            notificador_progresso(tamanho, tamanho)

        return caminho_destino_local

    def enviar_arquivo(
        self,
        caminho_origem_local: Path,
        destino: InfoDestinoSSH,
        notificador_progresso: Optional[CallbackProgressoBytes] = None,
    ) -> None:
        """Transfere um arquivo local para o servidor remoto utilizando scp."""
        self._verificar_scp()
        _validar_caminho_scp_seguro(destino.caminho_remoto)
        origem = Path(caminho_origem_local).resolve()
        if not origem.is_file():
            raise TransferenciaRemotaError(f"Arquivo local para envio não encontrado: {origem}")
        if not self.binario_scp:
            raise TransferenciaRemotaError("Utilitário 'scp' não encontrado.")

        comando: List[str] = [self.binario_scp]
        comando.extend(self._montar_opcoes_comuns(destino, flag_porta="-P"))
        comando.append("--")
        comando.append(str(origem))
        comando.append(destino.especificador_scp)

        resultado = self._executar_subprocesso(
            comando, destino, timeout=600, contexto_erro="executar upload via 'scp'"
        )

        if resultado.returncode != 0:
            detalhe = resultado.stderr.strip() or resultado.stdout.strip() or f"Código de saída {resultado.returncode}"
            self._lancar_erro_autenticacao_ou_conexao(destino, resultado.returncode, detalhe)
            raise TransferenciaRemotaError(f"Falha no envio de arquivo via SCP para '{destino.uri_segura}': {detalhe}")

        if notificador_progresso:
            tamanho = origem.stat().st_size
            notificador_progresso(tamanho, tamanho)

    def executar_comando(
        self,
        destino: InfoDestinoSSH,
        comando: str,
    ) -> Tuple[int, str, str]:
        """Executa um comando remoto utilizando o utilitário nativo ssh."""
        self._verificar_ssh()
        if not self.binario_ssh:
            raise TransferenciaRemotaError("Utilitário 'ssh' não encontrado.")
        cmd: List[str] = [self.binario_ssh]
        cmd.extend(self._montar_opcoes_comuns(destino, flag_porta="-p"))

        alvo_ssh = f"{destino.usuario}@{destino.host}" if destino.usuario else destino.host
        cmd.append("-T")
        cmd.append("--")
        cmd.append(alvo_ssh)
        cmd.append(comando)

        resultado = self._executar_subprocesso(
            cmd, destino, timeout=60, contexto_erro="executar comando via SSH"
        )
        return resultado.returncode, resultado.stdout, resultado.stderr

    def calcular_sha256(
        self,
        destino: InfoDestinoSSH,
        caminho_remoto: Optional[str] = None,
    ) -> str:
        """Calcula o hash SHA-256 do arquivo remoto executando ferramentas nativas (sha256sum/shasum/python3)."""
        alvo = caminho_remoto or destino.caminho_remoto
        cmd_remoto = montar_comando_sha256_remoto(alvo)
        codigo, stdout, stderr = self.executar_comando(destino, cmd_remoto)
        if codigo != 0:
            detalhe = stderr.strip() or stdout.strip()
            self._lancar_erro_autenticacao_ou_conexao(destino, codigo, detalhe)
            raise TransferenciaRemotaError(
                f"Não foi possível calcular o SHA-256 de '{alvo}' no servidor '{destino.host}': {detalhe}"
            )

        match = re.search(r"\b([a-fA-F0-9]{64})\b", stdout)
        if not match:
            raise TransferenciaRemotaError(
                f"Saída inesperada ao calcular SHA-256 remoto de '{alvo}': {stdout.strip()}"
            )
        return match.group(1).lower()

    def listar_diretorio(
        self,
        destino: InfoDestinoSSH,
        caminho_dir: Optional[str] = None,
    ) -> List[ItemRemotoInfo]:
        """Lista os arquivos e subdiretórios remotos."""
        alvo = caminho_dir or destino.caminho_remoto or "."
        alvo_seguro = shlex.quote(alvo)

        # Tenta listar estruturadamente via script python one-liner remoto
        script_python = (
            "python3 -c \""
            "import os, sys, json, datetime; "
            "p = os.path.expanduser(sys.argv[1]); "
            "res = []; "
            "try:\n"
            "    entries = list(os.scandir(p))\n"
            "    for e in entries:\n"
            "        try:\n"
            "            st = e.stat(follow_symlinks=False)\n"
            "            eh_d = e.is_dir()\n"
            "            mtime = datetime.datetime.fromtimestamp(st.st_mtime, datetime.timezone.utc).isoformat() if st.st_mtime else None\n"
            "            res.append({'nome': e.name, 'caminho': e.path.replace('\\\\\\\\', '/'), 'eh_diretorio': eh_d, 'tamanho_bytes': st.st_size if not eh_d else 0, 'modificado_em': mtime})\n"
            "        except Exception:\n"
            "            pass\n"
            "    print('__SAFEPATCH_JSON__' + json.dumps(res))\n"
            "except Exception as err:\n"
            "    print('__ERR__' + str(err), file=sys.stderr)\n"
            f"\" {alvo_seguro}"
        )

        codigo, stdout, stderr = self.executar_comando(destino, script_python)
        if codigo != 0:
            self._lancar_erro_autenticacao_ou_conexao(destino, codigo, stderr.strip() or stdout.strip())

        if codigo == 0 and "__SAFEPATCH_JSON__" in stdout:
            partes = stdout.split("__SAFEPATCH_JSON__", 1)
            try:
                dados = json.loads(partes[1].strip())
                itens = [
                    ItemRemotoInfo(
                        nome=item["nome"],
                        caminho=item["caminho"],
                        eh_diretorio=item["eh_diretorio"],
                        tamanho_bytes=item.get("tamanho_bytes", 0),
                        modificado_em=item.get("modificado_em"),
                    )
                    for item in dados
                    if item.get("nome")
                    and item["nome"] not in (".", "..")
                    and "/" not in item["nome"]
                    and "\\" not in item["nome"]
                ]
                # Ordena: diretórios primeiro, depois arquivos alfabeticamente
                itens.sort(key=lambda x: (not x.eh_diretorio, x.nome.lower()))
                return itens
            except Exception:
                pass

        # Fallback: comando ls -la
        codigo_ls, stdout_ls, stderr_ls = self.executar_comando(destino, f"ls -la {alvo_seguro}")
        if codigo_ls != 0:
            detalhe_ls = stderr_ls.strip() or stdout_ls.strip()
            self._lancar_erro_autenticacao_ou_conexao(destino, codigo_ls, detalhe_ls)
            raise TransferenciaRemotaError(
                f"Erro ao listar diretório remoto '{alvo}' no servidor '{destino.host}': {detalhe_ls}"
            )

        itens_ls: List[ItemRemotoInfo] = []
        caminho_base = alvo.rstrip("/")
        for linha in stdout_ls.splitlines():
            linha = linha.strip()
            if not linha or linha.startswith("total"):
                continue
            partes = linha.split(None, 8)
            if len(partes) < 9:
                continue

            perms = partes[0]
            nome = partes[8]
            if not nome or nome in (".", "..") or "/" in nome or "\\" in nome:
                continue

            eh_dir = perms.startswith("d")
            try:
                tamanho = int(partes[4]) if not eh_dir else 0
            except ValueError:
                tamanho = 0

            caminho_completo = f"{caminho_base}/{nome}"
            itens_ls.append(
                ItemRemotoInfo(
                    nome=nome,
                    caminho=caminho_completo,
                    eh_diretorio=eh_dir,
                    tamanho_bytes=tamanho,
                    permissoes=perms,
                )
            )

        itens_ls.sort(key=lambda x: (not x.eh_diretorio, x.nome.lower()))
        return itens_ls
