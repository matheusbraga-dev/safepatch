"""Testes unitários para o módulo de conectividade SSH e destinos remotos."""

import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from tests.helpers import SAMPLE_BASE

from safepatch.domain.excecoes import AutenticacaoSSHError, TransferenciaRemotaError
from safepatch.infrastructure.remoto.resolvedor_ssh import ResolvedorCaminhoRemoto
from safepatch.infrastructure.remoto.transporte_nativo import TransporteNativoOpenSSH
from safepatch.infrastructure.remoto.uri_ssh import (
    InfoDestinoSSH,
    eh_destino_ssh,
    parsear_destino_ssh,
)


class TestUriSSH(unittest.TestCase):
    def test_parsear_uri_ssh_completa(self):
        destino = parsear_destino_ssh("ssh://deploy:senha123@192.168.1.100:2222/opt/app/prod.jar")
        self.assertIsNotNone(destino)
        self.assertEqual(destino.host, "192.168.1.100")
        self.assertEqual(destino.porta, 2222)
        self.assertEqual(destino.usuario, "deploy")
        self.assertEqual(destino.senha, "senha123")
        self.assertEqual(destino.caminho_remoto, "/opt/app/prod.jar")
        self.assertEqual(destino.nome_arquivo, "prod.jar")
        self.assertNotIn("senha123", destino.uri_segura)
        self.assertIn("deploy@192.168.1.100:2222", destino.uri_segura)

    def test_parsear_formato_scp_classico(self):
        destino = parsear_destino_ssh("admin@servidor.empresa.com:/var/deploy/app.war")
        self.assertIsNotNone(destino)
        self.assertEqual(destino.host, "servidor.empresa.com")
        self.assertEqual(destino.usuario, "admin")
        self.assertEqual(destino.porta, 22)
        self.assertEqual(destino.caminho_remoto, "/var/deploy/app.war")
        self.assertEqual(destino.nome_arquivo, "app.war")
        self.assertEqual(destino.especificador_scp, "admin@servidor.empresa.com:/var/deploy/app.war")

    def test_parsear_host_sem_usuario(self):
        destino = parsear_destino_ssh("servidor:/var/app.jar", chave_privada="~/.ssh/id_rsa", porta_padrao=2200)
        self.assertIsNotNone(destino)
        self.assertEqual(destino.host, "servidor")
        self.assertIsNone(destino.usuario)
        self.assertEqual(destino.porta, 2200)
        self.assertEqual(destino.chave_privada, "~/.ssh/id_rsa")

    def test_ignora_caminhos_locais(self):
        self.assertIsNone(parsear_destino_ssh(r"C:\workspace\app.jar"))
        self.assertIsNone(parsear_destino_ssh("d:/workspace/app.jar"))
        self.assertIsNone(parsear_destino_ssh("/home/usuario/app.jar"))
        self.assertIsNone(parsear_destino_ssh("./target/app.jar"))
        self.assertIsNone(parsear_destino_ssh(Path("relatorio.json")))

    def test_rejeita_controle_e_sanitiza_nome_reservado_windows(self):
        self.assertIsNone(parsear_destino_ssh("ssh://deploy@srv/opt/app\n.jar"))
        self.assertIsNone(parsear_destino_ssh("deploy@srv:/opt/app\x00.jar"))
        self.assertEqual(InfoDestinoSSH(host="srv", caminho_remoto="/opt/CON.jar").nome_arquivo, "pacote_remoto.jar")
        self.assertEqual(InfoDestinoSSH(host="srv", caminho_remoto="/opt/a:b.jar").nome_arquivo, "pacote_remoto.jar")

    def test_eh_destino_ssh_booleano(self):
        self.assertTrue(eh_destino_ssh("deploy@servidor:/app.jar"))
        self.assertTrue(eh_destino_ssh("ssh://servidor/app.jar"))
        self.assertFalse(eh_destino_ssh("app.jar"))
        self.assertFalse(eh_destino_ssh(r"C:\app.jar"))


class TestTransporteNativoOpenSSH(unittest.TestCase):
    @patch("shutil.which", return_value=None)
    def test_falha_se_scp_nao_encontrado(self, _mock_which):
        transporte = TransporteNativoOpenSSH(binario_scp=None)
        destino = InfoDestinoSSH(host="servidor", caminho_remoto="/app.jar")
        with self.assertRaises(TransferenciaRemotaError) as ctx:
            transporte.baixar_arquivo(destino, Path("dest.jar"))
        self.assertIn("OpenSSH não foi encontrado", str(ctx.exception))

    @patch("subprocess.run")
    def test_download_scp_sucesso(self, mock_run):
        mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")

        with tempfile.TemporaryDirectory() as tmp_dir:
            dest = Path(tmp_dir) / "app.jar"
            # Simula que o SCP gerou o arquivo no disco
            dest.write_text("conteudo jar simulado", encoding="utf-8")

            transporte = TransporteNativoOpenSSH(binario_scp="/usr/bin/scp")
            destino = InfoDestinoSSH(host="servidor", caminho_remoto="/opt/app.jar", usuario="deploy", porta=2222)

            res = transporte.baixar_arquivo(destino, dest)
            self.assertEqual(res, dest)
            self.assertTrue(dest.exists())

            # Verifica se o comando SCP foi montado com parâmetros corretos
            args_chamada = mock_run.call_args[0][0]
            self.assertEqual(args_chamada[0], "/usr/bin/scp")
            self.assertIn("-P", args_chamada)
            self.assertIn("2222", args_chamada)
            self.assertIn("deploy@servidor:/opt/app.jar", args_chamada)

    @patch("subprocess.run")
    def test_download_scp_erro_autenticacao(self, mock_run):
        mock_run.return_value = MagicMock(
            returncode=1,
            stdout="",
            stderr="Permission denied (publickey,password).",
        )
        transporte = TransporteNativoOpenSSH(binario_scp="/usr/bin/scp")
        destino = InfoDestinoSSH(host="servidor", caminho_remoto="/opt/app.jar", usuario="deploy")

        with tempfile.TemporaryDirectory() as tmp_dir:
            dest = Path(tmp_dir) / "app.jar"
            with self.assertRaises(AutenticacaoSSHError) as ctx:
                transporte.baixar_arquivo(destino, dest)
            self.assertIn("Falha de autenticação SSH", str(ctx.exception))

    @patch("subprocess.run")
    def test_download_scp_arquivo_inexistente(self, mock_run):
        mock_run.return_value = MagicMock(
            returncode=1,
            stdout="",
            stderr="scp: /opt/nao_existe.jar: No such file or directory",
        )
        transporte = TransporteNativoOpenSSH(binario_scp="/usr/bin/scp")
        destino = InfoDestinoSSH(host="servidor", caminho_remoto="/opt/nao_existe.jar", usuario="deploy")

        with tempfile.TemporaryDirectory() as tmp_dir:
            dest = Path(tmp_dir) / "app.jar"
            with self.assertRaises(TransferenciaRemotaError) as ctx:
                transporte.baixar_arquivo(destino, dest)
            self.assertIn("não foi encontrado no servidor", str(ctx.exception))


class TestResolvedorCaminhoRemoto(unittest.TestCase):
    def test_caminho_local_nao_aciona_transporte(self):
        transporte_mock = MagicMock()
        resolvedor = ResolvedorCaminhoRemoto(transporte=transporte_mock)

        caminho_local = Path("arquivo_local.jar")
        resultado = resolvedor.resolver(caminho_local)
        self.assertEqual(resultado, caminho_local)
        transporte_mock.baixar_arquivo.assert_not_called()

    def test_caminho_remoto_baixa_e_limpa_ao_sair(self):
        transporte_mock = MagicMock()
        temp_baixado = None

        def simular_download(destino, caminho_destino_local, notificador_progresso=None):
            caminho_destino_local.write_bytes(SAMPLE_BASE.read_bytes())
            if notificador_progresso:
                notificador_progresso(100, 100)
            return caminho_destino_local

        transporte_mock.baixar_arquivo.side_effect = simular_download

        eventos = []
        mensagens = []
        with ResolvedorCaminhoRemoto(
            transporte=transporte_mock,
            notificador=mensagens.append,
            notificador_evento=eventos.append,
        ) as resolvedor:
            resultado = resolvedor.resolver(
                "deploy@servidor.com:/var/app/app.jar",
                chave_ssh="~/.ssh/id_rsa",
                porta_ssh=22,
            )
            self.assertTrue(resultado.exists())
            self.assertEqual(resultado.name, "app.jar")
            temp_baixado = resultado

            # Confirma emissão de eventos de progresso do SSH
            self.assertTrue(any(e.get("etapa") == "download_ssh_inicio" for e in eventos))
            self.assertTrue(any(e.get("etapa") == "download_ssh_concluido" for e in eventos))

        # Ao sair do bloco 'with', a pasta temporária deve ter sido excluída
        self.assertFalse(temp_baixado.exists())

    def test_caminho_remoto_com_copia_backup_local(self):
        transporte_mock = MagicMock()

        def simular_download(destino, caminho_destino_local, notificador_progresso=None):
            caminho_destino_local.write_text("conteudo jar", encoding="utf-8")
            return caminho_destino_local

        transporte_mock.baixar_arquivo.side_effect = simular_download

        with tempfile.TemporaryDirectory() as dir_backup:
            with ResolvedorCaminhoRemoto(transporte=transporte_mock) as resolvedor:
                resolvedor.resolver(
                    "deploy@servidor.com:/var/app/app-producao.jar",
                    dir_copia_local=dir_backup,
                )

            # Cópia de backup deve persistir no dir_backup mesmo após o resolvedor fechar
            copia_persistente = Path(dir_backup) / "app-producao.jar"
            self.assertTrue(copia_persistente.exists())
            self.assertEqual(copia_persistente.read_text(encoding="utf-8"), "conteudo jar")


class TestItemRemotoInfo(unittest.TestCase):
    def test_propriedades_item_remoto(self):
        from safepatch.infrastructure.remoto.transporte import ItemRemotoInfo

        pasta = ItemRemotoInfo(nome="libs", caminho="/opt/app/libs", eh_diretorio=True)
        self.assertTrue(pasta.eh_diretorio)
        self.assertFalse(pasta.eh_pacote)
        self.assertEqual(pasta.tamanho_formatado, "<DIR>")

        pacote = ItemRemotoInfo(nome="app.jar", caminho="/opt/app/app.jar", eh_diretorio=False, tamanho_bytes=1048576)
        self.assertFalse(pacote.eh_diretorio)
        self.assertTrue(pacote.eh_pacote)
        self.assertEqual(pacote.tamanho_formatado, "1.0 MB")

        dicionario = pacote.to_dict()
        self.assertEqual(dicionario["nome"], "app.jar")
        self.assertEqual(dicionario["eh_pacote"], True)
        self.assertEqual(dicionario["tamanho_bytes"], 1048576)


class TestTransporteNativoOperacoesAvancadas(unittest.TestCase):
    @patch("subprocess.run")
    def test_enviar_arquivo_sucesso(self, mock_run):
        mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")
        transporte = TransporteNativoOpenSSH(binario_scp="/usr/bin/scp")
        destino = InfoDestinoSSH(host="servidor", caminho_remoto="/opt/app.jar", usuario="deploy", porta=2222)

        with tempfile.NamedTemporaryFile(delete=False) as tmp:
            tmp.write(b"novo patch jar")
            tmp_path = Path(tmp.name)

        try:
            transporte.enviar_arquivo(tmp_path, destino)
            args_chamada = mock_run.call_args[0][0]
            self.assertEqual(args_chamada[0], "/usr/bin/scp")
            self.assertIn("-P", args_chamada)
            self.assertIn("2222", args_chamada)
            self.assertIn(str(tmp_path.resolve()), args_chamada)
            self.assertIn("deploy@servidor:/opt/app.jar", args_chamada)
        finally:
            tmp_path.unlink(missing_ok=True)

    @patch("subprocess.run")
    def test_executar_comando_sucesso(self, mock_run):
        mock_run.return_value = MagicMock(returncode=0, stdout="saida comando", stderr="")
        transporte = TransporteNativoOpenSSH(binario_ssh="/usr/bin/ssh")
        destino = InfoDestinoSSH(host="servidor", caminho_remoto="/opt", usuario="admin", porta=2200)

        cod, out, err = transporte.executar_comando(destino, "uname -a")
        self.assertEqual(cod, 0)
        self.assertEqual(out, "saida comando")
        args_chamada = mock_run.call_args[0][0]
        self.assertEqual(args_chamada[0], "/usr/bin/ssh")
        self.assertIn("-p", args_chamada)
        self.assertIn("2200", args_chamada)
        self.assertIn("admin@servidor", args_chamada)
        self.assertIn("uname -a", args_chamada)

    @patch.object(TransporteNativoOpenSSH, "executar_comando")
    def test_calcular_sha256_sucesso(self, mock_exec):
        hash_esperado = "a" * 64
        mock_exec.return_value = (0, f"{hash_esperado}  /opt/app.jar\n", "")
        transporte = TransporteNativoOpenSSH()
        destino = InfoDestinoSSH(host="servidor", caminho_remoto="/opt/app.jar")

        res = transporte.calcular_sha256(destino)
        self.assertEqual(res, hash_esperado)

    @patch.object(TransporteNativoOpenSSH, "executar_comando")
    def test_listar_diretorio_com_json(self, mock_exec):
        json_simulado = (
            '__SAFEPATCH_JSON__[{"nome": "libs", "caminho": "/opt/app/libs", "eh_diretorio": true, "tamanho_bytes": 0}, '
            '{"nome": "app.jar", "caminho": "/opt/app/app.jar", "eh_diretorio": false, "tamanho_bytes": 1024}]'
        )
        mock_exec.return_value = (0, json_simulado, "")
        transporte = TransporteNativoOpenSSH()
        destino = InfoDestinoSSH(host="servidor", caminho_remoto="/opt/app")

        itens = transporte.listar_diretorio(destino)
        self.assertEqual(len(itens), 2)
        self.assertTrue(itens[0].eh_diretorio)
        self.assertEqual(itens[0].nome, "libs")
        self.assertFalse(itens[1].eh_diretorio)
        self.assertEqual(itens[1].nome, "app.jar")

    @patch.object(TransporteNativoOpenSSH, "executar_comando")
    def test_listar_diretorio_fallback_ls_la(self, mock_exec):
        # Primeiro comando (python) falha, segundo (ls -la) tem sucesso
        mock_exec.side_effect = [
            (127, "", "python3: command not found"),
            (0, "total 12\ndrwxr-xr-x 2 user grp 4096 Oct 28 20:00 config\n-rw-r--r-- 1 user grp 2048 Oct 28 20:01 app.jar\n", ""),
        ]
        transporte = TransporteNativoOpenSSH()
        destino = InfoDestinoSSH(host="servidor", caminho_remoto="/opt/app")

        itens = transporte.listar_diretorio(destino)
        self.assertEqual(len(itens), 2)
        self.assertEqual(itens[0].nome, "config")
        self.assertTrue(itens[0].eh_diretorio)
        self.assertEqual(itens[1].nome, "app.jar")
        self.assertEqual(itens[1].tamanho_bytes, 2048)


class TestResolvedorPublicacaoERollback(unittest.TestCase):
    def test_publicar_remoto_sucesso_com_backup_e_auditoria(self):
        transporte_mock = MagicMock()
        auditor_mock = MagicMock()

        # Simula backup executado com sucesso
        transporte_mock.executar_comando.return_value = (0, "backup ok", "")

        with tempfile.NamedTemporaryFile(delete=False) as tmp:
            tmp.write(b"conteudo novo jar compilado")
            tmp_path = Path(tmp.name)

        try:
            import hashlib
            hash_correto = hashlib.sha256(tmp_path.read_bytes()).hexdigest().lower()
            transporte_mock.calcular_sha256.return_value = hash_correto

            with ResolvedorCaminhoRemoto(transporte=transporte_mock) as resolvedor:
                resultado = resolvedor.publicar_remoto(
                    caminho_origem_local=tmp_path,
                    destino_uri="deploy@servidor.com:/var/app/app.jar",
                    criar_backup=True,
                    verificar_integridade=True,
                    auditor=auditor_mock,
                )

                self.assertEqual(resultado["status"], "sucesso")
                self.assertEqual(resultado["sha256"], hash_correto)
                self.assertIsNotNone(resultado["backup_remoto"])
                self.assertIn("app.jar.bak_", resultado["backup_remoto"])

                # Verifica envio
                transporte_mock.enviar_arquivo.assert_called_once()
                # Verifica auditoria
                auditor_mock.registrar.assert_called_once()
                args_auditoria = auditor_mock.registrar.call_args[1]
                self.assertEqual(args_auditoria["operacao"], "deploy")
                self.assertTrue(args_auditoria["sucesso"])
        finally:
            tmp_path.unlink(missing_ok=True)

    def test_publicar_remoto_falha_sha256_dispara_rollback(self):
        transporte_mock = MagicMock()
        auditor_mock = MagicMock()

        # Backup remoto criado com sucesso
        transporte_mock.executar_comando.return_value = (0, "backup ok", "")
        # Retorna hash corrompido no remoto
        transporte_mock.calcular_sha256.return_value = "0" * 64

        with tempfile.NamedTemporaryFile(delete=False) as tmp:
            tmp.write(b"conteudo confiavel")
            tmp_path = Path(tmp.name)

        try:
            with ResolvedorCaminhoRemoto(transporte=transporte_mock) as resolvedor:
                # 1. Divergência SHA-256 na etapa de staging limpa temporário e preserva produção intacta
                with self.assertRaises(TransferenciaRemotaError) as ctx:
                    resolvedor.publicar_remoto(
                        caminho_origem_local=tmp_path,
                        destino_uri="deploy@servidor.com:/var/app/app.jar",
                        criar_backup=True,
                        verificar_integridade=True,
                        auditor=auditor_mock,
                    )

                self.assertIn("Integridade violada", str(ctx.exception))
                self.assertIn("Arquivo remoto original preservado intacto", str(ctx.exception))
                chamadas = transporte_mock.executar_comando.call_args_list
                self.assertTrue(any("rm -f" in str(chamada) and ".safepatch_tmp_" in str(chamada) for chamada in chamadas))
                auditor_mock.registrar.assert_called_once()
                args_auditoria = auditor_mock.registrar.call_args[1]
                self.assertEqual(args_auditoria["operacao"], "deploy")
                self.assertFalse(args_auditoria["sucesso"])
                self.assertTrue(args_auditoria["detalhes"]["staging_descartado"])

                # 2. Falha ao promover via mv -f aciona rollback automático a partir do .bak
                import hashlib as _hl
                hash_ok = _hl.sha256(tmp_path.read_bytes()).hexdigest().lower()
                transporte_mock.reset_mock()
                auditor_mock.reset_mock()
                transporte_mock.calcular_sha256.return_value = hash_ok
                transporte_mock.executar_comando.side_effect = [
                    (0, "backup ok", ""),
                    (1, "", "mv error"),
                    (0, "", ""),
                    (0, "rollback ok", ""),
                ]
                with self.assertRaises(TransferenciaRemotaError):
                    resolvedor.publicar_remoto(
                        caminho_origem_local=tmp_path,
                        destino_uri="deploy@servidor.com:/var/app/app.jar",
                        criar_backup=True,
                        verificar_integridade=True,
                        auditor=auditor_mock,
                    )
                chamadas_rb = transporte_mock.executar_comando.call_args_list
                self.assertTrue(any("cp -p" in str(chamada) and "app.jar.bak_" in str(chamada) for chamada in chamadas_rb))
                self.assertTrue(auditor_mock.registrar.call_args[1]["detalhes"]["rollback_executado"])
        finally:
            tmp_path.unlink(missing_ok=True)


class TestTransporteParamiko(unittest.TestCase):
    def test_falha_sem_paramiko_instalado(self):
        with patch("safepatch.infrastructure.remoto.transporte_paramiko.TEM_PARAMIKO", False):
            from safepatch.infrastructure.remoto.transporte_paramiko import TransporteParamiko
            with self.assertRaises(ImportError) as ctx:
                TransporteParamiko()
            self.assertIn("paramiko' não está instalada", str(ctx.exception))

    def test_operacoes_paramiko_mockadas(self):
        mock_paramiko = MagicMock()
        mock_cliente = MagicMock()
        mock_paramiko.SSHClient.return_value = mock_cliente
        mock_sftp = MagicMock()
        mock_cliente.open_sftp.return_value = mock_sftp

        with patch("safepatch.infrastructure.remoto.transporte_paramiko.TEM_PARAMIKO", True), \
             patch("safepatch.infrastructure.remoto.transporte_paramiko.paramiko", mock_paramiko):
            from safepatch.infrastructure.remoto.transporte_paramiko import TransporteParamiko
            transporte = TransporteParamiko()
            destino = InfoDestinoSSH(host="servidor", caminho_remoto="/opt/app.jar", usuario="user", senha="pwd")

            # 1. Download
            with tempfile.NamedTemporaryFile(delete=False) as tmp:
                tmp_dest = Path(tmp.name)
            try:
                transporte.baixar_arquivo(destino, tmp_dest)
                mock_sftp.get.assert_called_once()
            finally:
                tmp_dest.unlink(missing_ok=True)

            # 2. Upload
            with tempfile.NamedTemporaryFile(delete=False) as tmp:
                tmp.write(b"patch")
                tmp_orig = Path(tmp.name)
            try:
                transporte.enviar_arquivo(tmp_orig, destino)
                mock_sftp.put.assert_called_once()
            finally:
                tmp_orig.unlink(missing_ok=True)

            # 3. Execução de comando
            mock_channel = MagicMock()
            mock_channel.recv_exit_status.return_value = 0
            mock_stdout = MagicMock()
            mock_stdout.channel = mock_channel
            mock_stdout.read.return_value = b"ok"
            mock_stderr = MagicMock()
            mock_stderr.read.return_value = b""
            mock_cliente.exec_command.return_value = (MagicMock(), mock_stdout, mock_stderr)

            cod, out, err = transporte.executar_comando(destino, "ls")
            self.assertEqual(cod, 0)
            self.assertEqual(out, "ok")

            # 4. Cálculo de SHA-256 via utilitário remoto
            mock_stdout.read.return_value = b"b" * 64
            sha = transporte.calcular_sha256(destino)
            self.assertEqual(sha, "b" * 64)

            # 5. Listagem de diretório
            attr_pasta = MagicMock(filename="libs", st_mode=0o040755, st_size=0, st_mtime=1600000000)
            attr_arquivo = MagicMock(filename="app.jar", st_mode=0o100644, st_size=2048, st_mtime=1600000000)
            mock_sftp.listdir_attr.return_value = [attr_pasta, attr_arquivo]

            itens = transporte.listar_diretorio(destino, "/opt")
            self.assertEqual(len(itens), 2)
            self.assertTrue(itens[0].eh_diretorio)
            self.assertEqual(itens[0].nome, "libs")
            self.assertFalse(itens[1].eh_diretorio)
            self.assertEqual(itens[1].nome, "app.jar")

    def test_paramiko_erros_autenticacao_e_conexao(self):
        mock_paramiko = MagicMock()
        mock_cliente = MagicMock()
        mock_paramiko.SSHClient.return_value = mock_cliente

        class AuthException(Exception):
            pass
        mock_paramiko.AuthenticationException = AuthException
        mock_cliente.connect.side_effect = AuthException("Senha incorreta")

        with patch("safepatch.infrastructure.remoto.transporte_paramiko.TEM_PARAMIKO", True), \
             patch("safepatch.infrastructure.remoto.transporte_paramiko.paramiko", mock_paramiko):
            from safepatch.infrastructure.remoto.transporte_paramiko import TransporteParamiko
            transporte = TransporteParamiko()
            destino = InfoDestinoSSH(host="servidor", caminho_remoto="/opt/app.jar", usuario="user", senha="pwd")

            with self.assertRaises(AutenticacaoSSHError):
                transporte._criar_cliente(destino)

            mock_cliente.connect.side_effect = ConnectionResetError("Conexão recusada")
            with self.assertRaises(TransferenciaRemotaError):
                transporte._criar_cliente(destino)

    def test_paramiko_sha256_streaming_fallback(self):
        mock_paramiko = MagicMock()
        mock_cliente = MagicMock()
        mock_paramiko.SSHClient.return_value = mock_cliente
        mock_sftp = MagicMock()
        mock_cliente.open_sftp.return_value = mock_sftp

        # Simula comando falhando (retorno 1)
        mock_channel = MagicMock()
        mock_channel.recv_exit_status.return_value = 1
        mock_stdout = MagicMock()
        mock_stdout.channel = mock_channel
        mock_stdout.read.return_value = b""
        mock_cliente.exec_command.return_value = (MagicMock(), mock_stdout, MagicMock())

        # Simula leitura streaming SFTP
        arquivo_simulado = MagicMock()
        arquivo_simulado.read.side_effect = [b"conteudo do jar remoto", b""]
        mock_sftp.open.return_value.__enter__.return_value = arquivo_simulado

        with patch("safepatch.infrastructure.remoto.transporte_paramiko.TEM_PARAMIKO", True), \
             patch("safepatch.infrastructure.remoto.transporte_paramiko.paramiko", mock_paramiko):
            from safepatch.infrastructure.remoto.transporte_paramiko import TransporteParamiko
            transporte = TransporteParamiko()
            destino = InfoDestinoSSH(host="servidor", caminho_remoto="/opt/app.jar")

            import hashlib
            hash_esperado = hashlib.sha256(b"conteudo do jar remoto").hexdigest().lower()

            sha = transporte.calcular_sha256(destino)
            self.assertEqual(sha, hash_esperado)


class TestTransporteNativoErros(unittest.TestCase):
    @patch("subprocess.run")
    def test_enviar_arquivo_erro_permissao(self, mock_run):
        mock_run.return_value = MagicMock(returncode=1, stdout="", stderr="Permission denied (publickey)")
        transporte = TransporteNativoOpenSSH(binario_scp="/usr/bin/scp")
        destino = InfoDestinoSSH(host="servidor", caminho_remoto="/opt/app.jar")

        with tempfile.NamedTemporaryFile(delete=False) as tmp:
            tmp.write(b"dados")
            tmp_path = Path(tmp.name)

        try:
            with self.assertRaises(AutenticacaoSSHError):
                transporte.enviar_arquivo(tmp_path, destino)
        finally:
            tmp_path.unlink(missing_ok=True)

    @patch.object(TransporteNativoOpenSSH, "executar_comando")
    def test_calcular_sha256_erro_retorno_invalido(self, mock_exec):
        mock_exec.return_value = (0, "saida sem hash valido", "")
        transporte = TransporteNativoOpenSSH()
        destino = InfoDestinoSSH(host="servidor", caminho_remoto="/opt/app.jar")

        with self.assertRaises(TransferenciaRemotaError) as ctx:
            transporte.calcular_sha256(destino)
        self.assertIn("Saída inesperada ao calcular SHA-256", str(ctx.exception))


class TestSegurancaRemotaSSH(unittest.TestCase):
    def test_rejeita_host_e_usuario_com_hifen_inicial(self):
        self.assertIsNone(parsear_destino_ssh("ssh://-oProxyCommand=calc/opt/app.jar"))
        self.assertIsNone(parsear_destino_ssh("-oProxyCommand=calc:/opt/app.jar"))
        self.assertIsNone(parsear_destino_ssh("-admin@servidor:/opt/app.jar"))
        self.assertIsNone(parsear_destino_ssh("ssh://-admin@servidor/opt/app.jar"))

    def test_nome_arquivo_protegido_contra_path_traversal(self):
        destino_pai = InfoDestinoSSH(host="servidor", caminho_remoto="/opt/..")
        self.assertEqual(destino_pai.nome_arquivo, "pacote_remoto.jar")
        destino_ponto = InfoDestinoSSH(host="servidor", caminho_remoto="/opt/.")
        self.assertEqual(destino_ponto.nome_arquivo, "pacote_remoto.jar")

    @patch("subprocess.run")
    def test_transporte_nativo_insere_separador_opcoes(self, mock_run):
        mock_run.return_value = MagicMock(returncode=0, stdout="ok", stderr="")
        transporte = TransporteNativoOpenSSH(binario_ssh="/usr/bin/ssh", binario_scp="/usr/bin/scp")
        destino = InfoDestinoSSH(host="servidor", caminho_remoto="/opt/app.jar", usuario="deploy")

        transporte.executar_comando(destino, "ls")
        args_ssh = mock_run.call_args[0][0]
        self.assertIn("--", args_ssh)
        self.assertLess(args_ssh.index("--"), args_ssh.index("deploy@servidor"))

    @patch.object(TransporteNativoOpenSSH, "executar_comando")
    def test_calcular_sha256_escapa_aspas_simples(self, mock_exec):
        mock_exec.return_value = (0, ("b" * 64) + "  ok\n", "")
        transporte = TransporteNativoOpenSSH()
        destino = InfoDestinoSSH(host="servidor", caminho_remoto="/opt/app';id;#.jar")

        sha = transporte.calcular_sha256(destino)
        self.assertEqual(sha, "b" * 64)
        cmd_enviado = mock_exec.call_args[0][1]
        self.assertNotIn("'/opt/app';id;#.jar'", cmd_enviado)

    def test_paramiko_carrega_known_hosts_e_usa_reject_policy_padrao(self):
        mock_paramiko = MagicMock()
        mock_cliente = MagicMock()
        mock_paramiko.SSHClient.return_value = mock_cliente
        mock_paramiko.RejectPolicy.return_value = "REJECT_POLICY"

        with patch("safepatch.infrastructure.remoto.transporte_paramiko.TEM_PARAMIKO", True), \
             patch("safepatch.infrastructure.remoto.transporte_paramiko.paramiko", mock_paramiko):
            from safepatch.infrastructure.remoto.transporte_paramiko import TransporteParamiko
            transporte = TransporteParamiko()
            destino = InfoDestinoSSH(host="servidor", caminho_remoto="/opt/app.jar", usuario="user")
            transporte._criar_cliente(destino)

            mock_cliente.load_system_host_keys.assert_called_once()
            mock_cliente.set_missing_host_key_policy.assert_called_with("REJECT_POLICY")

    def test_publicar_remoto_nao_faz_bypass_quando_sha256_falha(self):
        transporte_mock = MagicMock()
        auditor_mock = MagicMock()
        transporte_mock.executar_comando.return_value = (0, "ok", "")
        transporte_mock.calcular_sha256.side_effect = TransferenciaRemotaError("timeout sha256")

        with tempfile.NamedTemporaryFile(delete=False) as tmp:
            tmp.write(b"conteudo")
            tmp_path = Path(tmp.name)

        try:
            with ResolvedorCaminhoRemoto(transporte=transporte_mock) as resolvedor:
                with self.assertRaises(TransferenciaRemotaError) as ctx:
                    resolvedor.publicar_remoto(
                        caminho_origem_local=tmp_path,
                        destino_uri="deploy@servidor.com:/var/app/app.jar",
                        criar_backup=True,
                        verificar_integridade=True,
                        auditor=auditor_mock,
                    )
                self.assertIn("Não foi possível validar a integridade SHA-256", str(ctx.exception))
                auditor_mock.registrar.assert_called_once()
                self.assertFalse(auditor_mock.registrar.call_args[1]["sucesso"])
                self.assertTrue(auditor_mock.registrar.call_args[1]["detalhes"]["staging_descartado"])

                # Destino symlink remoto (exit 43) deve ser bloqueado antes do envio
                transporte_mock.executar_comando.return_value = (43, "", "")
                with self.assertRaises(TransferenciaRemotaError) as ctx_sym:
                    resolvedor.publicar_remoto(
                        caminho_origem_local=tmp_path,
                        destino_uri="deploy@servidor.com:/var/app/app.jar",
                        criar_backup=True,
                    )
                self.assertIn("link simbólico", str(ctx_sym.exception))
        finally:
            tmp_path.unlink(missing_ok=True)

    def test_publicar_remoto_registra_falha_quando_rollback_retorna_erro(self):
        transporte_mock = MagicMock()
        auditor_mock = MagicMock()
        # Primeiro comando (backup) retorna 0; mv -f retorna 1; limpeza retorna 0; rollback retorna 1
        transporte_mock.executar_comando.side_effect = [
            (0, "ok", ""),
            (1, "", "mv denied"),
            (0, "", ""),
            (1, "", "permission denied"),
        ]

        with tempfile.NamedTemporaryFile(delete=False) as tmp:
            tmp.write(b"conteudo")
            tmp_path = Path(tmp.name)

        try:
            import hashlib as _hl
            transporte_mock.calcular_sha256.return_value = _hl.sha256(tmp_path.read_bytes()).hexdigest().lower()
            with ResolvedorCaminhoRemoto(transporte=transporte_mock) as resolvedor:
                with self.assertRaises(TransferenciaRemotaError):
                    resolvedor.publicar_remoto(
                        caminho_origem_local=tmp_path,
                        destino_uri="deploy@servidor.com:/var/app/app.jar",
                        criar_backup=True,
                        verificar_integridade=True,
                        auditor=auditor_mock,
                    )
                self.assertFalse(auditor_mock.registrar.call_args[1]["detalhes"]["rollback_executado"])
        finally:
            tmp_path.unlink(missing_ok=True)

    def test_publicar_remoto_falha_upload_dispara_rollback_e_validacoes_iniciais(self):
        transporte_mock = MagicMock()
        auditor_mock = MagicMock()
        transporte_mock.executar_comando.return_value = (0, "ok", "")
        transporte_mock.enviar_arquivo.side_effect = TransferenciaRemotaError("queda de rede")

        with tempfile.NamedTemporaryFile(delete=False) as tmp:
            tmp.write(b"conteudo")
            tmp_path = Path(tmp.name)

        try:
            with ResolvedorCaminhoRemoto(transporte=transporte_mock) as resolvedor:
                # Validações iniciais
                with self.assertRaises(TransferenciaRemotaError):
                    resolvedor.publicar_remoto("nao_existe.jar", "deploy@srv:/opt/app.jar")
                with self.assertRaises(TransferenciaRemotaError):
                    resolvedor.publicar_remoto(tmp_path, "caminho_local_invalido.jar")
                with self.assertRaises(TransferenciaRemotaError):
                    resolvedor.listar_remoto("caminho_local_invalido")

                # Falha no upload em modo staging limpa temporário sem corromper produção
                with self.assertRaises(TransferenciaRemotaError):
                    resolvedor.publicar_remoto(
                        caminho_origem_local=tmp_path,
                        destino_uri="deploy@srv:/opt/app.jar",
                        criar_backup=True,
                        auditor=auditor_mock,
                    )
                self.assertTrue(auditor_mock.registrar.call_args[1]["detalhes"]["staging_descartado"])

                # Falha no upload direto (sem verificação de integridade) aciona rollback do backup
                auditor_mock.reset_mock()
                with self.assertRaises(TransferenciaRemotaError):
                    resolvedor.publicar_remoto(
                        caminho_origem_local=tmp_path,
                        destino_uri="deploy@srv:/opt/app.jar",
                        criar_backup=True,
                        verificar_integridade=False,
                        auditor=auditor_mock,
                    )
                self.assertTrue(auditor_mock.registrar.call_args[1]["detalhes"]["rollback_executado"])

                # Destino inexistente (código 42) prossegue sem backup_criado; falha operacional (código 1) aborta
                transporte_mock.enviar_arquivo.side_effect = None
                transporte_mock.executar_comando.return_value = (42, "", "")
                res = resolvedor.publicar_remoto(
                    caminho_origem_local=tmp_path,
                    destino_uri="deploy@srv:/opt/app.jar",
                    criar_backup=True,
                    verificar_integridade=False,
                )
                self.assertIsNone(res["backup_remoto"])

                transporte_mock.executar_comando.return_value = (1, "", "permission denied")
                with self.assertRaises(TransferenciaRemotaError):
                    resolvedor.publicar_remoto(
                        caminho_origem_local=tmp_path,
                        destino_uri="deploy@srv:/opt/app.jar",
                        criar_backup=True,
                        verificar_integridade=False,
                        auditor=auditor_mock,
                    )

                # Anti-TOCTOU: sha256_esperado divergente aborta antes do envio
                with self.assertRaises(TransferenciaRemotaError):
                    resolvedor.publicar_remoto(
                        caminho_origem_local=tmp_path,
                        destino_uri="deploy@srv:/opt/app.jar",
                        sha256_esperado="0" * 64,
                    )

                # URI malformada com senha não vaza senha na exceção
                with self.assertRaises(TransferenciaRemotaError) as ctx_uri:
                    resolvedor.listar_remoto("ssh://deploy:Segredo99@-host/opt")
                self.assertNotIn("Segredo99", str(ctx_uri.exception))
                with self.assertRaises(TransferenciaRemotaError) as ctx_pub:
                    resolvedor.publicar_remoto(tmp_path, "ssh://deploy:Segredo99@-host/opt/app.jar")
                self.assertNotIn("Segredo99", str(ctx_pub.exception))
        finally:
            tmp_path.unlink(missing_ok=True)

    def test_paramiko_listar_diretorio_filtra_separadores_e_erro_download(self):
        mock_paramiko = MagicMock()
        mock_cliente = MagicMock()
        mock_paramiko.SSHClient.return_value = mock_cliente
        mock_sftp = MagicMock()
        mock_cliente.open_sftp.return_value = mock_sftp

        import stat as _stat
        attr_dir = MagicMock(st_mode=_stat.S_IFDIR | 0o755, st_size=0, st_mtime=1700000000)
        attr_dir.filename = "sub"
        attr_malicioso = MagicMock(st_mode=_stat.S_IFREG | 0o644, st_size=10, st_mtime=1700000000)
        attr_malicioso.filename = "../../evil"
        attr_jar = MagicMock(st_mode=_stat.S_IFREG | 0o644, st_size=500, st_mtime=1700000000)
        attr_jar.filename = "app.jar"
        mock_sftp.listdir_attr.return_value = [attr_jar, attr_malicioso, attr_dir]

        with patch("safepatch.infrastructure.remoto.transporte_paramiko.TEM_PARAMIKO", True), \
             patch("safepatch.infrastructure.remoto.transporte_paramiko.paramiko", mock_paramiko):
            from safepatch.infrastructure.remoto.transporte_paramiko import TransporteParamiko
            transporte = TransporteParamiko()
            destino = InfoDestinoSSH(host="servidor", caminho_remoto="/opt", usuario="user")

            itens = transporte.listar_diretorio(destino)
            self.assertEqual([i.nome for i in itens], ["sub", "app.jar"])

            mock_sftp.get.side_effect = FileNotFoundError("ausente")
            with tempfile.TemporaryDirectory() as tmp_dir:
                with self.assertRaises(TransferenciaRemotaError):
                    transporte.baixar_arquivo(destino, Path(tmp_dir) / "app.jar")

    @patch("subprocess.run")
    def test_nativo_askpass_injeta_env_sem_vazar_senha_e_limpa_temporario(self, mock_run):
        captura = {}

        def _fake_run(cmd, **kwargs):
            env = kwargs.get("env") or {}
            captura["cmd"] = list(cmd)
            captura["stdin"] = kwargs.get("stdin")
            captura["timeout"] = kwargs.get("timeout")
            captura["askpass"] = env.get("SSH_ASKPASS")
            captura["askpass_req"] = env.get("SSH_ASKPASS_REQUIRE")
            captura["secret"] = env.get("SAFEPATCH_ASKPASS_SECRET")
            captura["script_texto"] = Path(env["SSH_ASKPASS"]).read_text(encoding="utf-8")
            captura["script_existe_durante"] = Path(env["SSH_ASKPASS"]).is_file()
            return MagicMock(returncode=0, stdout="ok\n", stderr="")

        mock_run.side_effect = _fake_run
        transporte = TransporteNativoOpenSSH(binario_ssh="/usr/bin/ssh")
        destino = InfoDestinoSSH(host="servidor", caminho_remoto="/opt", usuario="deploy", senha="S3nh@!<>&ç")

        cod, out, _ = transporte.executar_comando(destino, "id")
        self.assertEqual(cod, 0)
        self.assertEqual(out, "ok\n")
        self.assertEqual(captura["stdin"], subprocess.DEVNULL)
        self.assertEqual(captura["timeout"], 60)
        self.assertEqual(captura["askpass_req"], "force")
        self.assertEqual(captura["secret"], "S3nh@!<>&ç")
        self.assertTrue(captura["script_existe_durante"])
        self.assertFalse(Path(captura["askpass"]).exists())
        self.assertNotIn("S3nh@!<>&ç", captura["script_texto"])
        self.assertNotIn("S3nh@!<>&ç", " ".join(captura["cmd"]))
        self.assertNotIn("BatchMode=yes", captura["cmd"])
        self.assertIn("NumberOfPasswordPrompts=1", captura["cmd"])

    @patch("subprocess.run")
    def test_nativo_sem_senha_mantem_batch_mode_e_nao_cria_askpass(self, mock_run):
        mock_run.return_value = MagicMock(returncode=0, stdout="ok", stderr="")
        transporte = TransporteNativoOpenSSH(binario_ssh="/usr/bin/ssh")
        destino = InfoDestinoSSH(host="servidor", caminho_remoto="/opt", usuario="deploy")

        transporte.executar_comando(destino, "ls")
        args_ssh = mock_run.call_args[0][0]
        kwargs = mock_run.call_args[1]
        self.assertIn("BatchMode=yes", args_ssh)
        self.assertEqual(kwargs.get("stdin"), subprocess.DEVNULL)
        self.assertNotIn("env", kwargs)

    @patch.object(TransporteNativoOpenSSH, "executar_comando")
    def test_nativo_listar_diretorio_fail_fast_em_auth_e_conexao(self, mock_exec):
        mock_exec.return_value = (255, "", "Permission denied (publickey,password).")
        transporte = TransporteNativoOpenSSH()
        destino = InfoDestinoSSH(host="servidor", caminho_remoto="/opt", usuario="deploy", senha="errada")

        with self.assertRaises(AutenticacaoSSHError):
            transporte.listar_diretorio(destino)
        # Não pode chamar fallback ls -la após falha de autenticação
        self.assertEqual(mock_exec.call_count, 1)

        mock_exec.reset_mock()
        mock_exec.return_value = (255, "", "ssh: connect to host servidor port 22: Connection timed out")
        with self.assertRaises(TransferenciaRemotaError):
            transporte.listar_diretorio(destino)
        self.assertEqual(mock_exec.call_count, 1)

    def test_nativo_askpass_execucao_real_utf8_especiais_e_espaco_no_caminho(self):
        transporte = TransporteNativoOpenSSH()
        senha_complexa = "p@ss&w|rd%!\"'çã 123"

        with tempfile.TemporaryDirectory(prefix="safepatch dir space_") as base_espaco:
            with patch("safepatch.infrastructure.remoto.transporte_nativo.tempfile.gettempdir", return_value=base_espaco):
                with transporte._contexto_askpass(senha_complexa) as env:
                    self.assertIsNotNone(env)
                    assert env is not None
                    self.assertIn(" ", env["SSH_ASKPASS"])
                    proc = subprocess.run(
                        [env["SSH_ASKPASS"]],
                        env=env,
                        capture_output=True,
                        check=True,
                        stdin=subprocess.DEVNULL,
                    )
                    self.assertEqual(proc.stdout, senha_complexa.encode("utf-8") + b"\n")

    @patch("subprocess.run", side_effect=subprocess.TimeoutExpired(cmd=["scp"], timeout=600))
    def test_nativo_timeout_expirado_converte_em_erro_sem_vazar_segredo(self, _mock_run):
        transporte = TransporteNativoOpenSSH(binario_scp="/usr/bin/scp")
        destino = InfoDestinoSSH(host="servidor", caminho_remoto="/opt/app.jar", usuario="deploy", senha="segredo99")
        with tempfile.TemporaryDirectory() as tmp_dir:
            with self.assertRaises(TransferenciaRemotaError) as ctx:
                transporte.baixar_arquivo(destino, Path(tmp_dir) / "app.jar")
            self.assertIn("Tempo limite excedido (600s)", str(ctx.exception))
            self.assertNotIn("segredo99", str(ctx.exception))

    @patch("subprocess.run")
    def test_nativo_gssapi_desativado_tty_desabilitado_e_control_master_posix(self, mock_run):
        import stat as _stat
        mock_run.return_value = MagicMock(returncode=0, stdout="ok", stderr="")
        transporte = TransporteNativoOpenSSH(binario_ssh="/usr/bin/ssh")
        destino = InfoDestinoSSH(host="servidor", caminho_remoto="/opt", usuario="deploy")

        with patch.object(TransporteNativoOpenSSH, "_eh_posix", return_value=False):
            transporte.executar_comando(destino, "ls")
            args_nt = mock_run.call_args[0][0]
            self.assertIn("GSSAPIAuthentication=no", args_nt)
            self.assertIn("-T", args_nt)
            self.assertLess(args_nt.index("-T"), args_nt.index("--"))
            self.assertFalse(any("ControlMaster=auto" in str(a) for a in args_nt))

        mock_run.reset_mock()
        # Simula diretório home curto e seguro em POSIX (independente de Windows vs Linux/macOS)
        with patch.object(TransporteNativoOpenSSH, "_eh_posix", return_value=True), \
             patch("safepatch.infrastructure.remoto.transporte_nativo.os.getuid", return_value=1000, create=True), \
             patch("safepatch.infrastructure.remoto.transporte_nativo.Path.home", return_value=Path("/h")), \
             patch("safepatch.infrastructure.remoto.transporte_nativo.os.lstat", return_value=MagicMock(st_mode=_stat.S_IFDIR | 0o755, st_uid=1000)), \
             patch("safepatch.infrastructure.remoto.transporte_nativo.os.chmod") as mock_chmod:
            transporte.executar_comando(destino, "ls")
            args_posix = mock_run.call_args[0][0]
            self.assertIn("ControlMaster=auto", args_posix)
            self.assertIn("ControlPersist=90s", args_posix)
            self.assertTrue(any("ControlPath=" in str(a) and "sp-%C" in str(a) for a in args_posix))
            mock_chmod.assert_called_once()
            self.assertEqual(mock_chmod.call_args[0][1], 0o700)

        # Rejeita symlink sem chamar os.chmod
        with patch.object(TransporteNativoOpenSSH, "_eh_posix", return_value=True), \
             patch("safepatch.infrastructure.remoto.transporte_nativo.os.getuid", return_value=1000, create=True), \
             patch("safepatch.infrastructure.remoto.transporte_nativo.Path.home", return_value=Path("/h")), \
             patch("safepatch.infrastructure.remoto.transporte_nativo.os.lstat", return_value=MagicMock(st_mode=_stat.S_IFLNK | 0o777, st_uid=1000)), \
             patch("safepatch.infrastructure.remoto.transporte_nativo.os.chmod") as mock_chmod_lnk:
            self.assertIsNone(TransporteNativoOpenSSH._obter_control_path_posix())
            mock_chmod_lnk.assert_not_called()

        # Rejeita diretório pertencente a outro usuário sem chamar os.chmod
        with patch.object(TransporteNativoOpenSSH, "_eh_posix", return_value=True), \
             patch("safepatch.infrastructure.remoto.transporte_nativo.os.getuid", return_value=1000, create=True), \
             patch("safepatch.infrastructure.remoto.transporte_nativo.Path.home", return_value=Path("/h")), \
             patch("safepatch.infrastructure.remoto.transporte_nativo.os.lstat", return_value=MagicMock(st_mode=_stat.S_IFDIR | 0o700, st_uid=0)), \
             patch("safepatch.infrastructure.remoto.transporte_nativo.os.chmod") as mock_chmod_uid:
            self.assertIsNone(TransporteNativoOpenSSH._obter_control_path_posix())
            mock_chmod_uid.assert_not_called()


        # Rejeita porta inválida na URI sem lançar ValueError
        self.assertIsNone(parsear_destino_ssh("ssh://deploy@srv:99999/opt/app.jar"))
        self.assertIsNone(parsear_destino_ssh("ssh://deploy@srv:abc/opt/app.jar"))

    @patch("subprocess.run")
    def test_nativo_ssh_estrito_sem_control_master_com_senha_e_bloqueio_scp(self, mock_run):
        import stat as _stat
        mock_run.return_value = MagicMock(returncode=0, stdout="ok", stderr="")
        transporte_estrito = TransporteNativoOpenSSH(binario_ssh="/usr/bin/ssh", binario_scp="/usr/bin/scp", ssh_estrito=True)
        destino_sem_senha = InfoDestinoSSH(host="servidor", caminho_remoto="/opt/app.jar", usuario="deploy")
        transporte_estrito.executar_comando(destino_sem_senha, "ls")
        self.assertIn("StrictHostKeyChecking=yes", mock_run.call_args[0][0])

        mock_run.reset_mock()
        destino_com_senha = InfoDestinoSSH(host="servidor", caminho_remoto="/opt/app.jar", usuario="deploy", senha="pw")
        with patch.object(TransporteNativoOpenSSH, "_eh_posix", return_value=True), \
             patch("safepatch.infrastructure.remoto.transporte_nativo.os.lstat", return_value=MagicMock(st_mode=_stat.S_IFDIR | 0o700, st_uid=1000)):
            transporte_estrito.executar_comando(destino_com_senha, "ls")
            self.assertFalse(any("ControlMaster=auto" in str(a) for a in mock_run.call_args[0][0]))

        destino_inj = InfoDestinoSSH(host="servidor", caminho_remoto="/opt/app.jar;id", usuario="deploy")
        with tempfile.TemporaryDirectory() as tmp_dir:
            with self.assertRaises(TransferenciaRemotaError):
                transporte_estrito.baixar_arquivo(destino_inj, Path(tmp_dir) / "app.jar")


if __name__ == "__main__":
    unittest.main()
