"""Testes unitários, CLI e Web UI para Perfis SSH Seguros (~/.safepatch/perfis_ssh.json)."""

import io
import json
import os
import stat
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest.mock import MagicMock, patch

from safepatch.application.casos_remoto import GerenciarPerfisSSHCasoDeUso
from safepatch.application.dtos import ParametrosPerfilSSH
from safepatch.config.configuracoes import ConfiguracoesSafePatch
from safepatch.domain.excecoes import PacoteInvalidoError
from safepatch.domain.modelos import PerfilSSH
from safepatch.infrastructure.remoto.repositorio_perfis_ssh import (
    RepositorioPerfisSSH,
    resolver_destino_com_perfil,
    validar_payload_cru_perfil,
    validar_perfil_ssh,
)
from safepatch.infrastructure.remoto.transporte import validar_chave_privada_local
from safepatch.presentation.cli import executar_cli
from safepatch.presentation.ui import criar_servidor_ui


class TestPerfisSSHSeguros(unittest.TestCase):
    def test_rejeita_senhas_e_env_vars_nao_autorizadas_e_injections(self):
        # 1. Payload com qualquer campo de senha em texto puro é bloqueado
        for campo_proibido in ("senha", "senha_ssh", "password", "passphrase", "secret"):
            with self.assertRaises(PacoteInvalidoError):
                validar_payload_cru_perfil({"nome": "prod", "host": "h", "usuario": "u", campo_proibido: "123"})

        # 2. Allowlist estrita SAFEPATCH_SSH_* e bloqueio explícito a SAFEPATCH_ASKPASS_SECRET
        for env_ruim in ("SAFEPATCH_ASKPASS_SECRET", "AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN", "PATH", "safepatch_ssh_min"):
            with self.assertRaises(PacoteInvalidoError):
                validar_perfil_ssh(
                    PerfilSSH(nome="prod", host="srv.internal", usuario="deploy", env_senha=env_ruim)
                )

        valido = validar_perfil_ssh(
            PerfilSSH(
                nome="prod-1",
                host="10.20.30.40",
                usuario="deploy_app",
                porta=2222,
                caminho_padrao="/opt/app",
                ssh_estrito=True,
                env_senha="SAFEPATCH_SSH_PROD_PASS",
            )
        )
        self.assertEqual(valido.nome, "prod-1")

        # Nunca vaza senha ou valor da env em to_dict_seguro
        with patch.dict(os.environ, {"SAFEPATCH_SSH_PROD_PASS": "SEGREDO_REAL_NAO_VAZAR"}):
            d_seguro = valido.to_dict_seguro()
            self.assertNotIn("SEGREDO_REAL_NAO_VAZAR", json.dumps(d_seguro))
            pub = GerenciarPerfisSSHCasoDeUso.para_dict_publico(valido)
            self.assertTrue(pub.get("env_definida"))
            self.assertEqual(pub.get("env_senha"), "SAFEPATCH_SSH_PROD_PASS")
            self.assertNotIn("SEGREDO_REAL_NAO_VAZAR", json.dumps(pub))

        # 3. Anti-injection em nome, host, usuario, porta e caminho_padrao
        with self.assertRaises(PacoteInvalidoError):
            validar_perfil_ssh(PerfilSSH(nome="../evil", host="srv", usuario="u"))
        with self.assertRaises(PacoteInvalidoError):
            validar_perfil_ssh(PerfilSSH(nome="ok", host="-oProxyCommand=id", usuario="u"))
        with self.assertRaises(PacoteInvalidoError):
            validar_perfil_ssh(PerfilSSH(nome="ok", host="srv", usuario="root@other"))
        with self.assertRaises(PacoteInvalidoError):
            validar_perfil_ssh(PerfilSSH(nome="ok", host="srv", usuario="u", porta=True))  # type: ignore[arg-type]
        with self.assertRaises(PacoteInvalidoError):
            validar_perfil_ssh(PerfilSSH(nome="ok", host="srv", usuario="u", caminho_padrao="/opt/../etc/passwd"))
        with self.assertRaises(PacoteInvalidoError):
            validar_perfil_ssh(PerfilSSH(nome="ok", host="srv", usuario="u", caminho_padrao="/opt/app;whoami"))

        # 4. Não combina --perfil com URI SSH completa
        with self.assertRaises(PacoteInvalidoError):
            resolver_destino_com_perfil(valido, destino_ou_caminho="ssh://root@outro/opt/app.jar")

        # Resolve caminho relativo e relativo vazio usando env_senha em memória
        with patch.dict(os.environ, {"SAFEPATCH_SSH_PROD_PASS": "segredo_mem"}):
            uri, _, porta, senha, estrito = resolver_destino_com_perfil(valido, destino_ou_caminho="lib/app.jar")
            self.assertEqual(uri, "ssh://deploy_app@10.20.30.40:2222/opt/app/lib/app.jar")
            self.assertEqual(porta, 2222)
            self.assertEqual(senha, "segredo_mem")
            self.assertTrue(estrito)

    def test_persistencia_anti_symlink_e_teto_e_validar_chave(self):
        with tempfile.TemporaryDirectory() as tmp:
            arq = Path(tmp) / "perfis_ssh.json"
            cfg = ConfiguracoesSafePatch(max_perfis_ssh=2)
            repo = RepositorioPerfisSSH(caminho_arquivo=arq, configuracoes=cfg)

            repo.salvar(PerfilSSH(nome="p1", host="h1.local", usuario="u1"))
            repo.salvar(PerfilSSH(nome="p2", host="h2.local", usuario="u2"))
            self.assertEqual(len(repo.listar()), 2)

            with self.assertRaises(PacoteInvalidoError):
                repo.salvar(PerfilSSH(nome="p3", host="h3.local", usuario="u3"))

            self.assertTrue(repo.remover("p1"))
            self.assertFalse(repo.remover("inexistente"))

            # Anti-symlink ao validar persistência (mock seletivo preservando diretórios pai no POSIX)
            from safepatch.domain.excecoes import SafePatchError

            fake_lnk = MagicMock(st_mode=stat.S_IFLNK | 0o777, st_uid=1000)
            orig_lstat = os.lstat

            def _lstat_apenas_para(alvo: Path):
                alvo_str = os.fspath(alvo)

                def _impl(p, *args, **kwargs):
                    if os.fspath(p) == alvo_str:
                        return fake_lnk
                    return orig_lstat(p, *args, **kwargs)

                return _impl

            with patch("safepatch.infrastructure.remoto.repositorio_perfis_ssh.os.lstat", side_effect=_lstat_apenas_para(arq)):
                with self.assertRaises(SafePatchError):
                    repo.listar()

            # validar_chave_privada_local rejeita inexistente e symlink
            chave_ok = Path(tmp) / "id_ed25519"
            chave_ok.write_text("KEY", encoding="utf-8")
            with self.assertRaises(SafePatchError):
                validar_chave_privada_local(str(Path(tmp) / "nao_existe"))
            with patch("safepatch.infrastructure.remoto.transporte.os.lstat", side_effect=_lstat_apenas_para(chave_ok)):
                with self.assertRaises(SafePatchError):
                    validar_chave_privada_local(str(chave_ok))

    def test_cli_perfil_subcomando_idioma_e_sem_cfr(self):
        with tempfile.TemporaryDirectory() as tmp:
            arq_perfis = Path(tmp) / "perfis_ssh.json"
            repo = RepositorioPerfisSSH(caminho_arquivo=arq_perfis)
            caso = GerenciarPerfisSSHCasoDeUso(repositorio=repo)

            with patch("safepatch.composicao.ContextoComposicao.criar_caso_perfis_ssh", return_value=caso):
                # Adicionar + Listar JSON + Remover
                with patch("sys.stdout", new_callable=io.StringIO) as out_add:
                    cod = executar_cli([
                        "perfil", "add", "homolog",
                        "--host", "10.0.0.5",
                        "--user", "deploy",
                        "--port", "2222",
                        "--remote-path", "/opt/app",
                        "--password-env", "SAFEPATCH_SSH_HOMOLOG",
                        "--json", "-",
                    ])
                    self.assertEqual(cod, 0)
                    self.assertEqual(json.loads(out_add.getvalue())["perfil"]["nome"], "homolog")

                with patch("sys.stdout", new_callable=io.StringIO) as out_list:
                    self.assertEqual(executar_cli(["profile", "list", "--json-stdout"]), 0)
                    self.assertEqual(json.loads(out_list.getvalue())["total"], 1)

                # Uso em --listar-remoto --perfil
                with patch(
                    "safepatch.infrastructure.remoto.resolvedor_ssh.ResolvedorCaminhoRemoto.listar_remoto",
                    return_value=[],
                ) as mock_rem, patch("sys.stdout", new_callable=io.StringIO):
                    cod_rem = executar_cli(["--listar-remoto", "/opt/app/releases", "--perfil", "homolog", "--json", "-"])
                    self.assertEqual(cod_rem, 0)
                    self.assertEqual(mock_rem.call_args.kwargs["porta_ssh"], 2222)

                with patch("sys.stdout", new_callable=io.StringIO):
                    self.assertEqual(executar_cli(["perfil", "remover", "homolog"]), 0)
                    self.assertEqual(executar_cli(["perfil", "remover", "homolog"]), 1)

            # --idioma inválido retorna 2; --idioma en-US + --sem-cfr executa sem erros
            d1 = Path(tmp) / "v1"
            d2 = Path(tmp) / "v2"
            d1.mkdir()
            d2.mkdir()
            (d1 / "app.properties").write_text("k=1\n", encoding="utf-8")
            (d2 / "app.properties").write_text("k=2\n", encoding="utf-8")

            with patch("sys.stderr", new_callable=io.StringIO):
                self.assertEqual(executar_cli(["comparar", str(d1), str(d2), "--idioma", "klingon"]), 2)
            with patch("sys.stdout", new_callable=io.StringIO) as out_en, patch("sys.stderr", new_callable=io.StringIO):
                self.assertEqual(
                    executar_cli(["comparar", str(d1), str(d2), "--lang", "en-US", "--no-cfr", "--json", "-"]),
                    0,
                )
                self.assertEqual(json.loads(out_en.getvalue())["totais"]["modificados"], 1)

    def test_web_ui_api_perfis_ssh_e_confinamento_ui_raiz(self):
        with tempfile.TemporaryDirectory() as tmp_raiz, tempfile.TemporaryDirectory() as tmp_fora:
            raiz_p = Path(tmp_raiz)
            fora_p = Path(tmp_fora)
            chave_fora = fora_p / "id_fora"
            chave_fora.write_text("KEY", encoding="utf-8")
            arq_perfis = fora_p / "perfis_ssh.json"
            repo = RepositorioPerfisSSH(caminho_arquivo=arq_perfis)
            caso = GerenciarPerfisSSHCasoDeUso(repositorio=repo)

            def _post(url, data, token=None):
                headers = {"Content-Type": "application/json"}
                if token:
                    headers["X-SafePatch-Token"] = token
                req = urllib.request.Request(url, data=json.dumps(data).encode("utf-8"), headers=headers, method="POST")
                return urllib.request.urlopen(req, timeout=5)

            with patch("safepatch.composicao.ContextoComposicao.criar_caso_perfis_ssh", return_value=caso):
                srv = criar_servidor_ui(porta=0, raiz_local=raiz_p)
                srv.iniciar_em_thread()
                try:
                    base = srv.url.rstrip("/")
                    # 1. Sem token -> 403
                    with self.assertRaises(urllib.error.HTTPError) as ctx_unauth:
                        _post(base + "/api/perfis-ssh/listar", {})
                    self.assertEqual(ctx_unauth.exception.code, 403)

                    # 2. Senha em texto puro rejeitada -> 400
                    with self.assertRaises(urllib.error.HTTPError) as ctx_pwd:
                        _post(
                            base + "/api/perfis-ssh/salvar",
                            {"nome": "p", "host": "h", "usuario": "u", "senha_ssh": "abc"},
                            token=srv.token,
                        )
                    self.assertEqual(ctx_pwd.exception.code, 400)

                    # 3. chave_ssh fora de --ui-raiz bloqueada ao salvar -> 400
                    with self.assertRaises(urllib.error.HTTPError) as ctx_chave:
                        _post(
                            base + "/api/perfis-ssh/salvar",
                            {"nome": "p", "host": "h", "usuario": "u", "chave_ssh": str(chave_fora)},
                            token=srv.token,
                        )
                    self.assertEqual(ctx_chave.exception.code, 400)

                    # 4. Perfil salvo diretamente no disco com chave_ssh fora de --ui-raiz é bloqueado ao referenciar em /api/remoto/listar
                    caso.salvar(
                        ParametrosPerfilSSH(
                            nome="externo",
                            host="srv.example.com",
                            usuario="deploy",
                            chave_ssh=str(chave_fora),
                        )
                    )
                    with self.assertRaises(urllib.error.HTTPError) as ctx_ref:
                        _post(
                            base + "/api/remoto/listar",
                            {"perfil_ssh": "externo"},
                            token=srv.token,
                        )
                    self.assertEqual(ctx_ref.exception.code, 400)

                    # 5. Fluxo completo salvar/senha-sessao/listar/remover válido
                    with _post(
                        base + "/api/perfis-ssh/salvar",
                        {"nome": "ok-prod", "host": "10.1.1.5", "usuario": "deploy", "env_senha": "SAFEPATCH_SSH_UI"},
                        token=srv.token,
                    ) as r_s:
                        dados_salvo = json.loads(r_s.read().decode("utf-8"))
                        self.assertEqual(dados_salvo["perfil"]["nome"], "ok-prod")
                        self.assertFalse(dados_salvo["perfil"]["senha_sessao_definida"])

                    # Senha apenas em memória na sessão da UI (403 sem token, 404 inexistente, 400 NUL, 200 válido)
                    with self.assertRaises(urllib.error.HTTPError) as ctx_sn_tok:
                        _post(base + "/api/perfis-ssh/senha-sessao", {"nome": "ok-prod", "senha": "x"})
                    self.assertEqual(ctx_sn_tok.exception.code, 403)

                    with self.assertRaises(urllib.error.HTTPError) as ctx_sn_404:
                        _post(
                            base + "/api/perfis-ssh/senha-sessao",
                            {"nome": "nao-existe", "senha": "x"},
                            token=srv.token,
                        )
                    self.assertEqual(ctx_sn_404.exception.code, 404)

                    with self.assertRaises(urllib.error.HTTPError) as ctx_sn_nul:
                        _post(
                            base + "/api/perfis-ssh/senha-sessao",
                            {"nome": "ok-prod", "senha": "a\x00b"},
                            token=srv.token,
                        )
                    self.assertEqual(ctx_sn_nul.exception.code, 400)

                    with _post(
                        base + "/api/perfis-ssh/senha-sessao",
                        {"nome": "ok-prod", "senha": "SecretaEmMemoria!123"},
                        token=srv.token,
                    ) as r_sn:
                        dados_sn = json.loads(r_sn.read().decode("utf-8"))
                        self.assertTrue(dados_sn["senha_sessao_definida"])
                        self.assertNotIn("SecretaEmMemoria!123", json.dumps(dados_sn))
                    self.assertNotIn("SecretaEmMemoria!123", arq_perfis.read_text(encoding="utf-8"))

                    with patch(
                        "safepatch.infrastructure.remoto.resolvedor_ssh.ResolvedorCaminhoRemoto.listar_remoto",
                        return_value=[],
                    ) as mock_rem:
                        with _post(
                            base + "/api/remoto/listar",
                            {"perfil_ssh": "ok-prod", "destino_uri": "/releases"},
                            token=srv.token,
                        ):
                            self.assertEqual(mock_rem.call_args.kwargs["senha_ssh"], "SecretaEmMemoria!123")

                    with _post(
                        base + "/api/perfis-ssh/senha-sessao",
                        {"nome": "ok-prod", "senha": ""},
                        token=srv.token,
                    ) as r_sn_clr:
                        self.assertFalse(json.loads(r_sn_clr.read().decode("utf-8"))["senha_sessao_definida"])

                    with _post(base + "/api/perfis-ssh/listar", {}, token=srv.token) as r_l:
                        self.assertGreaterEqual(len(json.loads(r_l.read().decode("utf-8"))["perfis"]), 1)
                    with _post(base + "/api/perfis-ssh/remover", {"nome": "ok-prod"}, token=srv.token) as r_r:
                        self.assertEqual(json.loads(r_r.read().decode("utf-8"))["removido"], "ok-prod")
                finally:
                    srv.encerrar()

    def test_cli_pedir_senha_e_credenciais_separadas_base_alvo(self):
        with tempfile.TemporaryDirectory() as tmp:
            arq_perfis = Path(tmp) / "perfis_ssh.json"
            repo = RepositorioPerfisSSH(caminho_arquivo=arq_perfis)
            repo.salvar(PerfilSSH(nome="p1", host="h1.local", usuario="u1", porta=2201, env_senha="SAFEPATCH_SSH_P1"))
            repo.salvar(PerfilSSH(nome="p2", host="h2.local", usuario="u2", porta=2202, env_senha="SAFEPATCH_SSH_P2"))
            caso = GerenciarPerfisSSHCasoDeUso(repositorio=repo)

            with patch("safepatch.composicao.ContextoComposicao.criar_caso_perfis_ssh", return_value=caso):
                with patch(
                    "safepatch.presentation.cli_comandos.getpass.getpass",
                    return_value="SenhaTerminal!99",
                ) as mock_gp, patch(
                    "safepatch.infrastructure.remoto.resolvedor_ssh.ResolvedorCaminhoRemoto.listar_remoto",
                    return_value=[],
                ) as mock_rem, patch("sys.stdout", new_callable=io.StringIO):
                    cod = executar_cli(["--listar-remoto", "/opt", "--perfil", "p1", "--pedir-senha", "--json", "-"])
                    self.assertEqual(cod, 0)
                    mock_gp.assert_called_once()
                    self.assertEqual(mock_rem.call_args.kwargs["senha_ssh"], "SenhaTerminal!99")

                with patch("safepatch.presentation.cli_comandos.getpass.getpass", side_effect=EOFError()), patch(
                    "sys.stdout", new_callable=io.StringIO
                ) as out_cancel:
                    cod_eof = executar_cli(["--listar-remoto", "/opt", "--perfil", "p1", "--ask-password", "--json", "-"])
                    self.assertEqual(cod_eof, 1)
                    self.assertEqual(json.loads(out_cancel.getvalue())["tipo"], "AutenticacaoSSHError")

                with patch.dict(
                    os.environ,
                    {"SAFEPATCH_SSH_P1": "pass_base_1", "SAFEPATCH_SSH_P2": "pass_alvo_2"},
                ), patch(
                    "safepatch.application.casos_comparacao.CompararPacotesCasoDeUso.executar"
                ) as mock_exec, patch("sys.stdout", new_callable=io.StringIO):
                    from safepatch.domain.modelos import RelatorioComparacao

                    mock_exec.return_value = RelatorioComparacao(pacote_base="b", pacote_alvo="a")
                    cod_cmp = executar_cli([
                        "comparar", "/v1.jar", "/v2.jar",
                        "--perfil-base", "p1",
                        "--perfil-alvo", "p2",
                        "--json", "-",
                    ])
                    self.assertEqual(cod_cmp, 0)
                    params = mock_exec.call_args.args[0]
                    self.assertEqual(params.senha_ssh_base, "pass_base_1")
                    self.assertEqual(params.senha_ssh_alvo, "pass_alvo_2")
                    self.assertEqual(params.porta_ssh_base, 2201)
                    self.assertEqual(params.porta_ssh_alvo, 2202)


if __name__ == "__main__":
    unittest.main()
