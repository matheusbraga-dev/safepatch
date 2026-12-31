"""Testes unitários e funcionais para a Interface Web Local (safepatch ui)."""

import json
import os
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest.mock import MagicMock, patch

from safepatch.domain.excecoes import ArquivoNaoEncontradoError, TransferenciaRemotaError
from safepatch.domain.modelos import ArquivoInfo, ArquivoModificadoInfo, RelatorioComparacao
from safepatch.infrastructure.remoto.transporte import ItemRemotoInfo
from safepatch.presentation.ui import ServidorWebSafePatch, criar_servidor_ui, iniciar_servidor_ui
from safepatch.presentation.ui.sessoes import (
    GerenciadorSessoesUI,
    GerenciadorTarefasUI,
    SessaoComparacao,
)
from tests.helpers import criar_jar_temporario


class _NaoRedirecionar(urllib.request.HTTPRedirectHandler):
    pass


class TestServidorWebUI(unittest.TestCase):
    def _post_json(self, url, payload, token=None, headers_extra=None):
        dados = json.dumps(payload).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if token is not None:
            headers["X-SafePatch-Token"] = token
        if headers_extra:
            headers.update(headers_extra)
        req = urllib.request.Request(url, data=dados, headers=headers, method="POST")
        return urllib.request.urlopen(req, timeout=10)

    def _ler_http_erro(self, fn):
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            fn()
        err = ctx.exception
        try:
            err.read()
        except Exception:
            pass
        err.close()
        return err

    def test_fluxo_completo_seguranca_comparacao_diff_export_auditoria_e_deploy(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            jar_v1 = criar_jar_temporario({
                "com/ex/App.java": "package com.ex;\npublic class App { public void antigo() {} }\n",
                "config/app.properties": "server.port=8080\n",
            })
            jar_v2 = criar_jar_temporario({
                "com/ex/App.java": "package com.ex;\npublic class App { public void novo() {} }\n",
                "config/app.properties": "server.port=8080\nfeature.x=true\n",
            })
            auditoria_log = tmp_path / "auditoria.jsonl"
            (tmp_path / "subpasta").mkdir()
            (tmp_path / "amostra.jar").write_bytes(b"PK")

            srv = criar_servidor_ui(
                porta=0,
                base_inicial=str(jar_v1),
                alvo_inicial=str(jar_v2),
                caminho_auditoria=auditoria_log,
            )
            srv.iniciar_em_thread()
            try:
                base_url = srv.url.rstrip("/")

                # 1. GET / e assets com headers de segurança e token injetado
                with urllib.request.urlopen(base_url + "/", timeout=5) as r_idx:
                    self.assertEqual(r_idx.status, 200)
                    html = r_idx.read().decode("utf-8")
                    self.assertIn(srv.token, html)
                    self.assertIn("Content-Security-Policy", r_idx.headers)
                    self.assertEqual(r_idx.headers.get("X-Content-Type-Options"), "nosniff")
                    self.assertIsNone(r_idx.headers.get("Access-Control-Allow-Origin"))

                with urllib.request.urlopen(base_url + "/assets/app.js", timeout=5) as r_js:
                    self.assertEqual(r_js.status, 200)
                    self.assertIn("X-SafePatch-Token", r_js.read().decode("utf-8"))

                # 2. Segurança: bloqueia sem token, token inválido, Host inválido e Origin externo
                err_sem_token = self._ler_http_erro(
                    lambda: self._post_json(base_url + "/api/estado", {})
                )
                self.assertEqual(err_sem_token.code, 403)

                err_token_ruin = self._ler_http_erro(
                    lambda: self._post_json(base_url + "/api/estado", {}, token="invalido")
                )
                self.assertEqual(err_token_ruin.code, 403)

                err_origin = self._ler_http_erro(
                    lambda: self._post_json(
                        base_url + "/api/estado",
                        {},
                        token=srv.token,
                        headers_extra={"Origin": "https://evil.example"},
                    )
                )
                self.assertEqual(err_origin.code, 403)

                err_host = self._ler_http_erro(
                    lambda: self._post_json(
                        base_url + "/api/estado",
                        {},
                        token=srv.token,
                        headers_extra={"Host": "evil.example:9999"},
                    )
                )
                self.assertEqual(err_host.code, 403)

                # 3. /api/estado e /api/local/listar
                with self._post_json(base_url + "/api/estado", {}, token=srv.token) as r_est:
                    estado = json.loads(r_est.read().decode("utf-8"))
                    self.assertEqual(estado["iniciais"]["auto_comparar"], True)

                with self._post_json(
                    base_url + "/api/local/listar",
                    {"caminho": str(tmp_path)},
                    token=srv.token,
                ) as r_loc:
                    loc = json.loads(r_loc.read().decode("utf-8"))
                    self.assertEqual(loc["status"], "sucesso")
                    self.assertTrue(len(loc["itens"]) >= 2)

                # 4. /api/remoto/listar mockado (sem vazamento de senha)
                itens_ssh = [
                    ItemRemotoInfo(nome="prod.jar", caminho="/opt/prod.jar", eh_diretorio=False, tamanho_bytes=2048)
                ]
                with patch(
                    "safepatch.infrastructure.remoto.resolvedor_ssh.ResolvedorCaminhoRemoto.listar_remoto",
                    return_value=itens_ssh,
                ):
                    with self._post_json(
                        base_url + "/api/remoto/listar",
                        {"destino_uri": "ssh://deploy:segredo@servidor:22/opt", "senha_ssh": "segredo"},
                        token=srv.token,
                    ) as r_ssh:
                        dados_ssh = json.loads(r_ssh.read().decode("utf-8"))
                        self.assertEqual(dados_ssh["itens"][0]["nome"], "prod.jar")
                        self.assertNotIn("segredo", dados_ssh["destino"])

                # 5. /api/comparar + /api/tarefas/stream + /api/diff + /api/exportar
                with self._post_json(
                    base_url + "/api/comparar",
                    {
                        "caminho_base": str(jar_v1),
                        "caminho_alvo": str(jar_v2),
                        "analisar_risco": True,
                    },
                    token=srv.token,
                ) as r_cmp:
                    self.assertEqual(r_cmp.status, 202)
                    job_id = json.loads(r_cmp.read().decode("utf-8"))["job_id"]

                resultado_comp = None
                with self._post_json(
                    base_url + "/api/tarefas/stream",
                    {"job_id": job_id},
                    token=srv.token,
                ) as r_stream:
                    linhas_evt = [
                        json.loads(ln)
                        for ln in r_stream.read().decode("utf-8").splitlines()
                        if ln.strip()
                    ]
                    for evt in linhas_evt:
                        if evt.get("evento") == "resultado":
                            resultado_comp = evt["dados"]

                self.assertIsNotNone(resultado_comp)
                session_id = resultado_comp["session_id"]
                self.assertEqual(resultado_comp["totais"]["modificados"], 2)
                self.assertEqual(resultado_comp["risco"]["nivel_geral"], "critico")

                with self._post_json(
                    base_url + "/api/diff",
                    {"session_id": session_id, "caminho": "com/ex/App.java"},
                    token=srv.token,
                ) as r_diff:
                    dados_diff = json.loads(r_diff.read().decode("utf-8"))
                    self.assertEqual(dados_diff["status"], "modificado")
                    self.assertIn("-public class App { public void antigo() {} }", dados_diff["diff"])
                    self.assertIn("+public class App { public void novo() {} }", dados_diff["diff"])

                for fmt, marcador in (
                    ("html", "<!DOCTYPE html>"),
                    ("json", '"risco"'),
                    ("markdown", "# Relatório de Comparação de Pacotes"),
                ):
                    with self._post_json(
                        base_url + "/api/exportar",
                        {"session_id": session_id, "formato": fmt},
                        token=srv.token,
                    ) as r_exp:
                        self.assertEqual(r_exp.status, 200)
                        conteudo = r_exp.read().decode("utf-8")
                        self.assertIn(marcador, conteudo)

                # 6. /api/auditoria
                with self._post_json(
                    base_url + "/api/auditoria",
                    {"operacao": "comparacao", "sucesso": True, "limite": 10},
                    token=srv.token,
                ) as r_aud:
                    aud = json.loads(r_aud.read().decode("utf-8"))
                    self.assertGreaterEqual(aud["total"], 1)

                # 7. /api/publicar/preview e bloqueio sem confirmado=True
                with self._post_json(
                    base_url + "/api/publicar/preview",
                    {
                        "caminho_origem_local": str(jar_v2),
                        "destino_remoto": "deploy@servidor:/opt/app.jar",
                        "session_id": session_id,
                    },
                    token=srv.token,
                ) as r_prev:
                    prev = json.loads(r_prev.read().decode("utf-8"))
                    self.assertEqual(len(prev["sha256"]), 64)
                    self.assertEqual(prev["risco_sessao"]["nivel_geral"], "critico")

                err_sem_conf = self._ler_http_erro(
                    lambda: self._post_json(
                        base_url + "/api/publicar/executar",
                        {
                            "caminho_origem_local": str(jar_v2),
                            "destino_remoto": "deploy@servidor:/opt/app.jar",
                            "confirmado": False,
                        },
                        token=srv.token,
                    )
                )
                self.assertEqual(err_sem_conf.code, 400)

                err_toctou = self._ler_http_erro(
                    lambda: self._post_json(
                        base_url + "/api/publicar/executar",
                        {
                            "caminho_origem_local": str(jar_v2),
                            "destino_remoto": "deploy@servidor:/opt/app.jar",
                            "confirmado": True,
                            "sha256_esperado": "0" * 64,
                        },
                        token=srv.token,
                    )
                )
                self.assertEqual(err_toctou.code, 400)

                err_porta = self._ler_http_erro(
                    lambda: self._post_json(
                        base_url + "/api/remoto/listar",
                        {"destino_uri": "deploy@servidor:/opt", "porta_ssh": 70000},
                        token=srv.token,
                    )
                )
                self.assertEqual(err_porta.code, 400)

                err_sem_sha = self._ler_http_erro(
                    lambda: self._post_json(
                        base_url + "/api/publicar/executar",
                        {
                            "caminho_origem_local": str(jar_v2),
                            "destino_remoto": "deploy@servidor:/opt/app.jar",
                            "confirmado": True,
                        },
                        token=srv.token,
                    )
                )
                self.assertEqual(err_sem_sha.code, 400)

                deploy_mock_res = {
                    "status": "sucesso",
                    "origem_local": str(jar_v2),
                    "destino_remoto": "ssh://deploy@servidor/opt/app.jar",
                    "backup_remoto": "/opt/app.jar.bak_20261227",
                    "sha256": prev["sha256"],
                    "tamanho_bytes": prev["tamanho_bytes"],
                }
                with patch(
                    "safepatch.infrastructure.remoto.resolvedor_ssh.ResolvedorCaminhoRemoto.publicar_remoto",
                    return_value=deploy_mock_res,
                ):
                    with self._post_json(
                        base_url + "/api/publicar/executar",
                        {
                            "caminho_origem_local": str(jar_v2),
                            "destino_remoto": "deploy@servidor:/opt/app.jar",
                            "confirmado": True,
                            "sha256_esperado": prev["sha256"],
                        },
                        token=srv.token,
                    ) as r_dep:
                        dep_job = json.loads(r_dep.read().decode("utf-8"))["job_id"]

                    with self._post_json(
                        base_url + "/api/tarefas/stream",
                        {"job_id": dep_job},
                        token=srv.token,
                    ) as r_dep_stream:
                        evts_dep = [
                            json.loads(ln)
                            for ln in r_dep_stream.read().decode("utf-8").splitlines()
                            if ln.strip()
                        ]
                        res_dep = next(e["dados"] for e in evts_dep if e.get("evento") == "resultado")
                        self.assertEqual(res_dep["status"], "sucesso")
                        self.assertEqual(res_dep["sha256"], prev["sha256"])
            finally:
                srv.encerrar()
                for arq_tmp in (jar_v1, jar_v2):
                    p_tmp = Path(arq_tmp)
                    if p_tmp.exists():
                        p_tmp.unlink()

    def test_confinamento_raiz_local_bloqueia_escape_em_comparar_e_publicar(self):
        with tempfile.TemporaryDirectory() as tmp_permitido, tempfile.TemporaryDirectory() as tmp_fora:
            arq_fora = Path(tmp_fora) / "externo.jar"
            arq_fora.write_bytes(b"PK")
            srv = criar_servidor_ui(porta=0, raiz_local=Path(tmp_permitido))
            srv.iniciar_em_thread()
            try:
                base_url = srv.url.rstrip("/")
                err_cmp = self._ler_http_erro(
                    lambda: self._post_json(
                        base_url + "/api/comparar",
                        {"caminho_base": str(arq_fora), "caminho_alvo": str(arq_fora)},
                        token=srv.token,
                    )
                )
                self.assertEqual(err_cmp.code, 400)

                err_prev = self._ler_http_erro(
                    lambda: self._post_json(
                        base_url + "/api/publicar/preview",
                        {"caminho_origem_local": str(arq_fora), "destino_remoto": "deploy@srv:/opt/a.jar"},
                        token=srv.token,
                    )
                )
                self.assertEqual(err_prev.code, 400)
            finally:
                srv.encerrar()

    def test_seguranca_http_options_referer_payload_grande_json_e_rotas_invalidas(self):
        srv = criar_servidor_ui(porta=0)
        srv.iniciar_em_thread()
        try:
            base_url = srv.url.rstrip("/")

            with urllib.request.urlopen(base_url + "/assets/app.css", timeout=5) as r_css:
                self.assertEqual(r_css.status, 200)
                self.assertIn("Content-Security-Policy", r_css.headers)

            # GET inexistente -> 404
            err_get = self._ler_http_erro(lambda: urllib.request.urlopen(base_url + "/inexistente", timeout=5))
            self.assertEqual(err_get.code, 404)

            # OPTIONS (CORS preflight) -> 403
            req_opt = urllib.request.Request(base_url + "/api/estado", method="OPTIONS")
            err_opt = self._ler_http_erro(lambda: urllib.request.urlopen(req_opt, timeout=5))
            self.assertEqual(err_opt.code, 403)

            # Origin: null -> 403
            err_null_orig = self._ler_http_erro(
                lambda: self._post_json(
                    base_url + "/api/estado",
                    {},
                    token=srv.token,
                    headers_extra={"Origin": "null"},
                )
            )
            self.assertEqual(err_null_orig.code, 403)

            # Referer externo -> 403
            err_ref = self._ler_http_erro(
                lambda: self._post_json(
                    base_url + "/api/estado",
                    {},
                    token=srv.token,
                    headers_extra={"Referer": "https://attacker.example/csrf.html"},
                )
            )
            self.assertEqual(err_ref.code, 403)

            # JSON malformado -> 400
            req_bad = urllib.request.Request(
                base_url + "/api/estado",
                data=b"{nao_json",
                headers={"Content-Type": "application/json", "X-SafePatch-Token": srv.token},
                method="POST",
            )
            err_bad = self._ler_http_erro(lambda: urllib.request.urlopen(req_bad, timeout=5))
            self.assertEqual(err_bad.code, 400)

            # JSON lista em vez de objeto -> 400
            req_list = urllib.request.Request(
                base_url + "/api/estado",
                data=b"[]",
                headers={"Content-Type": "application/json", "X-SafePatch-Token": srv.token},
                method="POST",
            )
            err_list = self._ler_http_erro(lambda: urllib.request.urlopen(req_list, timeout=5))
            self.assertEqual(err_list.code, 400)

            # Payload acima de 1 MB -> 413
            corpo_grande = json.dumps({"pad": "x" * 1_100_000}).encode("utf-8")
            req_big = urllib.request.Request(
                base_url + "/api/estado",
                data=corpo_grande,
                headers={"Content-Type": "application/json", "X-SafePatch-Token": srv.token},
                method="POST",
            )
            err_big = self._ler_http_erro(lambda: urllib.request.urlopen(req_big, timeout=5))
            self.assertEqual(err_big.code, 413)

            # Rota API inexistente -> 404
            err_rota = self._ler_http_erro(
                lambda: self._post_json(base_url + "/api/desconhecida", {}, token=srv.token)
            )
            self.assertEqual(err_rota.code, 404)

            # Stream de tarefa inexistente -> 404
            err_stream = self._ler_http_erro(
                lambda: self._post_json(base_url + "/api/tarefas/stream", {"job_id": "nao-existe"}, token=srv.token)
            )
            self.assertEqual(err_stream.code, 404)

            # Sec-Fetch-Site cross-site -> 403
            err_fetch = self._ler_http_erro(
                lambda: self._post_json(
                    base_url + "/api/estado",
                    {},
                    token=srv.token,
                    headers_extra={"Sec-Fetch-Site": "cross-site"},
                )
            )
            self.assertEqual(err_fetch.code, 403)

            # Content-Type inválido em /api/* -> 415
            req_ct = urllib.request.Request(
                base_url + "/api/estado",
                data=b"{}",
                headers={"Content-Type": "text/plain", "X-SafePatch-Token": srv.token},
                method="POST",
            )
            err_ct = self._ler_http_erro(lambda: urllib.request.urlopen(req_ct, timeout=5))
            self.assertEqual(err_ct.code, 415)

            # Content-Length negativo via socket cru -> 400 (não 413)
            import socket as _sock
            with _sock.create_connection(("127.0.0.1", srv.porta), timeout=5) as sk:
                raw_req = (
                    f"POST /api/estado HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{srv.porta}\r\n"
                    f"X-SafePatch-Token: {srv.token}\r\n"
                    f"Content-Type: application/json\r\n"
                    f"Content-Length: -5\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii")
                sk.sendall(raw_req)
                resp_raw = sk.recv(4096).decode("utf-8", errors="replace")
                self.assertIn("400 Bad Request", resp_raw)
        finally:
            srv.encerrar()

    def test_comparacao_ssh_em_cache_evita_redownload_e_cobre_add_rem_inalt(self):
        jar_v1 = criar_jar_temporario({
            "com/ex/Fica.txt": "igual\n",
            "com/ex/Removido.txt": "antigo\n",
        })
        jar_v2 = criar_jar_temporario({
            "com/ex/Fica.txt": "igual\n",
            "com/ex/Adicionado.txt": "novo\n",
        })
        srv = criar_servidor_ui(porta=0)
        srv.iniciar_em_thread()
        try:
            base_url = srv.url.rstrip("/")

            def _fake_resolver(self_res, caminho, **_kwargs):
                texto = str(caminho)
                if texto.startswith("ssh://"):
                    return Path(jar_v1) if "v1.jar" in texto else Path(jar_v2)
                return Path(caminho)

            with patch(
                "safepatch.infrastructure.remoto.resolvedor_ssh.ResolvedorCaminhoRemoto.resolver",
                side_effect=_fake_resolver,
                autospec=True,
            ) as mock_res, patch(
                "safepatch.infrastructure.remoto.resolvedor_ssh.ResolvedorCaminhoRemoto.limpar",
                autospec=True,
            ) as mock_limpar:
                with self._post_json(
                    base_url + "/api/comparar",
                    {
                        "caminho_base": "ssh://deploy:MinhaSenha@prod:22/opt/v1.jar",
                        "caminho_alvo": "ssh://deploy:MinhaSenha@prod:22/opt/v2.jar",
                        "desativar_risco": True,
                    },
                    token=srv.token,
                ) as r_cmp:
                    job_id = json.loads(r_cmp.read().decode("utf-8"))["job_id"]

                with self._post_json(
                    base_url + "/api/tarefas/stream",
                    {"job_id": job_id},
                    token=srv.token,
                ) as r_st:
                    evts = [json.loads(ln) for ln in r_st.read().decode("utf-8").splitlines() if ln.strip()]
                res = next(e["dados"] for e in evts if e.get("evento") == "resultado")

                chamadas_resolver_pos_comparar = mock_res.call_count
                self.assertGreaterEqual(chamadas_resolver_pos_comparar, 2)
                self.assertNotIn("MinhaSenha", res["metadados"]["pacote_base"])
                self.assertIsNone(res["risco"])
                sid = res["session_id"]

                # Diff de adicionado, removido e inalterado sem acionar SSH novamente
                for caminho, status_esp, trecho in (
                    ("com/ex/Adicionado.txt", "adicionado", "+novo"),
                    ("com/ex/Removido.txt", "removido", "-antigo"),
                    ("com/ex/Fica.txt", "inalterado", ""),
                ):
                    with self._post_json(
                        base_url + "/api/diff",
                        {"session_id": sid, "caminho": caminho},
                        token=srv.token,
                    ) as r_d:
                        d = json.loads(r_d.read().decode("utf-8"))
                        self.assertEqual(d["status"], status_esp)
                        if trecho:
                            self.assertIn(trecho, d["diff"])
                self.assertEqual(mock_res.call_count, chamadas_resolver_pos_comparar)

                # Arquivo desconhecido -> 404; formato de exportação inválido -> 400
                err_nf = self._ler_http_erro(
                    lambda: self._post_json(
                        base_url + "/api/diff",
                        {"session_id": sid, "caminho": "inexistente.class"},
                        token=srv.token,
                    )
                )
                self.assertEqual(err_nf.code, 404)

                err_fmt = self._ler_http_erro(
                    lambda: self._post_json(
                        base_url + "/api/exportar",
                        {"session_id": sid, "formato": "xml"},
                        token=srv.token,
                    )
                )
                self.assertEqual(err_fmt.code, 400)

            srv.encerrar()
            self.assertGreaterEqual(mock_limpar.call_count, 1)
        finally:
            srv.encerrar()
            for arq in (jar_v1, jar_v2):
                p = Path(arq)
                if p.exists():
                    p.unlink()

    def test_auditoria_filtros_env_ssh_url_git_invalida_e_erro_deploy_stream(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            aud_log = tmp_path / "aud.jsonl"
            registros = [
                {
                    "timestamp": "2026-12-27T01:00:00+00:00",
                    "usuario": "u1",
                    "maquina": "m1",
                    "operacao": "comparacao",
                    "sucesso": True,
                    "detalhes": {"pacote_base": "a.jar", "pacote_alvo": "b.jar"},
                },
                {
                    "timestamp": "2026-12-27T02:00:00+00:00",
                    "usuario": "u1",
                    "maquina": "m1",
                    "operacao": "deploy",
                    "sucesso": False,
                    "detalhes": {"origem_local": "app.jar", "destino_remoto": "ssh://deploy@srv/opt/prod.jar"},
                },
            ]
            aud_log.write_text("\n".join(json.dumps(r) for r in registros) + "\n", encoding="utf-8")

            pkg = tmp_path / "app.jar"
            pkg.write_bytes(b"PK")

            srv = criar_servidor_ui(porta=0, caminho_auditoria=aud_log)
            srv.iniciar_em_thread()
            try:
                base_url = srv.url.rstrip("/")

                # Filtro auditoria por operação/sucesso/busca
                with self._post_json(
                    base_url + "/api/auditoria",
                    {"operacao": "deploy", "sucesso": False, "busca": "prod.jar", "limite": 10},
                    token=srv.token,
                ) as r_aud:
                    aud = json.loads(r_aud.read().decode("utf-8"))
                    self.assertEqual(aud["total"], 1)
                    self.assertEqual(aud["registros"][0]["operacao"], "deploy")

                # URL repo Git inválida (com credenciais embutidas) -> 400
                err_url = self._ler_http_erro(
                    lambda: self._post_json(
                        base_url + "/api/comparar",
                        {
                            "caminho_base": str(pkg),
                            "caminho_alvo": str(pkg),
                            "url_repo_git": "https://user:secret@github.com/org/repo",
                        },
                        token=srv.token,
                    )
                )
                self.assertEqual(err_url.code, 400)

                # Fallback SAFEPATCH_SSH_PASSWORD em /api/remoto/listar
                with patch.dict(os.environ, {"SAFEPATCH_SSH_PASSWORD": "senha_env_segura"}), patch(
                    "safepatch.infrastructure.remoto.resolvedor_ssh.ResolvedorCaminhoRemoto.listar_remoto",
                    return_value=[],
                ) as mock_listar:
                    with self._post_json(
                        base_url + "/api/remoto/listar",
                        {"destino_uri": "deploy@srv:/opt"},
                        token=srv.token,
                    ) as r_rem:
                        self.assertEqual(r_rem.status, 200)
                        self.assertEqual(mock_listar.call_args.kwargs["senha_ssh"], "senha_env_segura")

                # Erro de deploy via stream NDJSON mascarando senha SSH
                import hashlib as _hashlib
                pkg_sha = _hashlib.sha256(pkg.read_bytes()).hexdigest()
                with patch(
                    "safepatch.infrastructure.remoto.resolvedor_ssh.ResolvedorCaminhoRemoto.publicar_remoto",
                    side_effect=TransferenciaRemotaError("Falha ao conectar ssh://deploy:segredo99@srv/opt/app.jar"),
                ):
                    with self._post_json(
                        base_url + "/api/publicar/executar",
                        {
                            "caminho_origem_local": str(pkg),
                            "destino_remoto": "deploy@srv:/opt/app.jar",
                            "confirmado": True,
                            "sha256_esperado": pkg_sha,
                        },
                        token=srv.token,
                    ) as r_dep:
                        dep_job = json.loads(r_dep.read().decode("utf-8"))["job_id"]

                    with self._post_json(
                        base_url + "/api/tarefas/stream",
                        {"job_id": dep_job},
                        token=srv.token,
                    ) as r_st:
                        evts = [json.loads(ln) for ln in r_st.read().decode("utf-8").splitlines() if ln.strip()]
                        err_evt = next(e for e in evts if e.get("evento") == "erro")
                        self.assertEqual(err_evt["tipo"], "TransferenciaRemotaError")
                        self.assertNotIn("segredo99", err_evt["mensagem"])
                        self.assertIn("***", err_evt["mensagem"])
            finally:
                srv.encerrar()

    def test_iniciar_servidor_ui_abre_navegador_e_encerra_no_ctrl_c(self):
        with patch("safepatch.presentation.ui.servidor.webbrowser.open") as mock_browser, \
             patch("safepatch.presentation.ui.servidor.ServidorWebSafePatch.servir_para_sempre", side_effect=KeyboardInterrupt), \
             patch.object(ServidorWebSafePatch, "encerrar", autospec=True, wraps=ServidorWebSafePatch.encerrar) as mock_enc, \
             patch("builtins.print"):
            cod = iniciar_servidor_ui(porta=0, abrir_navegador=True)
            self.assertEqual(cod, 0)
            mock_browser.assert_called_once()
            self.assertGreaterEqual(mock_enc.call_count, 1)

    def test_encerrar_sem_iniciar_thread_nao_trava_e_valida_sha_vazio_e_raiz_relativa(self):
        # 1. Encerrar instância nunca iniciada em thread não deve causar deadlock em _httpd.shutdown()
        srv_parado = criar_servidor_ui(porta=0)
        srv_parado.encerrar()

        # 2. raiz_local resolve relativo dentro da raiz, bloqueia chave_ssh externa e rejeita sha256_esperado vazio
        with tempfile.TemporaryDirectory() as tmp_raiz, tempfile.TemporaryDirectory() as tmp_fora:
            raiz_p = Path(tmp_raiz)
            fora_p = Path(tmp_fora)
            (raiz_p / "rel.jar").write_bytes(b"PK\x03\x04")
            chave_fora = fora_p / "id_rsa"
            chave_fora.write_text("KEY", encoding="utf-8")

            srv = criar_servidor_ui(porta=0, raiz_local=raiz_p)
            srv.iniciar_em_thread()
            try:
                base_url = srv.url.rstrip("/")

                err_chave = self._ler_http_erro(
                    lambda: self._post_json(
                        base_url + "/api/remoto/listar",
                        {"destino_uri": "deploy@srv:/opt", "chave_ssh": str(chave_fora)},
                        token=srv.token,
                    )
                )
                self.assertEqual(err_chave.code, 400)

                err_sha_vazio = self._ler_http_erro(
                    lambda: self._post_json(
                        base_url + "/api/publicar/executar",
                        {
                            "caminho_origem_local": "rel.jar",
                            "destino_remoto": "deploy@srv:/opt/a.jar",
                            "confirmado": True,
                            "sha256_esperado": "",
                        },
                        token=srv.token,
                    )
                )
                self.assertEqual(err_sha_vazio.code, 400)

                # Caminho relativo dentro de raiz_local é aceito no preview
                with self._post_json(
                    base_url + "/api/publicar/preview",
                    {"caminho_origem_local": "rel.jar", "destino_remoto": "deploy@srv:/opt/a.jar"},
                    token=srv.token,
                ) as r_prev:
                    prev = json.loads(r_prev.read().decode("utf-8"))
                    self.assertEqual(len(prev["sha256"]), 64)
            finally:
                srv.encerrar()

    def test_app_js_alinhado_aos_contratos_json_do_dominio(self):
        app_js = (
            Path(__file__).resolve().parents[2]
            / "src"
            / "safepatch"
            / "presentation"
            / "ui"
            / "assets"
            / "app.js"
        ).read_text(encoding="utf-8")
        self.assertIn("rl.indice_linha", app_js)
        self.assertIn("rastreabilidade.commits", app_js)
        self.assertIn("d.caminho_alvo", app_js)
        self.assertIn("item.modificado_em", app_js)
        self.assertNotIn("indice_linha_diff", app_js)
        self.assertNotIn("hash_curto", app_js)
        self.assertNotIn("data_iso", app_js)
        self.assertNotIn("data_modificacao", app_js)


class TestGerenciadorSessoesETarefasUI(unittest.TestCase):
    def test_lru_eviccao_cache_diff_e_limpeza_em_voo(self):
        with tempfile.TemporaryDirectory() as tmp:
            p1 = Path(tmp) / "v1"
            p2 = Path(tmp) / "v2"
            p1.mkdir()
            p2.mkdir()
            (p1 / "A.txt").write_text("antes\n", encoding="utf-8")
            (p2 / "A.txt").write_text("depois\n", encoding="utf-8")

            ger = GerenciadorSessoesUI(max_sessoes=2)
            ger._motor_diff = MagicMock()
            ger._motor_diff.diff_modificado.return_value = ["-antes\n", "+depois\n"]

            res_list = []
            for idx in range(3):
                r_mock = MagicMock()
                res_list.append(r_mock)
                rel = RelatorioComparacao(
                    pacote_base="v1",
                    pacote_alvo="v2",
                    modificados=[
                        ArquivoModificadoInfo(
                            "A.txt",
                            ArquivoInfo("A.txt", "h1", 6),
                            ArquivoInfo("A.txt", "h2", 7),
                        )
                    ],
                )
                ger.registrar(
                    SessaoComparacao(
                        session_id=f"s{idx}",
                        relatorio=rel,
                        caminho_base_resolvido=p1,
                        caminho_alvo_resolvido=p2,
                        rotulo_base="v1",
                        rotulo_alvo="v2",
                        resolvedor=r_mock,
                    )
                )

            # Sessão s0 foi evicted pelo LRU max=2 e limpa
            self.assertIsNone(ger.obter("s0"))
            res_list[0].limpar.assert_called_once()

            # Cache hit no segundo obter_diff de s1
            d1 = ger.obter_diff("s1", "A.txt")
            d2 = ger.obter_diff("s1", "A.txt")
            self.assertEqual(d1["diff"], d2["diff"])
            self.assertEqual(ger._motor_diff.diff_modificado.call_count, 1)

            # Resolvedor em voo + encerramento
            r_voo = MagicMock()
            self.assertTrue(ger.registrar_resolvedor_em_voo(r_voo))
            ger.limpar_tudo()
            r_voo.limpar.assert_called_once()
            res_list[1].limpar.assert_called_once()
            res_list[2].limpar.assert_called_once()

            # Após limpar_tudo, novas sessões/resolvedores são rejeitados com limpeza imediata
            r_tardio = MagicMock()
            self.assertFalse(ger.registrar_resolvedor_em_voo(r_tardio))
            ger.registrar(
                SessaoComparacao(
                    session_id="tardia",
                    relatorio=RelatorioComparacao("a", "b"),
                    caminho_base_resolvido=p1,
                    caminho_alvo_resolvido=p2,
                    rotulo_base="a",
                    rotulo_alvo="b",
                    resolvedor=r_tardio,
                )
            )
            r_tardio.limpar.assert_called_once()
            with self.assertRaises(ArquivoNaoEncontradoError):
                ger.obter_diff("s1", "A.txt")

    def test_tarefas_ui_mascara_erro_e_respeita_limite_maximo(self):
        mgr = GerenciadorTarefasUI(max_tarefas=4)
        ids = []
        for i in range(6):
            jid = mgr.iniciar(lambda emitir, idx=i: {"ok": idx})
            ids.append(jid)
            list(mgr.consumir_eventos(jid))

        # Tarefas mais antigas foram podadas pelo limite mínimo 4
        self.assertFalse(mgr.existe(ids[0]))
        self.assertTrue(mgr.existe(ids[-1]))

        def _falhar(_emitir):
            raise RuntimeError("Erro ssh://admin:supersecret@10.0.0.1/app.jar")

        jid_err = mgr.iniciar(_falhar)
        evts = list(mgr.consumir_eventos(jid_err))
        self.assertEqual(evts[0]["evento"], "erro")
        self.assertNotIn("supersecret", evts[0]["mensagem"])
        self.assertIn("***", evts[0]["mensagem"])


class TestContratosWebUISiteEConfinamento(unittest.TestCase):
    def test_ui_html_css_js_e_docs_quoting_e_repo_git(self):
        import shutil
        import subprocess

        root = Path(__file__).resolve().parents[2]
        ui_html = (root / "src" / "safepatch" / "presentation" / "ui" / "assets" / "index.html").read_text(encoding="utf-8")
        ui_js = (root / "src" / "safepatch" / "presentation" / "ui" / "assets" / "app.js").read_text(encoding="utf-8")
        ui_css = (root / "src" / "safepatch" / "presentation" / "ui" / "assets" / "app.css").read_text(encoding="utf-8")
        docs_html = (root / "docs" / "index.html").read_text(encoding="utf-8")

        # Controles Git visíveis antes de <details class="advanced-box">
        pos_details = ui_html.index('<details class="advanced-box">')
        pos_repo = ui_html.index('id="cmp-repo-git"')
        pos_commits = ui_html.index('id="cmp-com-commits"')
        self.assertLess(pos_repo, pos_details)
        self.assertLess(pos_commits, pos_details)
        self.assertNotIn('id="cmp-sem-risco"', ui_html)
        self.assertIn('data-local-only="true"', ui_html)
        self.assertIn('data-only-dirs="true"', ui_html)
        self.assertIn("Procurar Pasta", ui_html)
        self.assertIn("diff-legend-toolbar", ui_html)

        # Inspetor da Web UI alinhado ao ExportadorHTML
        self.assertIn("diff-blame-grid", ui_js)
        self.assertIn("blame-cont", ui_js)
        self.assertIn("MAX_DIFF_LINHAS", ui_js)
        self.assertIn("u.username", ui_js)
        self.assertIn(".diff-blame-grid", ui_css)
        self.assertIn('id="gen-git-repo"', docs_html)

        # Se node estiver instalado, valida quoting real do gerador CLI em docs/assets/app.js
        node_bin = shutil.which("node")
        if node_bin:
            script = r"""
const fs = require('fs');
const vm = require('vm');
const code = fs.readFileSync('docs/assets/app.js', 'utf8');
const i18n = fs.readFileSync('docs/assets/i18n.js', 'utf8');
function mkEl(id) {
  const attrs = {}, listeners = {};
  return {
    id, value: '', checked: false, disabled: false, textContent: '', innerHTML: '', lang: 'pt-BR',
    classList: { add(){}, remove(){}, toggle(){} },
    setAttribute(k, v){ attrs[k] = String(v); },
    getAttribute(k){ return Object.prototype.hasOwnProperty.call(attrs, k) ? attrs[k] : null; },
    addEventListener(ev, fn){ (listeners[ev] = listeners[ev] || []).push(fn); },
    dispatch(ev){ (listeners[ev] || []).forEach(fn => fn()); },
    appendChild(){}, append(){}, replaceChildren(){}, closest(){ return null; }, style: {}, querySelectorAll(){ return []; },
  };
}
const els = {}, getEl = (id) => (els[id] = els[id] || mkEl(id));
const copyBtn = getEl('gen-copy-btn');
const psBtn = mkEl('ps-btn'); psBtn.setAttribute('data-gen-shell', 'ps');
const bashBtn = mkEl('bash-btn'); bashBtn.setAttribute('data-gen-shell', 'bash');
const scenJar = mkEl('jar-btn'); scenJar.setAttribute('data-gen-scenario', 'jar');
const sandbox = {
  window: { location: { pathname: '/' }, matchMedia: () => ({ matches: false }), addEventListener(){} },
  localStorage: { getItem: () => null, setItem(){} }, navigator: {},
  document: {
    body: mkEl('body'), documentElement: mkEl('html'),
    getElementById: getEl, createElement: (t) => mkEl(t),
    createTextNode: (t) => ({ textContent: t }), createDocumentFragment: () => mkEl('frag'),
    querySelectorAll(sel) {
      if (sel === '[data-gen-shell]') return [bashBtn, psBtn];
      if (sel === '[data-gen-scenario]') return [scenJar];
      return [];
    },
    querySelector: () => null, addEventListener(){},
  },
  IntersectionObserver: function(){ return { observe(){}, unobserve(){}, disconnect(){} }; },
  setTimeout, clearTimeout,
};
vm.createContext(sandbox);
vm.runInContext(i18n, sandbox);
vm.runInContext(code, sandbox);

getEl('gen-opt-commits').checked = false;
getEl('gen-git-repo').value = '"C:\\Users\\O\u2019Connor\\Nova pasta\\repo\\\\"';
getEl('gen-git-repo').dispatch('input');
if (!getEl('gen-opt-commits').checked) throw new Error('auto-check failed');

psBtn.dispatch('click');
getEl('gen-base').value = '"C:\\Nova pasta\\app v1.jar"';
getEl('gen-alvo').value = 'C:\\Nova pasta\\src\\';
getEl('gen-filter').value = '-x;$(calc)';
getEl('gen-base').dispatch('input');
const psCmd = copyBtn.getAttribute('data-copy');
if (!psCmd.includes("'C:\\Nova pasta\\app v1.jar'") || !psCmd.includes("'C:\\Nova pasta\\src'")) throw new Error('PS quote fail: ' + psCmd);
if (!psCmd.includes("O\u2019\u2019Connor")) throw new Error('PS curly quote escape fail: ' + psCmd);
if (!psCmd.includes("'--filtro=-x;$(calc)'")) throw new Error('PS flag-dash injection guard fail: ' + psCmd);

bashBtn.dispatch('click');
getEl('gen-base').value = '~/Nova pasta/a.jar';
getEl('gen-alvo').value = '-b.jar';
getEl('gen-base').dispatch('input');
const bashCmd = copyBtn.getAttribute('data-copy');
if (!bashCmd.includes(" -- '~/Nova pasta/a.jar' '-b.jar'")) throw new Error('Bash guard fail: ' + bashCmd);
if (!bashCmd.includes("--filtro='-x;$(calc)'")) throw new Error('Bash flag-dash guard fail: ' + bashCmd);

// Modo EN não deve emitir flags inexistentes --filter / --ignore
const enLangBtn = mkEl('en-flag-btn'); enLangBtn.setAttribute('data-gen-lang', 'en');
const scenHeadless = mkEl('headless-btn'); scenHeadless.setAttribute('data-gen-scenario', 'headless');
const code2 = fs.readFileSync('docs/assets/app.js', 'utf8');
const els2 = {}, getEl2 = (id) => (els2[id] = els2[id] || mkEl(id));
const sb2 = {
  window: { location: { pathname: '/' }, matchMedia: () => ({ matches: false }), addEventListener(){} },
  localStorage: { getItem: () => null, setItem(){} }, navigator: {},
  document: {
    body: mkEl('body'), documentElement: mkEl('html'),
    getElementById: getEl2, createElement: (t) => mkEl(t),
    createTextNode: (t) => ({ textContent: t }), createDocumentFragment: () => mkEl('frag'),
    querySelectorAll(sel) {
      if (sel === '[data-gen-lang]') return [enLangBtn];
      if (sel === '[data-gen-scenario]') return [scenHeadless];
      return [];
    },
    querySelector: () => null, addEventListener(){},
  },
  IntersectionObserver: function(){ return { observe(){}, unobserve(){}, disconnect(){} }; },
  setTimeout, clearTimeout,
};
vm.createContext(sb2);
vm.runInContext(i18n, sb2);
vm.runInContext(code2, sb2);
enLangBtn.dispatch('click');
getEl2('gen-filter').value = '-*Test*';
getEl2('gen-filter').dispatch('input');
const cmdEn = getEl2('gen-copy-btn').getAttribute('data-copy');
if (cmdEn.includes('--filter') || cmdEn.includes('--ignore')) throw new Error('Invalid EN flags emitted: ' + cmdEn);
if (!cmdEn.includes("--filtro='-*Test*'")) throw new Error('Expected --filtro in EN mode: ' + cmdEn);
"""
            proc = subprocess.run([node_bin, "-e", script], cwd=str(root), capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)

            # Valida contrato JS da Web UI (nav-ssh-subir relativo e erro quando stream encerra sem resultado)
            script_ui = r"""
const fs = require('fs');
const vm = require('vm');
const uiCode = fs.readFileSync('src/safepatch/presentation/ui/assets/app.js', 'utf8');
function mkEl(id) {
  const attrs = {}, listeners = {};
  return {
    id, value: '', checked: false, disabled: false, hidden: false, textContent: '',
    classList: { add(){}, remove(){}, toggle(){} },
    setAttribute(k, v){ attrs[k] = String(v); },
    getAttribute(k){ return Object.prototype.hasOwnProperty.call(attrs, k) ? attrs[k] : null; },
    addEventListener(ev, fn){ (listeners[ev] = listeners[ev] || []).push(fn); },
    dispatch(ev){ (listeners[ev] || []).forEach(fn => fn({ preventDefault(){} })); },
    appendChild(){}, querySelectorAll(){ return []; }, style: {},
  };
}
const els = {}, getEl = (id) => (els[id] = els[id] || mkEl(id));
let ultimoUrl = '', ultimoPayload = null;
const fetchCalls = [];
const sandbox = {
  window: { addEventListener(){} },
  navigator: {}, URL: URL, TextDecoder: TextDecoder, AbortController: AbortController,
  fetch: async (url, opts) => {
    fetchCalls.push({ url, body: JSON.parse((opts && opts.body) || '{}') });
    if (url === '/api/tarefas/stream') {
      return {
        ok: true,
        body: { getReader: () => ({ read: async () => ({ done: true, value: undefined }) }) },
      };
    }
    return { ok: true, json: async () => ({ status: 'sucesso', job_id: 'j1', itens: [] }) };
  },
  document: {
    body: mkEl('body'),
    getElementById: getEl,
    createElement: (t) => mkEl(t),
    createTextNode: (t) => ({ textContent: t }),
    createDocumentFragment: () => mkEl('frag'),
    querySelector: (sel) => (sel === 'meta[name="safepatch-token"]' ? { getAttribute: () => 'tok' } : null),
    querySelectorAll: () => [],
    addEventListener(){},
  },
  setTimeout, clearTimeout,
};
vm.createContext(sandbox);
vm.runInContext(uiCode, sandbox);

(async () => {
  // 1. nav-ssh-subir em caminho SCP relativo vai para '.'
  getEl('nav-ssh-uri').value = 'deploy@srv:pasta';
  getEl('nav-ssh-subir').dispatch('click');
  await new Promise(r => setTimeout(r, 30));
  const remCall = fetchCalls.find(c => c.url === '/api/remoto/listar');
  if (!remCall || remCall.body.destino_uri !== 'deploy@srv:.') {
    throw new Error('nav-ssh-subir relative failed: ' + JSON.stringify(remCall));
  }
  // 2. Stream sem evento resultado não deve reportar sucesso
  getEl('cmp-base').value = 'a.jar';
  getEl('cmp-alvo').value = 'b.jar';
  getEl('form-comparar').dispatch('submit');
  await new Promise(r => setTimeout(r, 40));
  const toast = getEl('toast-box').textContent || '';
  if (!toast.includes('Conexão encerrada') && !toast.includes('resultado')) {
    throw new Error('Expected stream incomplete error toast, got: ' + toast);
  }
})().then(() => process.exit(0)).catch(err => { console.error(err); process.exit(1); });
"""
            proc_ui = subprocess.run([node_bin, "-e", script_ui], cwd=str(root), capture_output=True, text=True)
            self.assertEqual(proc_ui.returncode, 0, proc_ui.stderr or proc_ui.stdout)

    def test_servidor_rejeita_ssh_em_repo_git_e_chave_e_sessao_repassa_caminho_origem(self):
        import urllib.error
        import urllib.request

        def _post(url, data, token):
            req = urllib.request.Request(
                url,
                data=json.dumps(data).encode("utf-8"),
                method="POST",
                headers={
                    "Content-Type": "application/json",
                    "X-SafePatch-Token": token,
                },
            )
            return urllib.request.urlopen(req, timeout=5)

        with tempfile.TemporaryDirectory() as tmp_raiz, tempfile.TemporaryDirectory() as tmp_fora:
            raiz_p = Path(tmp_raiz)
            fora_p = Path(tmp_fora)
            (raiz_p / "a.jar").write_bytes(b"PK\x03\x04")
            (raiz_p / "b.jar").write_bytes(b"PK\x03\x04")
            repo_fora = fora_p / "repo_fora"
            repo_fora.mkdir()

            srv = criar_servidor_ui(porta=0, raiz_local=raiz_p)
            srv.iniciar_em_thread()
            try:
                base_url = srv.url.rstrip("/")
                # URI SSH rejeitada em campo local-only (caminho_repo_git, chave_ssh, origem_local)
                for rota, body in [
                    ("/api/comparar", {"caminho_base": "a.jar", "caminho_alvo": "b.jar", "caminho_repo_git": "deploy@srv:/opt/repo"}),
                    ("/api/comparar", {"caminho_base": "a.jar", "caminho_alvo": "b.jar", "caminho_repo_git": str(repo_fora)}),
                    ("/api/remoto/listar", {"destino_uri": "deploy@srv:/opt", "chave_ssh": "deploy@srv:/home/id_rsa"}),
                    ("/api/publicar/preview", {"caminho_origem_local": "deploy@srv:/opt/app.jar", "destino_remoto": "deploy@srv:/opt/a.jar"}),
                ]:
                    with self.assertRaises(urllib.error.HTTPError) as ctx:
                        _post(base_url + rota, body, srv.token)
                    self.assertEqual(ctx.exception.code, 400)
            finally:
                srv.encerrar()

        # GerenciadorSessoesUI repassa caminho_origem_alvo e caminho_interno_alvo para o MotorDiff
        with tempfile.TemporaryDirectory() as tmp:
            p1 = Path(tmp) / "v1.jar"
            p2 = Path(tmp) / "ws"
            p1.write_bytes(b"PK")
            p2.mkdir()
            custom = p2 / "custom_src" / "Demo.java"
            custom.parent.mkdir()
            custom.write_text("class Demo { int x = 2; }\n", encoding="utf-8")

            ger = GerenciadorSessoesUI()
            chamadas = []

            class _FakeMotor:
                def diff_modificado(
                    self,
                    cb,
                    ca,
                    caminho_interno,
                    caminho_interno_base=None,
                    caminho_interno_alvo=None,
                    caminho_origem_base=None,
                    caminho_origem_alvo=None,
                ):
                    chamadas.append(
                        (
                            caminho_interno,
                            caminho_interno_base,
                            caminho_interno_alvo,
                            caminho_origem_base,
                            caminho_origem_alvo,
                        )
                    )
                    return ["-int x = 1;\n", "+int x = 2;\n"]

            ger._motor_diff = _FakeMotor()
            rel = RelatorioComparacao(
                pacote_base=str(p1),
                pacote_alvo=str(p2),
                modificados=[
                    ArquivoModificadoInfo(
                        "com/acme/Demo.class",
                        ArquivoInfo("BOOT-INF/classes/com/acme/Demo.class", "h1", 10),
                        ArquivoInfo("com/acme/Demo.class", "h2", 20, caminho_origem="custom_src/Demo.java"),
                    )
                ],
            )
            ger.registrar(
                SessaoComparacao(
                    session_id="s_orig",
                    relatorio=rel,
                    caminho_base_resolvido=p1,
                    caminho_alvo_resolvido=p2,
                    rotulo_base="v1.jar",
                    rotulo_alvo="ws",
                )
            )
            res_diff = ger.obter_diff("s_orig", "com/acme/Demo.class")
            self.assertIn("+int x = 2;", res_diff["diff"])
            self.assertEqual(
                chamadas[0],
                ("com/acme/Demo.class", "BOOT-INF/classes/com/acme/Demo.class", None, None, "custom_src/Demo.java"),
            )


if __name__ == "__main__":
    unittest.main()
