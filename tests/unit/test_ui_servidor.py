"""Testes unitários e funcionais para a Interface Web Local (safepatch ui)."""

import json
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest.mock import patch

from safepatch.infrastructure.remoto.transporte import ItemRemotoInfo
from safepatch.presentation.ui import criar_servidor_ui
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
        return ctx.exception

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


if __name__ == "__main__":
    unittest.main()
