"""Testes unitários e de segurança para CacheDescompilacaoDisco e integração com DescompiladorCFR."""

import json
import os
import stat
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from safepatch.composicao import ContextoComposicao
from safepatch.config.configuracoes import ConfiguracoesSafePatch
from safepatch.infrastructure.descompilador.cache_cfr_disco import CacheDescompilacaoDisco
from safepatch.infrastructure.descompilador.executor_cfr import DescompiladorCFR


class TestCacheDescompilacaoDisco(unittest.TestCase):
    def test_salvar_obter_e_integridade_sha256_failsafe(self):
        with tempfile.TemporaryDirectory() as tmp:
            dir_cache = Path(tmp) / "cache_cfr"
            cache = CacheDescompilacaoDisco(diretorio_cache=dir_cache)
            chave = "cfr|v1|jar123|flags|bc456"
            linhas = ["package com.ex;\n", "public class Demo {}\n"]

            cache.salvar(chave, linhas)
            self.assertEqual(cache.obter(chave), linhas)

            entrada = cache._caminho_entrada(dir_cache, chave)
            self.assertTrue(entrada.is_file())

            # Adulterar conteúdo no envelope JSON dispara remoção failsafe + cache miss
            dados = json.loads(entrada.read_text(encoding="utf-8"))
            dados["conteudo"] = "public class Poisoned {}\n"
            entrada.write_text(json.dumps(dados), encoding="utf-8")

            self.assertIsNone(cache.obter(chave))
            self.assertFalse(entrada.exists())

            # JSON corrompido ou contendo NUL também é removido sem quebrar
            cache.salvar(chave, linhas)
            entrada.write_text("{json_quebrado", encoding="utf-8")
            self.assertIsNone(cache.obter(chave))
            self.assertFalse(entrada.exists())

            payload_nul = {"versao": 1, "sha256_conteudo": "0" * 64, "conteudo": "a\x00b"}
            cache.salvar(chave, linhas)
            entrada.write_text(json.dumps(payload_nul), encoding="utf-8")
            self.assertIsNone(cache.obter(chave))
            self.assertFalse(entrada.exists())

    def test_desativado_via_env_e_eviccao_lru_e_limite_entrada(self):
        with tempfile.TemporaryDirectory() as tmp:
            dir_cache = Path(tmp) / "cache_cfr"
            cfg = ConfiguracoesSafePatch(
                max_entradas_cache_cfr=2,
                max_bytes_cache_cfr=1024,
                max_bytes_entrada_cache_cfr=240,
            )
            cache = CacheDescompilacaoDisco(diretorio_cache=dir_cache, configuracoes=cfg)

            # Entrada acima de max_bytes_entrada_cache_cfr não é gravada
            cache.salvar("grande", ["X" * 300 + "\n"])
            self.assertIsNone(cache.obter("grande"))

            # LRU por quantidade máxima (2 entradas)
            cache.salvar("k1", ["class A {}\n"])
            time.sleep(0.02)
            cache.salvar("k2", ["class B {}\n"])
            time.sleep(0.02)
            cache.salvar("k3", ["class C {}\n"])

            arquivos = [p for p in dir_cache.rglob("*.json")]
            self.assertLessEqual(len(arquivos), 2)
            self.assertEqual(cache.obter("k3"), ["class C {}\n"])

            # SAFEPATCH_SEM_CACHE_CFR=1 bloqueia leitura e gravação e desativa cache no ContextoComposicao
            with patch.dict(os.environ, {"SAFEPATCH_SEM_CACHE_CFR": "1"}):
                self.assertIsNone(cache.obter("k3"))
                cache.salvar("k4", ["class D {}\n"])
                ctx = ContextoComposicao()
                if ctx.cache_cfr is not None:
                    self.assertIsNone(ctx.cache_cfr.obter("k3"))

            self.assertIsNone(cache.obter("k4"))

    def test_rejeita_symlink_e_dono_estrangeiro_posix(self):
        with tempfile.TemporaryDirectory() as tmp:
            dir_cache = Path(tmp) / "cache_cfr"
            cache = CacheDescompilacaoDisco(diretorio_cache=dir_cache)
            cache.salvar("k1", ["class Safe {}\n"])

            fake_lstat = MagicMock(st_mode=stat.S_IFLNK | 0o777, st_uid=1000)
            with patch("safepatch.infrastructure.descompilador.cache_cfr_disco.os.lstat", return_value=fake_lstat):
                self.assertIsNone(cache.obter("k1"))

            # Verifica validação de UID em ambiente POSIX simulado
            fake_root_dir = MagicMock(st_mode=stat.S_IFDIR | 0o700, st_uid=0)
            with patch("safepatch.infrastructure.descompilador.cache_cfr_disco.os.name", "posix"), \
                 patch("safepatch.infrastructure.descompilador.cache_cfr_disco.os.getuid", return_value=1000, create=True), \
                 patch("safepatch.infrastructure.descompilador.cache_cfr_disco.os.lstat", return_value=fake_root_dir):
                self.assertIsNone(cache.obter("k1"))

    def test_isolamento_chave_cfr_e_nao_grava_fallback_javap(self):
        with tempfile.TemporaryDirectory() as tmp:
            base_tmp = Path(tmp)
            dir_cache = base_tmp / "cache_cfr"
            cfr_jar = base_tmp / "cfr.jar"
            cfr_jar.write_bytes(b"CFR_V1")

            pacote_dir = base_tmp / "pkg"
            (pacote_dir / "com" / "ex").mkdir(parents=True)
            cls_file = pacote_dir / "com" / "ex" / "Demo.class"
            cls_file.write_bytes(b"\xca\xfe\xba\xbe\x00\x00\x00\x3dBODY")

            cache = CacheDescompilacaoDisco(diretorio_cache=dir_cache)
            desc = DescompiladorCFR(
                caminho_cfr_jar=str(cfr_jar),
                cache_disco=cache,
            )

            # 1. Quando CFR falha e cai em javap fallback, NÃO deve persistir no cache em disco
            with patch("safepatch.infrastructure.descompilador.executor_cfr.shutil.which", return_value="java_or_javap"), \
                 patch("safepatch.infrastructure.descompilador.executor_cfr.subprocess.run") as mock_run:
                mock_run.side_effect = [
                    subprocess.CompletedProcess(["java"], 1, stdout="", stderr="cfr err"),
                    subprocess.CompletedProcess(["javap"], 0, stdout="public class Demo {}", stderr=""),
                ]
                linhas_javap = desc.descompilar(pacote_dir, "com/ex/Demo.class")
                self.assertEqual(linhas_javap, ["public class Demo {}\n"])
                self.assertEqual(list(dir_cache.rglob("*.json")), [])

            # 2. Quando CFR sucede, persiste no disco e troca de cfr.jar gera cache miss (sem cross-poisoning)
            desc2 = DescompiladorCFR(caminho_cfr_jar=str(cfr_jar), cache_disco=cache)
            with patch("safepatch.infrastructure.descompilador.executor_cfr.shutil.which", return_value="java"), \
                 patch("safepatch.infrastructure.descompilador.executor_cfr.subprocess.run") as mock_run:
                mock_run.return_value = subprocess.CompletedProcess(
                    ["java"], 0, stdout="package com.ex;\npublic class Demo {}\n", stderr=""
                )
                l1 = desc2.descompilar(pacote_dir, "com/ex/Demo.class")
                self.assertIn("public class Demo {}\n", l1)
                self.assertEqual(mock_run.call_count, 1)

                # Nova instância com mesmo cfr.jar faz hit no cache em disco sem invocar subprocess
                desc3 = DescompiladorCFR(caminho_cfr_jar=str(cfr_jar), cache_disco=cache)
                l2 = desc3.descompilar(pacote_dir, "com/ex/Demo.class")
                self.assertEqual(l2, l1)
                self.assertEqual(mock_run.call_count, 1)

                # Alterar cfr.jar altera sha256_cfr_jar e exige nova descompilação
                cfr_jar.write_bytes(b"CFR_V2_NOVO")
                desc4 = DescompiladorCFR(caminho_cfr_jar=str(cfr_jar), cache_disco=cache)
                l3 = desc4.descompilar(pacote_dir, "com/ex/Demo.class")
                self.assertEqual(l3, l1)
                self.assertEqual(mock_run.call_count, 2)

    def test_rejeita_cfr_jar_explicito_inseguro_ou_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            jar_path = Path(tmp) / "cfr.jar"
            jar_path.write_bytes(b"jar")
            fake_stat_wr = MagicMock(st_mode=stat.S_IFREG | 0o666)
            if os.name == "posix":
                with patch.object(Path, "stat", return_value=fake_stat_wr):
                    desc = DescompiladorCFR(caminho_cfr_jar=str(jar_path))
                    self.assertIsNone(desc._caminho_cfr)

            with patch.object(Path, "is_symlink", return_value=True):
                desc2 = DescompiladorCFR(caminho_cfr_jar=str(jar_path))
                self.assertIsNone(desc2._caminho_cfr)


if __name__ == "__main__":
    unittest.main()
