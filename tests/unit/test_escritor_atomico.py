"""Testes unitários para escrita atômica segura."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from safepatch.domain.excecoes import ExportacaoError
from safepatch.infrastructure.sistema_arquivos.escritor_atomico import escrever_arquivo_atomico


class TestEscritorAtomico(unittest.TestCase):
    def test_escrever_arquivo_atomico_sucesso(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            alvo = Path(tmp_dir) / "sub" / "relatorio.txt"
            escrever_arquivo_atomico(alvo, "conteudo seguro")
            self.assertEqual(alvo.read_text(encoding="utf-8"), "conteudo seguro")

    def test_erro_ao_criar_diretorio_pai_lanca_exportacao_error(self):
        with patch.object(Path, "mkdir", side_effect=PermissionError("acesso negado")):
            with self.assertRaises(ExportacaoError) as ctx:
                escrever_arquivo_atomico(Path("pasta_proibida/arq.txt"), "dados")
            self.assertIn("Não foi possível criar o diretório", str(ctx.exception))

    def test_falha_no_replace_limpa_temporario_e_lanca_exportacao_error(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            alvo = Path(tmp_dir) / "saida.txt"
            with patch("os.replace", side_effect=OSError("erro de disco")):
                with self.assertRaises(ExportacaoError) as ctx:
                    escrever_arquivo_atomico(alvo, "dados")
                self.assertIn("Falha ao gravar arquivo", str(ctx.exception))

            # Nenhum arquivo temporário deve sobrar no diretório
            restantes = list(Path(tmp_dir).iterdir())
            self.assertEqual(restantes, [])

    def test_rejeita_destino_symlink(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            alvo = Path(tmp_dir) / "link.txt"
            with patch.object(Path, "is_symlink", return_value=True):
                with self.assertRaises(ExportacaoError):
                    escrever_arquivo_atomico(alvo, "dados")


if __name__ == "__main__":
    unittest.main()
