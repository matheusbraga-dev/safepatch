"""Caso de uso para listagem segura de diretórios e pacotes locais."""

import os
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Union

from safepatch.config.configuracoes import CONFIGURACOES_PADRAO
from safepatch.domain.excecoes import ArquivoNaoEncontradoError, PacoteInvalidoError
from safepatch.infrastructure.sistema_arquivos.seguranca_caminhos import caminho_dentro_da_raiz
from safepatch.shared.formatacao import formatar_bytes

CaminhoPath = Union[str, Path]


class ListarLocalCasoDeUso:
    """Lista diretórios, pacotes e arquivos .java locais com metadados seguros para seleção visual."""

    def __init__(
        self,
        raiz_confinada: Optional[CaminhoPath] = None,
        extensoes_pacote: Sequence[str] = CONFIGURACOES_PADRAO.extensoes_suportadas,
    ):
        self.raiz_confinada = Path(raiz_confinada).resolve() if raiz_confinada else None
        self.extensoes_suportadas = tuple(e.lower() for e in extensoes_pacote) + (".java",)

    def executar(
        self,
        caminho_dir: Optional[CaminhoPath] = None,
        incluir_ocultos: bool = False,
    ) -> Dict[str, Any]:
        """Retorna diretório atual, diretório pai e itens ordenados (pastas primeiro)."""
        if caminho_dir is None or not str(caminho_dir).strip():
            alvo = self.raiz_confinada or Path.cwd().resolve()
        else:
            cand_dir = Path(caminho_dir).expanduser()
            if self.raiz_confinada is not None and not cand_dir.is_absolute():
                alvo = (self.raiz_confinada / cand_dir).resolve()
            else:
                alvo = cand_dir.resolve()

        if self.raiz_confinada is not None and not caminho_dentro_da_raiz(self.raiz_confinada, alvo):
            raise PacoteInvalidoError(f"Caminho fora da raiz permitida: '{alvo}'.")

        if not alvo.exists():
            raise ArquivoNaoEncontradoError(str(alvo))
        if not alvo.is_dir():
            alvo = alvo.parent
            if self.raiz_confinada is not None and not caminho_dentro_da_raiz(self.raiz_confinada, alvo):
                raise PacoteInvalidoError(f"Caminho fora da raiz permitida: '{alvo}'.")

        itens: List[Dict[str, Any]] = []
        try:
            entradas = list(os.scandir(alvo))
        except OSError as err:
            raise PacoteInvalidoError(f"Não foi possível listar '{alvo}': {err}") from err

        for entry in entradas:
            nome = entry.name
            if not incluir_ocultos and nome.startswith("."):
                continue
            try:
                stat_info = entry.stat(follow_symlinks=False)
                eh_dir = entry.is_dir(follow_symlinks=False)
                tamanho = 0 if eh_dir else int(stat_info.st_size)
                modificado = datetime.fromtimestamp(stat_info.st_mtime, tz=UTC).isoformat()
                caminho_entry = Path(entry.path)
                if self.raiz_confinada is not None and not caminho_dentro_da_raiz(self.raiz_confinada, caminho_entry):
                    continue
                caminho_resolvido = str(caminho_entry.resolve())
            except OSError:
                continue

            ext_ok = eh_dir or any(nome.lower().endswith(ext) for ext in self.extensoes_suportadas)
            itens.append({
                "nome": nome,
                "caminho": caminho_resolvido,
                "eh_diretorio": eh_dir,
                "eh_pacote": (not eh_dir) and ext_ok,
                "tamanho_bytes": tamanho,
                "tamanho_formatado": "<DIR>" if eh_dir else formatar_bytes(tamanho),
                "modificado_em": modificado,
            })

        itens.sort(key=lambda i: (not i["eh_diretorio"], i["nome"].lower()))

        pai: Optional[str] = None
        if alvo.parent != alvo:
            if self.raiz_confinada is None or caminho_dentro_da_raiz(self.raiz_confinada, alvo.parent):
                pai = str(alvo.parent)

        unidades: List[str] = []
        if sys.platform == "win32" and self.raiz_confinada is None:
            import string

            for letra in string.ascii_uppercase:
                raiz_drive = f"{letra}:\\"
                if os.path.exists(raiz_drive):
                    unidades.append(raiz_drive)
        elif self.raiz_confinada is None:
            unidades = ["/"]

        return {
            "caminho_atual": str(alvo),
            "caminho_pai": pai,
            "unidades": unidades,
            "itens": itens,
        }
