"""Exportador de relatório de comparação em formato JSON estruturado."""

import json
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Optional, Union

from safepatch.domain.modelos import RelatorioComparacao
from safepatch.domain.protocolos import ProtocoloDiferenciador, ProtocoloExportador
from safepatch.infrastructure.diff.motor_diff import (
    MotorDiff,
    chamar_diferenciador_diff_adicionado,
    chamar_diferenciador_diff_modificado,
    chamar_diferenciador_diff_removido,
)
from safepatch.infrastructure.sistema_arquivos.escritor_atomico import escrever_arquivo_atomico
from safepatch.shared.sanitizacao import mascarar_uri_ssh

CaminhoPath = Union[str, Path]


class ExportadorJSON(ProtocoloExportador):
    """Exporta o relatório em formato JSON estruturado para integrações e APIs."""

    def __init__(self, diferenciador: Optional[ProtocoloDiferenciador] = None):
        self.diferenciador = diferenciador

    def para_dict(
        self,
        relatorio: RelatorioComparacao,
        incluir_diff: bool = False,
        caminho_base: Optional[CaminhoPath] = None,
        caminho_alvo: Optional[CaminhoPath] = None,
        incluir_rastreabilidade_linhas: bool = True,
    ) -> Dict[str, Any]:
        """Converte o relatório em um dicionário serializável."""
        diff_motor = self.diferenciador or (MotorDiff() if incluir_diff else None)

        resultado: Dict[str, Any] = {
            "metadados": {
                "pacote_base": mascarar_uri_ssh(relatorio.pacote_base),
                "pacote_alvo": mascarar_uri_ssh(relatorio.pacote_alvo),
                "gerado_em": datetime.now().isoformat(),
            },
            "totais": {
                "adicionados": relatorio.total_adicionados,
                "removidos": relatorio.total_removidos,
                "modificados": relatorio.total_modificados,
                "inalterados": relatorio.total_inalterados,
                "ignorados": relatorio.total_ignorados,
            },
            "adicionados": [],
            "removidos": [],
            "modificados": [],
            "inalterados": [a.caminho for a in relatorio.inalterados],
            "ignorados": list(relatorio.ignorados),
        }

        for a in relatorio.adicionados:
            item = {
                "caminho": a.caminho,
                "tamanho_bytes": a.tamanho_bytes,
                "tamanho_formatado": a.tamanho_formatado,
                "hash_sha256": a.hash_sha256,
            }
            if incluir_diff and diff_motor and caminho_alvo:
                linhas_pre = relatorio.diffs_precomputados.get(a.caminho)
                item["diff"] = "".join(
                    linhas_pre
                    if linhas_pre is not None
                    else chamar_diferenciador_diff_adicionado(
                        diff_motor,
                        caminho_alvo,
                        a.caminho,
                        caminho_origem=a.caminho_origem,
                    )
                )
            commits_arq = relatorio.commits_por_arquivo.get(a.caminho)
            if commits_arq:
                item["commits"] = [c.to_dict() for c in commits_arq]
            if incluir_rastreabilidade_linhas and a.caminho in relatorio.rastreabilidade_por_arquivo:
                item["rastreabilidade"] = relatorio.rastreabilidade_por_arquivo[a.caminho].to_dict()
            if relatorio.risco is not None:
                achados_arq = relatorio.risco.achados_do_arquivo(a.caminho)
                if achados_arq:
                    item["risco"] = {
                        "nivel": relatorio.risco.maior_nivel_arquivo(a.caminho),
                        "achados": [ach.to_dict() for ach in achados_arq],
                    }
            resultado["adicionados"].append(item)

        for r in relatorio.removidos:
            item = {
                "caminho": r.caminho,
                "tamanho_bytes": r.tamanho_bytes,
                "tamanho_formatado": r.tamanho_formatado,
                "hash_sha256": r.hash_sha256,
            }
            if incluir_diff and diff_motor and caminho_base:
                linhas_pre = relatorio.diffs_precomputados.get(r.caminho)
                item["diff"] = "".join(
                    linhas_pre
                    if linhas_pre is not None
                    else chamar_diferenciador_diff_removido(
                        diff_motor,
                        caminho_base,
                        r.caminho,
                        caminho_origem=r.caminho_origem,
                    )
                )
            commits_arq = relatorio.commits_por_arquivo.get(r.caminho)
            if commits_arq:
                item["commits"] = [c.to_dict() for c in commits_arq]
            if incluir_rastreabilidade_linhas and r.caminho in relatorio.rastreabilidade_por_arquivo:
                item["rastreabilidade"] = relatorio.rastreabilidade_por_arquivo[r.caminho].to_dict()
            if relatorio.risco is not None:
                achados_arq = relatorio.risco.achados_do_arquivo(r.caminho)
                if achados_arq:
                    item["risco"] = {
                        "nivel": relatorio.risco.maior_nivel_arquivo(r.caminho),
                        "achados": [ach.to_dict() for ach in achados_arq],
                    }
            resultado["removidos"].append(item)

        for m in relatorio.modificados:
            item = {
                "caminho": m.caminho,
                "base": {
                    "tamanho_bytes": m.base.tamanho_bytes,
                    "tamanho_formatado": m.base.tamanho_formatado,
                    "hash_sha256": m.base.hash_sha256,
                },
                "alvo": {
                    "tamanho_bytes": m.alvo.tamanho_bytes,
                    "tamanho_formatado": m.alvo.tamanho_formatado,
                    "hash_sha256": m.alvo.hash_sha256,
                },
                "delta_bytes": m.delta_bytes,
                "delta_formatado": m.delta_formatado,
            }
            if incluir_diff and diff_motor and caminho_base and caminho_alvo:
                linhas_diff = relatorio.diffs_precomputados.get(m.caminho)
                if linhas_diff is None:
                    linhas_diff = chamar_diferenciador_diff_modificado(
                        diff_motor,
                        caminho_base,
                        caminho_alvo,
                        m.caminho,
                        caminho_interno_base=m.base.caminho,
                        caminho_interno_alvo=m.alvo.caminho,
                        caminho_origem_base=m.base.caminho_origem,
                        caminho_origem_alvo=m.alvo.caminho_origem,
                    )
                item["diff"] = "".join(linhas_diff)
            commits_arq = relatorio.commits_por_arquivo.get(m.caminho)
            if commits_arq:
                item["commits"] = [c.to_dict() for c in commits_arq]
            if incluir_rastreabilidade_linhas and m.caminho in relatorio.rastreabilidade_por_arquivo:
                item["rastreabilidade"] = relatorio.rastreabilidade_por_arquivo[m.caminho].to_dict()
            if relatorio.risco is not None:
                achados_arq = relatorio.risco.achados_do_arquivo(m.caminho)
                if achados_arq:
                    item["risco"] = {
                        "nivel": relatorio.risco.maior_nivel_arquivo(m.caminho),
                        "achados": [ach.to_dict() for ach in achados_arq],
                    }
            resultado["modificados"].append(item)

        if relatorio.risco is not None:
            resultado["risco"] = relatorio.risco.to_dict()

        return resultado

    def para_json(
        self,
        relatorio: RelatorioComparacao,
        incluir_diff: bool = False,
        caminho_base: Optional[CaminhoPath] = None,
        caminho_alvo: Optional[CaminhoPath] = None,
        indent: Optional[int] = 2,
        incluir_rastreabilidade_linhas: bool = True,
    ) -> str:
        """Serializa o relatório diretamente para uma string JSON formatada."""
        dados = self.para_dict(
            relatorio,
            incluir_diff=incluir_diff,
            caminho_base=caminho_base,
            caminho_alvo=caminho_alvo,
            incluir_rastreabilidade_linhas=incluir_rastreabilidade_linhas,
        )
        return json.dumps(dados, indent=indent, ensure_ascii=False)

    def renderizar_texto(
        self,
        relatorio: RelatorioComparacao,
        incluir_diff: bool = False,
        caminho_base: Optional[CaminhoPath] = None,
        caminho_alvo: Optional[CaminhoPath] = None,
        incluir_rastreabilidade_linhas: bool = False,
    ) -> str:
        """Implementa ProtocoloRenderizadorRelatorio gerando JSON em memória."""
        return self.para_json(
            relatorio,
            incluir_diff=incluir_diff,
            caminho_base=caminho_base,
            caminho_alvo=caminho_alvo,
            incluir_rastreabilidade_linhas=incluir_rastreabilidade_linhas,
        )

    def exportar(
        self,
        relatorio: RelatorioComparacao,
        caminho_arquivo: CaminhoPath,
        incluir_diff: bool = False,
        caminho_base: Optional[CaminhoPath] = None,
        caminho_alvo: Optional[CaminhoPath] = None,
        incluir_rastreabilidade_linhas: bool = True,
    ) -> None:
        """Gera e grava o relatório em arquivo JSON (ou no stdout se caminho_arquivo for '-')."""
        conteudo = self.para_json(
            relatorio,
            incluir_diff=incluir_diff,
            caminho_base=caminho_base,
            caminho_alvo=caminho_alvo,
            incluir_rastreabilidade_linhas=incluir_rastreabilidade_linhas,
        )
        if str(caminho_arquivo).strip() == "-":
            sys.stdout.write(conteudo + "\n")
            sys.stdout.flush()
        else:
            escrever_arquivo_atomico(caminho_arquivo, conteudo)
