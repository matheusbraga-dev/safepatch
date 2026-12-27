"""Modelos de dados imutáveis do domínio SafePatch."""

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple
from safepatch.shared.formatacao import formatar_bytes, formatar_delta

NIVEIS_RISCO_ORDEM: Dict[str, int] = {
    "nenhum": 0,
    "baixo": 1,
    "medio": 2,
    "alto": 3,
    "critico": 4,
}

_ALIASES_NIVEL_RISCO: Dict[str, str] = {
    "nenhum": "nenhum",
    "none": "nenhum",
    "baixo": "baixo",
    "low": "baixo",
    "medio": "medio",
    "médio": "medio",
    "medium": "medio",
    "alto": "alto",
    "high": "alto",
    "critico": "critico",
    "crítico": "critico",
    "critical": "critico",
}


def normalizar_nivel_risco(nivel: Optional[str]) -> Optional[str]:
    """Normaliza níveis de risco em PT-BR e EN para os valores canônicos do domínio."""
    if nivel is None:
        return None
    chave = str(nivel).strip().lower()
    return _ALIASES_NIVEL_RISCO.get(chave)


@dataclass(frozen=True)
class AchadoRisco:
    """Representa um achado específico de risco ou impacto em um arquivo do pacote."""

    caminho: str
    nivel: str
    categoria: str
    titulo: str
    detalhe: str = ""

    def to_dict(self) -> Dict[str, object]:
        """Converte o achado de risco para dicionário serializável."""
        dados: Dict[str, object] = {
            "caminho": self.caminho,
            "nivel": self.nivel,
            "categoria": self.categoria,
            "titulo": self.titulo,
        }
        if self.detalhe:
            dados["detalhe"] = self.detalhe
        return dados


@dataclass(frozen=True)
class DependenciaAlteradaInfo:
    """Representa uma biblioteca aninhada (BOOT-INF/lib, WEB-INF/lib) adicionada, removida ou atualizada."""

    nome_artefato: str
    status: str
    nivel_risco: str
    caminho_base: Optional[str] = None
    caminho_alvo: Optional[str] = None
    versao_base: Optional[str] = None
    versao_alvo: Optional[str] = None
    tipo_bump: Optional[str] = None
    group_id: Optional[str] = None

    def to_dict(self) -> Dict[str, object]:
        """Converte a dependência alterada para dicionário serializável."""
        dados: Dict[str, object] = {
            "nome_artefato": self.nome_artefato,
            "status": self.status,
            "nivel_risco": self.nivel_risco,
        }
        if self.group_id:
            dados["group_id"] = self.group_id
        if self.caminho_base:
            dados["caminho_base"] = self.caminho_base
        if self.caminho_alvo:
            dados["caminho_alvo"] = self.caminho_alvo
        if self.versao_base:
            dados["versao_base"] = self.versao_base
        if self.versao_alvo:
            dados["versao_alvo"] = self.versao_alvo
        if self.tipo_bump:
            dados["tipo_bump"] = self.tipo_bump
        return dados


@dataclass(frozen=True)
class ResumoRiscoPacote:
    """Consolida os achados de risco, dependências alteradas e nível geral do patch."""

    nivel_geral: str = "nenhum"
    analise_profunda_executada: bool = False
    totais_por_nivel: Dict[str, int] = field(default_factory=dict)
    achados: Tuple[AchadoRisco, ...] = ()
    dependencias: Tuple[DependenciaAlteradaInfo, ...] = ()

    def atinge_nivel(self, nivel_minimo: Optional[str]) -> bool:
        """Indica se o risco geral do pacote atinge ou supera o nível mínimo informado."""
        norm = normalizar_nivel_risco(nivel_minimo)
        if not norm or norm == "nenhum":
            return False
        return NIVEIS_RISCO_ORDEM.get(self.nivel_geral, 0) >= NIVEIS_RISCO_ORDEM.get(norm, 99)

    def achados_do_arquivo(self, caminho: str) -> List[AchadoRisco]:
        """Retorna os achados associados a um caminho específico ordenados por severidade."""
        itens = [a for a in self.achados if a.caminho == caminho]
        return sorted(
            itens,
            key=lambda a: NIVEIS_RISCO_ORDEM.get(a.nivel, 0),
            reverse=True,
        )

    def maior_nivel_arquivo(self, caminho: str) -> str:
        """Retorna o maior nível de risco encontrado para um arquivo."""
        itens = self.achados_do_arquivo(caminho)
        if not itens:
            return "nenhum"
        return itens[0].nivel

    def to_dict(self) -> Dict[str, object]:
        """Converte o resumo consolidado de risco para dicionário serializável."""
        return {
            "nivel_geral": self.nivel_geral,
            "analise_profunda_executada": self.analise_profunda_executada,
            "totais_por_nivel": dict(self.totais_por_nivel),
            "total_achados": len(self.achados),
            "achados": [a.to_dict() for a in self.achados],
            "dependencias": [d.to_dict() for d in self.dependencias],
        }


@dataclass(frozen=True)
class CommitGitInfo:
    """Metadados resumidos de um commit Git associado a um arquivo ou trecho."""

    hash_curto: str
    autor: str
    data_iso: str
    mensagem: str
    origem_diff: bool = False
    linhas_no_diff: int = 0
    hash_completo: Optional[str] = None
    url_commit: Optional[str] = None
    mr_id: Optional[str] = None
    mr_titulo: Optional[str] = None
    url_mr: Optional[str] = None

    def to_dict(self) -> Dict[str, object]:
        """Converte o commit para dicionário serializável."""
        dados: Dict[str, object] = {
            "hash": self.hash_curto,
            "autor": self.autor,
            "data": self.data_iso,
            "mensagem": self.mensagem,
        }
        if self.origem_diff:
            dados["origem_diff"] = True
            dados["linhas_no_diff"] = self.linhas_no_diff
        if self.hash_completo:
            dados["hash_completo"] = self.hash_completo
        if self.url_commit:
            dados["url_commit"] = self.url_commit
        if self.mr_id:
            dados["mr_id"] = self.mr_id
        if self.mr_titulo:
            dados["mr_titulo"] = self.mr_titulo
        if self.url_mr:
            dados["url_mr"] = self.url_mr
        return dados


@dataclass(frozen=True)
class LinhaDiffRastreada:
    """Representa uma linha do diff com operação e rastreabilidade histórica Git."""

    indice_linha: int
    operacao: str
    conteudo: str
    numero_linha_base: Optional[int] = None
    numero_linha_alvo: Optional[int] = None
    commit_principal: Optional[CommitGitInfo] = None
    commit_origem_anterior: Optional[CommitGitInfo] = None

    def to_dict(self) -> Dict[str, object]:
        """Converte a linha rastreada para dicionário compacto."""
        dados: Dict[str, object] = {
            "indice_linha": self.indice_linha,
            "operacao": self.operacao,
            "conteudo": self.conteudo,
            "linha_base": self.numero_linha_base,
            "linha_alvo": self.numero_linha_alvo,
        }
        if self.commit_principal is not None:
            dados["commit_hash"] = self.commit_principal.hash_completo or self.commit_principal.hash_curto
        if self.commit_origem_anterior is not None:
            dados["commit_origem_hash"] = (
                self.commit_origem_anterior.hash_completo or self.commit_origem_anterior.hash_curto
            )
        return dados


@dataclass(frozen=True)
class RastreabilidadeArquivo:
    """Consolida o diff rastreado linha a linha de um arquivo correlacionado ao Git."""

    caminho: str
    caminho_repo: Optional[str] = None
    linhas: Tuple[LinhaDiffRastreada, ...] = ()
    commits_detalhes: Dict[str, CommitGitInfo] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, object]:
        """Converte a rastreabilidade do arquivo para dicionário serializável deduplicado."""
        return {
            "arquivo_repo": self.caminho_repo,
            "commits": {chave: commit.to_dict() for chave, commit in self.commits_detalhes.items()},
            "linhas": [linha.to_dict() for linha in self.linhas],
        }


@dataclass(frozen=True)
class ArquivoInfo:
    """Metadados de um arquivo contido dentro de um pacote compactado ou código-fonte."""

    caminho: str
    hash_sha256: str
    tamanho_bytes: int
    caminho_origem: Optional[str] = None

    @property
    def tamanho_formatado(self) -> str:
        return formatar_bytes(self.tamanho_bytes)

    @property
    def eh_fonte_java(self) -> bool:
        """Indica se este arquivo representa um código-fonte Java (.java)."""
        caminho_ref = self.caminho_origem or self.caminho
        return caminho_ref.lower().endswith(".java")


@dataclass(frozen=True)
class ArquivoModificadoInfo:
    """Representa um arquivo presente em ambos os pacotes com conteúdos divergentes (conflito)."""

    caminho: str
    base: ArquivoInfo
    alvo: ArquivoInfo

    @property
    def delta_bytes(self) -> int:
        return self.alvo.tamanho_bytes - self.base.tamanho_bytes

    @property
    def delta_formatado(self) -> str:
        return formatar_delta(self.delta_bytes)

    @property
    def comparando_fonte_com_bytecode(self) -> bool:
        """Indica se a comparação é entre bytecode (.class) e código-fonte (.java)."""
        return self.base.eh_fonte_java != self.alvo.eh_fonte_java


@dataclass
class RelatorioComparacao:
    """Relatório estruturado consolidando as diferenças entre o pacote base e o pacote alvo."""

    pacote_base: str
    pacote_alvo: str
    adicionados: List[ArquivoInfo] = field(default_factory=list)
    removidos: List[ArquivoInfo] = field(default_factory=list)
    inalterados: List[ArquivoInfo] = field(default_factory=list)
    modificados: List[ArquivoModificadoInfo] = field(default_factory=list)
    ignorados: List[str] = field(default_factory=list)
    diffs_precomputados: Dict[str, List[str]] = field(default_factory=dict)
    commits_por_arquivo: Dict[str, List[CommitGitInfo]] = field(default_factory=dict)
    rastreabilidade_por_arquivo: Dict[str, RastreabilidadeArquivo] = field(default_factory=dict)
    risco: Optional[ResumoRiscoPacote] = None

    @property
    def tem_conflitos(self) -> bool:
        """Indica se foram encontrados arquivos modificados entre os pacotes."""
        return len(self.modificados) > 0

    @property
    def total_modificados(self) -> int:
        return len(self.modificados)

    @property
    def total_adicionados(self) -> int:
        return len(self.adicionados)

    @property
    def total_removidos(self) -> int:
        return len(self.removidos)

    @property
    def total_inalterados(self) -> int:
        return len(self.inalterados)

    @property
    def total_ignorados(self) -> int:
        return len(self.ignorados)
