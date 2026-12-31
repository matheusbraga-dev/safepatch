"""SafePatch: Ferramenta de auditoria e comparação de pacotes compactados (.jar, .war, .zip)."""

__version__ = "1.10.0"

from safepatch.application.casos_de_uso import (
    CompararPacotesCasoDeUso,
    ExportarRelatorioCasoDeUso,
    GerenciarPerfisSSHCasoDeUso,
    RastrearCommitsCasoDeUso,
)
from safepatch.application.dtos import (
    ParametrosComparacao,
    ParametrosPerfilSSH,
    ParametrosPublicacaoSSH,
)
from safepatch.domain.excecoes import (
    ArquivoNaoEncontradoError,
    DescompilacaoError,
    DescompilacaoTimeoutError,
    ExportacaoError,
    ConexaoSSHError,
    AutenticacaoSSHError,
    TransferenciaRemotaError,
    FormatoNaoSuportadoError,
    LimiteTamanhoExcedidoError,
    PacoteCorrompidoError,
    PacoteInvalidoError,
    SafePatchError,
)
from safepatch.domain.modelos import (
    AchadoRisco,
    ArquivoInfo,
    ArquivoModificadoInfo,
    CommitGitInfo,
    ContratoJava,
    DependenciaAlteradaInfo,
    LinhaDiffRastreada,
    MembroJavaInfo,
    NivelRisco,
    PerfilSSH,
    RastreabilidadeArquivo,
    RelatorioComparacao,
    ResumoBytecodeJava,
    ResumoRiscoPacote,
    StatusArquivo,
)
from safepatch.domain.protocolos import (
    ProtocoloAnalisadorRisco,
    ProtocoloAuditoria,
    ProtocoloCacheDescompilacao,
    ProtocoloDescompilador,
    ProtocoloLeitorBytecodeJava,
    ProtocoloRastreadorGit,
    ProtocoloRenderizadorRelatorio,
    ProtocoloRepositorioPerfisSSH,
    ProtocoloResolvedorRemoto,
)
from safepatch.infrastructure.auditoria.gravador_auditoria import (
    CAMINHO_PADRAO_AUDITORIA,
    GravadorAuditoriaJSONL,
)
from safepatch.infrastructure.comparacao.comparador_conjuntos import (
    ComparadorPacotesConjuntos,
)
from safepatch.infrastructure.descompilador.executor_cfr import DescompiladorCFR
from safepatch.infrastructure.diff.motor_diff import MotorDiff
from safepatch.infrastructure.exportadores.exportador_html import ExportadorHTML
from safepatch.infrastructure.exportadores.exportador_json import ExportadorJSON
from safepatch.infrastructure.exportadores.exportador_markdown import ExportadorMarkdown
from safepatch.infrastructure.git.rastreador_git import RastreadorGit
from safepatch.infrastructure.risco.analisador_risco import AnalisadorRiscoPacote
from safepatch.infrastructure.leitores.leitor_diretorio import LeitorDiretorio
from safepatch.infrastructure.leitores.leitor_fonte import LeitorFonteJava
from safepatch.infrastructure.leitores.leitor_universal import LeitorPacoteUniversal
from safepatch.infrastructure.leitores.leitor_zip import LeitorPacoteZip
from safepatch.infrastructure.remoto.transporte import ItemRemotoInfo
from safepatch.infrastructure.remoto.resolvedor_ssh import ResolvedorCaminhoRemoto
from safepatch.infrastructure.remoto.uri_ssh import (
    InfoDestinoSSH,
    eh_destino_ssh,
    parsear_destino_ssh,
)
from safepatch.shared.formatacao import formatar_bytes, formatar_delta

__all__ = [
    "__version__",
    "AchadoRisco",
    "ArquivoInfo",
    "ArquivoModificadoInfo",
    "CommitGitInfo",
    "ContratoJava",
    "DependenciaAlteradaInfo",
    "LinhaDiffRastreada",
    "MembroJavaInfo",
    "NivelRisco",
    "PerfilSSH",
    "RastreabilidadeArquivo",
    "RelatorioComparacao",
    "ResumoBytecodeJava",
    "ResumoRiscoPacote",
    "StatusArquivo",
    "ParametrosComparacao",
    "ParametrosPerfilSSH",
    "ParametrosPublicacaoSSH",
    "CompararPacotesCasoDeUso",
    "ExportarRelatorioCasoDeUso",
    "GerenciarPerfisSSHCasoDeUso",
    "RastrearCommitsCasoDeUso",
    "LeitorPacoteZip",
    "LeitorDiretorio",
    "LeitorFonteJava",
    "LeitorPacoteUniversal",
    "ComparadorPacotesConjuntos",
    "DescompiladorCFR",
    "MotorDiff",
    "AnalisadorRiscoPacote",
    "ExportadorJSON",
    "ExportadorMarkdown",
    "ExportadorHTML",
    "InfoDestinoSSH",
    "ItemRemotoInfo",
    "eh_destino_ssh",
    "parsear_destino_ssh",
    "ResolvedorCaminhoRemoto",
    "ProtocoloAnalisadorRisco",
    "ProtocoloAuditoria",
    "ProtocoloCacheDescompilacao",
    "ProtocoloDescompilador",
    "ProtocoloLeitorBytecodeJava",
    "ProtocoloRastreadorGit",
    "ProtocoloRenderizadorRelatorio",
    "ProtocoloRepositorioPerfisSSH",
    "ProtocoloResolvedorRemoto",
    "RastreadorGit",
    "GravadorAuditoriaJSONL",
    "CAMINHO_PADRAO_AUDITORIA",
    "SafePatchError",
    "PacoteInvalidoError",
    "ArquivoNaoEncontradoError",
    "FormatoNaoSuportadoError",
    "LimiteTamanhoExcedidoError",
    "PacoteCorrompidoError",
    "DescompilacaoError",
    "DescompilacaoTimeoutError",
    "ExportacaoError",
    "ConexaoSSHError",
    "AutenticacaoSSHError",
    "TransferenciaRemotaError",
    "formatar_bytes",
    "formatar_delta",
]
