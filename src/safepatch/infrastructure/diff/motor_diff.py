"""Motor de geração de diff unificado no estilo Git para pacotes compactados."""

import difflib
import zipfile
from pathlib import Path
from typing import List, Optional, Sequence, Tuple, Union

from safepatch.config.configuracoes import CONFIGURACOES_PADRAO, ConfiguracoesSafePatch
from safepatch.domain.excecoes import LimiteTamanhoExcedidoError
from safepatch.domain.protocolos import ProtocoloDescompilador, ProtocoloDiferenciador
from safepatch.infrastructure.descompilador.executor_cfr import DescompiladorCFR
from safepatch.infrastructure.sistema_arquivos.seguranca_caminhos import (
    caminho_dentro_da_raiz,
    ler_entrada_zip_segura,
)
from safepatch.shared.normalizador_java import (
    candidatos_caminho_interno,
    extrair_declaracao_pacote,
    normalizar_linhas_para_diff_java,
    remover_cabecalho_cfr,
    remover_prefixo_container_java,
)

CaminhoPath = Union[str, Path]


class MotorDiff(ProtocoloDiferenciador):
    """Gera diffs unificados no estilo Git para arquivos em pacotes compactados e códigos-fonte."""

    def __init__(
        self,
        descompilador: Optional[ProtocoloDescompilador] = None,
        configuracoes: ConfiguracoesSafePatch = CONFIGURACOES_PADRAO,
    ):
        self.configuracoes = configuracoes
        self.descompilador = descompilador or DescompiladorCFR(configuracoes=configuracoes)

    def _localizar_arquivo_em_diretorio(
        self, caminho_dir: Path, caminho_interno: str
    ) -> Optional[Path]:
        """Localiza o arquivo correspondente em um diretório ou workspace (mapeando .class -> .java e resources)."""
        # Rejeita caminhos absolutos ou com escape via '..' fora da raiz
        if Path(caminho_interno).is_absolute():
            return None

        # 1. Caminho direto (com e sem prefixo de container)
        for candidato_rel in (caminho_interno, remover_prefixo_container_java(caminho_interno)):
            candidato = caminho_dir / candidato_rel
            if caminho_dentro_da_raiz(caminho_dir, candidato) and candidato.is_file():
                return candidato

        caminho_sem_prefixo = remover_prefixo_container_java(caminho_interno)
        if Path(caminho_sem_prefixo).is_absolute() or ".." in Path(caminho_sem_prefixo).parts:
            return None

        # 2. Se for .class, procura a versão correspondente em .java
        if caminho_sem_prefixo.endswith(".class"):
            caminho_java = caminho_sem_prefixo[:-6] + ".java"
            nome_java = Path(caminho_java).name
            # 2.1 Direto na pasta e estruturas padrão Maven/Gradle
            for base_rel in ("", "src/main/java", "src/test/java", "main/java", "test/java"):
                candidato_java = (caminho_dir / base_rel / caminho_java) if base_rel else (caminho_dir / caminho_java)
                if caminho_dentro_da_raiz(caminho_dir, candidato_java) and candidato_java.is_file():
                    return candidato_java

            # 2.2 Busca direta pelo nome do arquivo quando caminho_dir já aponta para um subpacote (ex: .../content/api)
            candidato_direto_nome = caminho_dir / nome_java
            if caminho_dentro_da_raiz(caminho_dir, candidato_direto_nome) and candidato_direto_nome.is_file():
                pacote_esperado = caminho_java[: -len(nome_java)].strip("/").replace("/", ".")
                pacote_real = extrair_declaracao_pacote(
                    candidato_direto_nome.read_text(encoding="utf-8-sig", errors="replace")
                )
                if not pacote_esperado or pacote_real == pacote_esperado:
                    return candidato_direto_nome

            # 2.3 Busca recursiva por sufixo ou pacote (ex: workspace raiz multi-módulo ou .../src)
            for encontrado in caminho_dir.rglob(nome_java):
                if not encontrado.is_file() or not caminho_dentro_da_raiz(caminho_dir, encontrado):
                    continue
                if encontrado.as_posix().endswith(caminho_java):
                    return encontrado

            # 2.4 Fallback para .class em diretórios como target/ ou target/classes
            nome_class = Path(caminho_sem_prefixo).name
            candidato_classes = caminho_dir / "classes" / caminho_sem_prefixo
            if caminho_dentro_da_raiz(caminho_dir, candidato_classes) and candidato_classes.is_file():
                return candidato_classes
            for encontrado in caminho_dir.rglob(nome_class):
                if (
                    encontrado.is_file()
                    and caminho_dentro_da_raiz(caminho_dir, encontrado)
                    and encontrado.as_posix().endswith(caminho_sem_prefixo)
                ):
                    return encontrado

        # 3. Se for recurso, procura sob src/main/resources
        for base_rel in ("src/main/resources", "main/resources"):
            candidato_res = caminho_dir / base_rel / caminho_sem_prefixo
            if caminho_dentro_da_raiz(caminho_dir, candidato_res) and candidato_res.is_file():
                return candidato_res

        return None

    def _extrair_texto_arquivo(
        self, caminho_pacote: CaminhoPath, caminho_interno: str
    ) -> Optional[List[str]]:
        """Lê arquivo do pacote e verifica se é texto legível (UTF-8 ou Latin-1)."""
        caminho_pacote_path = Path(caminho_pacote).resolve()

        try:
            if caminho_pacote_path.is_dir():
                arquivo_alvo = self._localizar_arquivo_em_diretorio(caminho_pacote_path, caminho_interno)
                if not arquivo_alvo or not arquivo_alvo.is_file():
                    return None
                tamanho = arquivo_alvo.stat().st_size
                if tamanho > self.configuracoes.tamanho_maximo_descompactado:
                    raise LimiteTamanhoExcedidoError(
                        caminho_interno,
                        tamanho,
                        self.configuracoes.tamanho_maximo_descompactado,
                    )
                raw_bytes = arquivo_alvo.read_bytes()
            else:
                with zipfile.ZipFile(caminho_pacote_path, "r") as zf:
                    raw_bytes = ler_entrada_zip_segura(
                        zf,
                        candidatos_caminho_interno(caminho_interno),
                        caminho_interno,
                        self.configuracoes.tamanho_maximo_descompactado,
                        self.configuracoes.tamanho_bloco,
                    )
                    if raw_bytes is None:
                        return None

            # Se contiver bytes nulos, consideramos arquivo binário
            if b"\x00" in raw_bytes:
                return None

            for encoding in ["utf-8-sig", "utf-8", "latin-1"]:
                try:
                    texto = raw_bytes.decode(encoding).lstrip("\ufeff")
                    return [linha + "\n" for linha in texto.splitlines()]
                except UnicodeDecodeError:
                    continue
        except LimiteTamanhoExcedidoError:
            raise
        except Exception:
            return None

        return None

    def obter_linhas(
        self, caminho_pacote: CaminhoPath, caminho_interno: str
    ) -> Optional[List[str]]:
        """Obtém as linhas de texto legível de um arquivo do pacote (com descompilação ou leitura direta de .java)."""
        caminho_pacote_path = Path(caminho_pacote).resolve()

        # 1. Se o próprio caminho_pacote for um único arquivo .java
        if caminho_pacote_path.is_file() and caminho_pacote_path.name.endswith(".java"):
            tamanho = caminho_pacote_path.stat().st_size
            if tamanho > self.configuracoes.tamanho_maximo_descompactado:
                raise LimiteTamanhoExcedidoError(
                    caminho_interno,
                    tamanho,
                    self.configuracoes.tamanho_maximo_descompactado,
                )
            try:
                texto = caminho_pacote_path.read_text(encoding="utf-8-sig", errors="replace").lstrip("\ufeff")
                return [linha + "\n" for linha in texto.splitlines()]
            except Exception:
                return None

        # 2. Se for um diretório de arquivos/workspace
        if caminho_pacote_path.is_dir():
            arquivo_disco = self._localizar_arquivo_em_diretorio(caminho_pacote_path, caminho_interno)
            if arquivo_disco and arquivo_disco.is_file():
                if arquivo_disco.name.endswith(".class"):
                    if arquivo_disco == caminho_pacote_path / caminho_interno:
                        linhas = self.descompilador.descompilar(caminho_pacote_path, caminho_interno)
                    else:
                        linhas = self.descompilador.descompilar(arquivo_disco.parent, arquivo_disco.name)
                    return remover_cabecalho_cfr(linhas) if linhas else None
                tamanho = arquivo_disco.stat().st_size
                if tamanho > self.configuracoes.tamanho_maximo_descompactado:
                    raise LimiteTamanhoExcedidoError(
                        caminho_interno,
                        tamanho,
                        self.configuracoes.tamanho_maximo_descompactado,
                    )
                try:
                    texto = arquivo_disco.read_text(encoding="utf-8-sig", errors="replace").lstrip("\ufeff")
                    return [linha + "\n" for linha in texto.splitlines()]
                except Exception:
                    return None

        # 3. Se for arquivo .class dentro de um pacote compactado (.jar/.zip)
        if caminho_interno.endswith(".class"):
            linhas = self.descompilador.descompilar(caminho_pacote, caminho_interno)
            return remover_cabecalho_cfr(linhas) if linhas else None

        return self._extrair_texto_arquivo(caminho_pacote, caminho_interno)

    def pre_aquecer_descompilacao(
        self, caminho_pacote: CaminhoPath, caminhos_internos: Sequence[str]
    ) -> None:
        """Pré-aquece em lote a descompilação de arquivos .class quando suportado pelo descompilador."""
        lote_fn = getattr(self.descompilador, "descompilar_lote", None)
        if not callable(lote_fn):
            return
        alvos = [c for c in caminhos_internos if c.endswith(".class")]
        if alvos:
            lote_fn(caminho_pacote, alvos)

    def _obter_aviso_java_se_necessario(self, caminho_interno: str) -> List[str]:
        """Retorna uma mensagem informativa se o arquivo for .class e o Java JRE não estiver disponível."""
        if caminho_interno.endswith(".class") and getattr(self.descompilador, "java_cmd", None) is None:
            return [
                "# [AVISO] Java (JRE) não encontrado no PATH. Instale Java 8+ para descompilar arquivos .class.\n"
            ]
        return []

    def _descrever_origem(
        self, caminho_pacote: CaminhoPath, caminho_interno: str, prefixo: str
    ) -> Tuple[bool, str]:
        """Retorna (eh_fonte_java, label_git) para um dos lados do diff."""
        caminho_path = Path(caminho_pacote).resolve()
        if caminho_path.is_file() and caminho_path.name.endswith(".java"):
            return True, f"{prefixo}/{caminho_path.name}"

        if caminho_path.is_dir():
            arquivo_disco = self._localizar_arquivo_em_diretorio(caminho_path, caminho_interno)
            if arquivo_disco and arquivo_disco.name.endswith(".java"):
                try:
                    rel = arquivo_disco.relative_to(caminho_path).as_posix()
                    return True, f"{prefixo}/{rel}"
                except ValueError:
                    return True, f"{prefixo}/{arquivo_disco.name}"
            return False, f"{prefixo}/{caminho_interno}"

        if caminho_interno.endswith(".class"):
            return False, f"{prefixo}/{caminho_interno} (descompilado)"

        return False, f"{prefixo}/{caminho_interno}"

    def diff_modificado(
        self, caminho_base: CaminhoPath, caminho_alvo: CaminhoPath, caminho_interno: str
    ) -> List[str]:
        """Gera diff unificado no estilo Git de um arquivo modificado."""
        linhas_base = self.obter_linhas(caminho_base, caminho_interno)
        linhas_alvo = self.obter_linhas(caminho_alvo, caminho_interno)

        cabecalho = [f"diff --git a/{caminho_interno} b/{caminho_interno}\n"]

        if linhas_base is None or linhas_alvo is None:
            aviso = self._obter_aviso_java_se_necessario(caminho_interno)
            return cabecalho + aviso + [f"Binary files a/{caminho_interno} and b/{caminho_interno} differ\n"]

        eh_java_base, label_a = self._descrever_origem(caminho_base, caminho_interno, "a")
        eh_java_alvo, label_b = self._descrever_origem(caminho_alvo, caminho_interno, "b")

        # Em comparação .jar vs .jar, evita marcar 'b/' com (descompilado) se ambos forem pacotes
        if not eh_java_base and not eh_java_alvo:
            label_b = f"b/{caminho_interno}"

        if (eh_java_base != eh_java_alvo) and caminho_interno.endswith(".class"):
            linhas_base = normalizar_linhas_para_diff_java(linhas_base)
            linhas_alvo = normalizar_linhas_para_diff_java(linhas_alvo)

        diff = list(
            difflib.unified_diff(
                linhas_base,
                linhas_alvo,
                fromfile=label_a,
                tofile=label_b,
            )
        )

        if not diff:
            return cabecalho + [
                "# Conteúdo lógico idêntico ou apenas atributos de compilação alterados\n"
            ]

        return cabecalho + diff

    def diff_adicionado(
        self, caminho_alvo: CaminhoPath, caminho_interno: str
    ) -> List[str]:
        """Gera diff no estilo Git de um arquivo adicionado."""
        linhas_alvo = self.obter_linhas(caminho_alvo, caminho_interno)
        cabecalho = [
            f"diff --git a/{caminho_interno} b/{caminho_interno}\n",
            "new file mode 100644\n",
        ]

        if linhas_alvo is None:
            aviso = self._obter_aviso_java_se_necessario(caminho_interno)
            return cabecalho + aviso + [f"Binary file b/{caminho_interno} added\n"]

        diff = list(
            difflib.unified_diff(
                [],
                linhas_alvo,
                fromfile="/dev/null",
                tofile=f"b/{caminho_interno}",
            )
        )
        return cabecalho + diff

    def diff_removido(
        self, caminho_base: CaminhoPath, caminho_interno: str
    ) -> List[str]:
        """Gera diff no estilo Git de um arquivo removido."""
        linhas_base = self.obter_linhas(caminho_base, caminho_interno)
        cabecalho = [
            f"diff --git a/{caminho_interno} b/{caminho_interno}\n",
            "deleted file mode 100644\n",
        ]

        if linhas_base is None:
            aviso = self._obter_aviso_java_se_necessario(caminho_interno)
            return cabecalho + aviso + [f"Binary file a/{caminho_interno} deleted\n"]

        diff = list(
            difflib.unified_diff(
                linhas_base,
                [],
                fromfile=f"a/{caminho_interno}",
                tofile="/dev/null",
            )
        )
        return cabecalho + diff
