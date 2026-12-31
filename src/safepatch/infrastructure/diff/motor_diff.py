"""Motor de geração de diff unificado no estilo Git para pacotes compactados."""

import difflib
import inspect
import zipfile
from pathlib import Path
from typing import Any, List, Optional, Sequence, Tuple, Union

from safepatch.config.configuracoes import CONFIGURACOES_PADRAO, ConfiguracoesSafePatch
from safepatch.domain.excecoes import LimiteTamanhoExcedidoError
from safepatch.domain.protocolos import ProtocoloDescompilador, ProtocoloDiferenciador
from safepatch.infrastructure.descompilador.executor_cfr import DescompiladorCFR
from safepatch.infrastructure.sistema_arquivos.seguranca_caminhos import (
    caminho_dentro_da_raiz,
    ler_arquivo_local_limitado,
    ler_entrada_zip_segura,
    validar_caminho_interno_zip,
)
from safepatch.shared.normalizador_java import (
    candidatos_caminho_interno,
    extrair_declaracao_pacote,
    normalizar_linhas_para_diff_java,
    remover_cabecalho_cfr,
    remover_prefixo_container_java,
)

CaminhoPath = Union[str, Path]


def _filtrar_kwargs_assinatura(fn: Any, kwargs: dict) -> dict:
    """Filtra kwargs opcionais conforme assinatura do diferenciador para preservar mocks antigos."""
    if not kwargs:
        return {}
    try:
        params = inspect.signature(fn).parameters
    except (TypeError, ValueError):
        return {}
    return {k: v for k, v in kwargs.items() if v is not None and k in params}


def chamar_diferenciador_obter_linhas(
    diferenciador: Any,
    caminho_pacote: CaminhoPath,
    caminho_interno: str,
    caminho_origem: Optional[str] = None,
) -> Optional[List[str]]:
    """Chama obter_linhas repassando caminho_origem somente quando suportado."""
    fn = diferenciador.obter_linhas
    extra = _filtrar_kwargs_assinatura(fn, {"caminho_origem": caminho_origem})
    return fn(caminho_pacote, caminho_interno, **extra)


def chamar_diferenciador_diff_modificado(
    diferenciador: Any,
    caminho_base: CaminhoPath,
    caminho_alvo: CaminhoPath,
    caminho_interno: str,
    caminho_interno_base: Optional[str] = None,
    caminho_interno_alvo: Optional[str] = None,
    caminho_origem_base: Optional[str] = None,
    caminho_origem_alvo: Optional[str] = None,
) -> List[str]:
    """Chama diff_modificado repassando caminhos/origens extras somente quando suportados."""
    fn = diferenciador.diff_modificado
    extra = _filtrar_kwargs_assinatura(
        fn,
        {
            "caminho_interno_base": caminho_interno_base,
            "caminho_interno_alvo": caminho_interno_alvo,
            "caminho_origem_base": caminho_origem_base,
            "caminho_origem_alvo": caminho_origem_alvo,
        },
    )
    return fn(caminho_base, caminho_alvo, caminho_interno, **extra)


def chamar_diferenciador_diff_adicionado(
    diferenciador: Any,
    caminho_alvo: CaminhoPath,
    caminho_interno: str,
    caminho_interno_alvo: Optional[str] = None,
    caminho_origem: Optional[str] = None,
) -> List[str]:
    """Chama diff_adicionado repassando caminho_origem/interno_alvo somente quando suportados."""
    fn = diferenciador.diff_adicionado
    extra = _filtrar_kwargs_assinatura(
        fn,
        {"caminho_interno_alvo": caminho_interno_alvo, "caminho_origem": caminho_origem},
    )
    return fn(caminho_alvo, caminho_interno, **extra)


def chamar_diferenciador_diff_removido(
    diferenciador: Any,
    caminho_base: CaminhoPath,
    caminho_interno: str,
    caminho_interno_base: Optional[str] = None,
    caminho_origem: Optional[str] = None,
) -> List[str]:
    """Chama diff_removido repassando caminho_origem/interno_base somente quando suportados."""
    fn = diferenciador.diff_removido
    extra = _filtrar_kwargs_assinatura(
        fn,
        {"caminho_interno_base": caminho_interno_base, "caminho_origem": caminho_origem},
    )
    return fn(caminho_base, caminho_interno, **extra)


class MotorDiff(ProtocoloDiferenciador):
    """Gera diffs unificados no estilo Git para arquivos em pacotes compactados e códigos-fonte."""

    def __init__(
        self,
        descompilador: Optional[ProtocoloDescompilador] = None,
        configuracoes: ConfiguracoesSafePatch = CONFIGURACOES_PADRAO,
    ):
        self.configuracoes = configuracoes
        self.descompilador = descompilador or DescompiladorCFR(configuracoes=configuracoes)

    def _candidato_seguro_em_diretorio(self, caminho_dir: Path, rel: str) -> Optional[Path]:
        if not validar_caminho_interno_zip(rel):
            return None
        candidato = caminho_dir / rel.replace("\\", "/")
        try:
            if not caminho_dentro_da_raiz(caminho_dir, candidato) or candidato.is_symlink() or not candidato.is_file():
                return None
            return candidato
        except OSError:
            return None

    def _localizar_arquivo_em_diretorio(
        self,
        caminho_dir: Path,
        caminho_interno: str,
        caminho_origem: Optional[str] = None,
    ) -> Optional[Path]:
        """Localiza o arquivo correspondente em um diretório ou workspace (mapeando .class -> .java e resources)."""
        # 0. Prioriza caminho_origem confiável (ex.: mapeado por LeitorFonteJava) após validação estrita
        if caminho_origem:
            por_origem = self._candidato_seguro_em_diretorio(caminho_dir, caminho_origem)
            if por_origem is not None:
                return por_origem

        # Rejeita caminhos absolutos, drive-relative ou traversal
        if not validar_caminho_interno_zip(caminho_interno):
            return None

        # 1. Caminho direto (com e sem prefixo de container)
        for candidato_rel in (caminho_interno, remover_prefixo_container_java(caminho_interno)):
            cand_ok = self._candidato_seguro_em_diretorio(caminho_dir, candidato_rel)
            if cand_ok is not None:
                return cand_ok

        caminho_sem_prefixo = remover_prefixo_container_java(caminho_interno)
        if not validar_caminho_interno_zip(caminho_sem_prefixo):
            return None

        # 2. Se for .class, procura a versão correspondente em .java
        if caminho_sem_prefixo.endswith(".class"):
            caminho_java = caminho_sem_prefixo[:-6] + ".java"
            nome_java = Path(caminho_java).name
            pacote_esperado = (
                caminho_java[: -len(nome_java)].strip("/").replace("/", ".")
                if "/" in caminho_java
                else ""
            )

            # 2.1 Direto na pasta e estruturas padrão Maven/Gradle
            for base_rel in ("", "src/main/java", "src/test/java", "main/java", "test/java"):
                rel_java = f"{base_rel}/{caminho_java}" if base_rel else caminho_java
                cand_java = self._candidato_seguro_em_diretorio(caminho_dir, rel_java)
                if cand_java is not None:
                    return cand_java

            # 2.2 Busca direta pelo nome do arquivo quando caminho_dir já aponta para um subpacote (ex: .../content/api)
            cand_direto_nome = self._candidato_seguro_em_diretorio(caminho_dir, nome_java)
            if cand_direto_nome is not None:
                try:
                    tam_direto = cand_direto_nome.stat().st_size
                except OSError:
                    tam_direto = self.configuracoes.tamanho_maximo_descompactado + 1
                if tam_direto <= self.configuracoes.tamanho_maximo_descompactado:
                    pacote_real = extrair_declaracao_pacote(
                        cand_direto_nome.read_text(encoding="utf-8-sig", errors="replace")
                    )
                    if not pacote_esperado or pacote_real == pacote_esperado:
                        return cand_direto_nome

            # 2.3 Busca recursiva por sufixo ou declaração de pacote (ex: workspace multi-módulo ou subpasta customizada)
            fallback_por_pacote: Optional[Path] = None
            for encontrado in sorted(caminho_dir.rglob(nome_java)):
                if encontrado.is_symlink() or not encontrado.is_file() or not caminho_dentro_da_raiz(caminho_dir, encontrado):
                    continue
                if encontrado.as_posix().endswith(caminho_java):
                    return encontrado
                if pacote_esperado and fallback_por_pacote is None:
                    try:
                        if encontrado.stat().st_size <= self.configuracoes.tamanho_maximo_descompactado:
                            pacote_real = extrair_declaracao_pacote(
                                encontrado.read_text(encoding="utf-8-sig", errors="replace")
                            )
                            if pacote_real == pacote_esperado:
                                fallback_por_pacote = encontrado
                    except OSError:
                        pass
            if fallback_por_pacote is not None:
                return fallback_por_pacote

            # 2.4 Fallback para .class em diretórios como target/ ou target/classes
            nome_class = Path(caminho_sem_prefixo).name
            cand_classes = self._candidato_seguro_em_diretorio(caminho_dir, f"classes/{caminho_sem_prefixo}")
            if cand_classes is not None:
                return cand_classes
            for encontrado in sorted(caminho_dir.rglob(nome_class)):
                if (
                    not encontrado.is_symlink()
                    and encontrado.is_file()
                    and caminho_dentro_da_raiz(caminho_dir, encontrado)
                    and encontrado.as_posix().endswith(caminho_sem_prefixo)
                ):
                    return encontrado

        # 3. Se for recurso, procura sob src/main/resources
        for base_rel in ("src/main/resources", "main/resources"):
            cand_res = self._candidato_seguro_em_diretorio(caminho_dir, f"{base_rel}/{caminho_sem_prefixo}")
            if cand_res is not None:
                return cand_res

        return None

    def _extrair_texto_arquivo(
        self,
        caminho_pacote: CaminhoPath,
        caminho_interno: str,
        caminho_origem: Optional[str] = None,
    ) -> Optional[List[str]]:
        """Lê arquivo do pacote e verifica se é texto legível (UTF-8 ou Latin-1)."""
        caminho_pacote_path = Path(caminho_pacote).resolve()

        try:
            if caminho_pacote_path.is_dir():
                arquivo_alvo = self._localizar_arquivo_em_diretorio(
                    caminho_pacote_path, caminho_interno, caminho_origem=caminho_origem
                )
                if not arquivo_alvo or arquivo_alvo.is_symlink() or not arquivo_alvo.is_file():
                    return None
                lido_local = ler_arquivo_local_limitado(
                    arquivo_alvo,
                    self.configuracoes.tamanho_maximo_descompactado,
                    self.configuracoes.tamanho_bloco,
                    caminho_logico=caminho_interno,
                )
                if lido_local is None:
                    return None
                raw_bytes = lido_local
            else:
                with zipfile.ZipFile(caminho_pacote_path, "r") as zf:
                    lido_zip = ler_entrada_zip_segura(
                        zf,
                        candidatos_caminho_interno(caminho_interno),
                        caminho_interno,
                        self.configuracoes.tamanho_maximo_descompactado,
                        self.configuracoes.tamanho_bloco,
                    )
                    if lido_zip is None:
                        return None
                    raw_bytes = lido_zip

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
        self,
        caminho_pacote: CaminhoPath,
        caminho_interno: str,
        caminho_origem: Optional[str] = None,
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
            arquivo_disco = self._localizar_arquivo_em_diretorio(
                caminho_pacote_path, caminho_interno, caminho_origem=caminho_origem
            )
            if arquivo_disco and not arquivo_disco.is_symlink() and arquivo_disco.is_file():
                if arquivo_disco.name.endswith(".class"):
                    try:
                        rel_disco = arquivo_disco.resolve().relative_to(caminho_pacote_path).as_posix()
                    except ValueError:
                        rel_disco = None
                    if rel_disco:
                        linhas = self.descompilador.descompilar(caminho_pacote_path, rel_disco)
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
                if arquivo_disco.name.endswith(".java"):
                    try:
                        texto = arquivo_disco.read_text(encoding="utf-8-sig", errors="replace").lstrip("\ufeff")
                        return [linha + "\n" for linha in texto.splitlines()]
                    except Exception:
                        return None
                return self._extrair_texto_arquivo(
                    caminho_pacote_path, caminho_interno, caminho_origem=caminho_origem
                )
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
        self,
        caminho_pacote: CaminhoPath,
        caminho_interno: str,
        prefixo: str,
        caminho_origem: Optional[str] = None,
    ) -> Tuple[bool, str]:
        """Retorna (eh_fonte_java, label_git) para um dos lados do diff."""
        caminho_path = Path(caminho_pacote).resolve()
        if caminho_path.is_file() and caminho_path.name.endswith(".java"):
            return True, f"{prefixo}/{caminho_path.name}"

        if caminho_path.is_dir():
            arquivo_disco = self._localizar_arquivo_em_diretorio(
                caminho_path, caminho_interno, caminho_origem=caminho_origem
            )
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
        self,
        caminho_base: CaminhoPath,
        caminho_alvo: CaminhoPath,
        caminho_interno: str,
        caminho_interno_base: Optional[str] = None,
        caminho_interno_alvo: Optional[str] = None,
        caminho_origem_base: Optional[str] = None,
        caminho_origem_alvo: Optional[str] = None,
    ) -> List[str]:
        """Gera diff unificado no estilo Git de um arquivo modificado."""
        chave_base = caminho_interno_base or caminho_interno
        chave_alvo = caminho_interno_alvo or caminho_interno
        linhas_base = self.obter_linhas(caminho_base, chave_base, caminho_origem=caminho_origem_base)
        linhas_alvo = self.obter_linhas(caminho_alvo, chave_alvo, caminho_origem=caminho_origem_alvo)

        cabecalho = [f"diff --git a/{caminho_interno} b/{caminho_interno}\n"]

        if linhas_base is None or linhas_alvo is None:
            aviso = self._obter_aviso_java_se_necessario(caminho_interno)
            return cabecalho + aviso + [f"Binary files a/{caminho_interno} and b/{caminho_interno} differ\n"]

        eh_java_base, label_a = self._descrever_origem(
            caminho_base, chave_base, "a", caminho_origem=caminho_origem_base
        )
        eh_java_alvo, label_b = self._descrever_origem(
            caminho_alvo, chave_alvo, "b", caminho_origem=caminho_origem_alvo
        )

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
        self,
        caminho_alvo: CaminhoPath,
        caminho_interno: str,
        caminho_interno_alvo: Optional[str] = None,
        caminho_origem: Optional[str] = None,
    ) -> List[str]:
        """Gera diff no estilo Git de um arquivo adicionado."""
        chave_alvo = caminho_interno_alvo or caminho_interno
        linhas_alvo = self.obter_linhas(caminho_alvo, chave_alvo, caminho_origem=caminho_origem)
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
        self,
        caminho_base: CaminhoPath,
        caminho_interno: str,
        caminho_interno_base: Optional[str] = None,
        caminho_origem: Optional[str] = None,
    ) -> List[str]:
        """Gera diff no estilo Git de um arquivo removido."""
        chave_base = caminho_interno_base or caminho_interno
        linhas_base = self.obter_linhas(caminho_base, chave_base, caminho_origem=caminho_origem)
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
