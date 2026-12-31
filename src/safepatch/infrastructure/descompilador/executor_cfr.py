"""Motor de descompilação de bytecode Java via CFR Decompiler com cache em memória, lote e fallback javap."""

from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
import hashlib
import os
import shutil
import subprocess
import tempfile
import threading
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

from safepatch.config.configuracoes import CONFIGURACOES_PADRAO, ConfiguracoesSafePatch
from safepatch.domain.excecoes import LimiteTamanhoExcedidoError
from safepatch.domain.protocolos import ProtocoloDescompilador
from safepatch.infrastructure.sistema_arquivos.seguranca_caminhos import (
    caminho_dentro_da_raiz,
    ler_entrada_zip_segura,
    validar_caminho_interno_zip,
)
from safepatch.shared.normalizador_java import (
    candidatos_caminho_interno,
    remover_prefixo_container_java,
)

CaminhoPath = Union[str, Path]
_MAX_BYTES_SAIDA_CFR = 2 * 1024 * 1024
_MAX_CACHE_DESCOMPILACAO = 256
_MAX_ORCAMENTO_LOTE_CFR = 32 * 1024 * 1024


class DescompiladorCFR(ProtocoloDescompilador):
    """Descompila arquivos .class contidos em pacotes compactados em código-fonte legível."""

    def __init__(
        self,
        caminho_cfr_jar: Optional[CaminhoPath] = None,
        java_cmd: Optional[str] = None,
        javap_cmd: Optional[str] = None,
        configuracoes: ConfiguracoesSafePatch = CONFIGURACOES_PADRAO,
    ):
        self.configuracoes = configuracoes
        self.java_cmd = java_cmd or shutil.which("java")
        self.javap_cmd = javap_cmd or shutil.which("javap")
        self._caminho_cfr = self._resolver_caminho_cfr(caminho_cfr_jar)
        # Cache apenas em memória para a execução atual (indexado por SHA-256 dos bytes, LRU limitado)
        self._cache_memoria: "OrderedDict[str, List[str]]" = OrderedDict()
        self._lock = threading.Lock()

    def _resolver_caminho_cfr(self, caminho_fornecido: Optional[CaminhoPath]) -> Optional[Path]:
        """Localiza o jar do CFR de forma determinística no pacote ou diretório do usuário."""
        if caminho_fornecido:
            p = Path(caminho_fornecido).resolve()
            if p.is_file():
                return p

        # 1. Local padrão do pacote instalado (src/safepatch/bin/cfr.jar)
        caminho_pacote = Path(__file__).resolve().parent.parent.parent / "bin" / "cfr.jar"
        if caminho_pacote.is_file():
            return caminho_pacote

        # 2. Diretório home do usuário (~/.safepatch/cfr.jar)
        caminho_home = Path.home() / ".safepatch" / "cfr.jar"
        if caminho_home.is_file() and not caminho_home.is_symlink():
            if os.name == "posix":
                try:
                    modo = caminho_home.stat().st_mode
                    if (modo & 0o022) != 0:
                        return None
                except OSError:
                    return None
            return caminho_home

        return None

    @staticmethod
    def _kwargs_subprocesso(timeout: int) -> Dict[str, Any]:
        kwargs: Dict[str, Any] = {
            "capture_output": True,
            "stdin": subprocess.DEVNULL,
            "text": True,
            "check": False,
            "timeout": timeout,
        }
        if os.name == "nt":
            kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
        return kwargs

    def _obter_do_cache(self, sha256_bytes: str) -> Optional[List[str]]:
        with self._lock:
            linhas = self._cache_memoria.get(sha256_bytes)
            if linhas is not None:
                self._cache_memoria.move_to_end(sha256_bytes)
                return list(linhas)
            return None

    def _salvar_no_cache(self, sha256_bytes: str, linhas: List[str]) -> None:
        with self._lock:
            if sha256_bytes in self._cache_memoria:
                self._cache_memoria.move_to_end(sha256_bytes)
            self._cache_memoria[sha256_bytes] = list(linhas)
            while len(self._cache_memoria) > _MAX_CACHE_DESCOMPILACAO:
                self._cache_memoria.popitem(last=False)

    def _ler_bytecode_de_diretorio(self, caminho_dir: Path, caminho_interno: str) -> Optional[bytes]:
        if Path(caminho_interno).is_absolute():
            return None
        arquivo_alvo = caminho_dir / caminho_interno
        if (
            arquivo_alvo.is_symlink()
            or not caminho_dentro_da_raiz(caminho_dir, arquivo_alvo)
            or not arquivo_alvo.is_file()
        ):
            return None
        tamanho = arquivo_alvo.stat().st_size
        if tamanho > self.configuracoes.tamanho_maximo_descompactado:
            raise LimiteTamanhoExcedidoError(
                caminho_interno,
                tamanho,
                self.configuracoes.tamanho_maximo_descompactado,
            )
        return arquivo_alvo.read_bytes()

    def _ler_bytecode(self, caminho_pacote: CaminhoPath, caminho_interno: str) -> Optional[bytes]:
        caminho_pacote_path = Path(caminho_pacote).resolve()
        try:
            if caminho_pacote_path.is_dir():
                return self._ler_bytecode_de_diretorio(caminho_pacote_path, caminho_interno)
            with zipfile.ZipFile(caminho_pacote_path, "r") as zf:
                return ler_entrada_zip_segura(
                    zf,
                    candidatos_caminho_interno(caminho_interno),
                    caminho_interno,
                    self.configuracoes.tamanho_maximo_descompactado,
                    self.configuracoes.tamanho_bloco,
                )
        except Exception:
            return None

    @staticmethod
    def _converter_saida_cfr_em_linhas(texto: str) -> Optional[List[str]]:
        if not texto or not texto.strip():
            return None
        bruto = texto.encode("utf-8", errors="replace")
        if len(bruto) > _MAX_BYTES_SAIDA_CFR:
            texto = bruto[:_MAX_BYTES_SAIDA_CFR].decode("utf-8", errors="ignore")
        return [linha + "\n" for linha in texto.splitlines()]

    def _descompilar_bytes_unitario(
        self,
        dados_bytecode: bytes,
        sha256_bytes: Optional[str] = None,
        tentar_cfr: bool = True,
    ) -> Optional[List[str]]:
        """Descompila bytes de um .class usando cache em memória, CFR e fallback javap."""
        chave_sha = sha256_bytes or hashlib.sha256(dados_bytecode).hexdigest()
        em_cache = self._obter_do_cache(chave_sha)
        if em_cache is not None:
            return em_cache

        linhas_resultado: Optional[List[str]] = None
        with tempfile.TemporaryDirectory() as tmp_dir:
            temp_class = Path(tmp_dir) / "Target.class"
            temp_class.write_bytes(dados_bytecode)
            temp_name = str(temp_class)

            # 1. Tentar descompilação CFR para código Java limpo
            if tentar_cfr and self._caminho_cfr and self.java_cmd:
                try:
                    res = subprocess.run(
                        [
                            self.java_cmd,
                            "-Xmx512m",
                            "-jar",
                            str(self._caminho_cfr),
                            temp_name,
                            "--silent",
                            "true",
                            "--comments",
                            "false",
                            "--showversion",
                            "false",
                        ],
                        **self._kwargs_subprocesso(self.configuracoes.tempo_limite_subprocesso),
                    )
                    if res.returncode == 0:
                        linhas_resultado = self._converter_saida_cfr_em_linhas(res.stdout)
                except (subprocess.TimeoutExpired, OSError):
                    pass

            # 2. Fallback: javap estruturado
            if linhas_resultado is None and self.javap_cmd:
                try:
                    res = subprocess.run(
                        [self.javap_cmd, "-c", "-p", temp_name],
                        **self._kwargs_subprocesso(self.configuracoes.tempo_limite_subprocesso),
                    )
                    if res.returncode == 0:
                        linhas_resultado = self._converter_saida_cfr_em_linhas(res.stdout)
                except (subprocess.TimeoutExpired, OSError):
                    pass

        if linhas_resultado is not None:
            self._salvar_no_cache(chave_sha, linhas_resultado)
            return list(linhas_resultado)
        return None

    def descompilar(self, caminho_pacote: CaminhoPath, caminho_interno: str) -> Optional[List[str]]:
        """Extrai temporariamente o .class e executa descompilação segura com timeout."""
        dados_bytecode = self._ler_bytecode(caminho_pacote, caminho_interno)
        if dados_bytecode is None:
            return None
        return self._descompilar_bytes_unitario(dados_bytecode)

    def _executar_lote_cfr(
        self, chunk: Sequence[Tuple[str, str, bytes]]
    ) -> Dict[str, Optional[List[str]]]:
        """Descompila um lote de classes em uma única chamada CFR --outputdir, com fallback unitário."""
        resultados_sha: Dict[str, Optional[List[str]]] = {}

        lote_expirou = False
        if self._caminho_cfr and self.java_cmd and chunk:
            with tempfile.TemporaryDirectory() as tmp_dir:
                tmp_path = Path(tmp_dir)
                in_dir = tmp_path / "in"
                out_dir = tmp_path / "out"
                in_dir.mkdir()
                out_dir.mkdir()

                entradas: List[Tuple[str, str, bytes, Path, str]] = []
                for caminho_interno, sha, dados in chunk:
                    rel_canonico = remover_prefixo_container_java(caminho_interno)
                    if not validar_caminho_interno_zip(rel_canonico):
                        continue
                    dest = in_dir / rel_canonico
                    if not caminho_dentro_da_raiz(in_dir, dest):
                        continue
                    try:
                        dest.parent.mkdir(parents=True, exist_ok=True)
                        dest.write_bytes(dados)
                    except OSError:
                        continue
                    entradas.append((caminho_interno, sha, dados, dest, rel_canonico))

                if entradas:
                    timeout_lote = max(self.configuracoes.tempo_limite_subprocesso, len(entradas) * 2)
                    try:
                        res = subprocess.run(
                            [
                                self.java_cmd,
                                "-Xmx512m",
                                "-jar",
                                str(self._caminho_cfr),
                                *[str(item[3]) for item in entradas],
                                "--outputdir",
                                str(out_dir),
                                "--silent",
                                "true",
                                "--comments",
                                "false",
                                "--showversion",
                                "false",
                            ],
                            **self._kwargs_subprocesso(timeout_lote),
                        )
                        if res.returncode == 0:
                            for _cam, sha, _dados, _dest, rel_canonico in entradas:
                                if not rel_canonico.endswith(".class"):
                                    continue
                                rel_java = rel_canonico[:-6] + ".java"
                                arquivo_java = out_dir / rel_java
                                if (
                                    caminho_dentro_da_raiz(out_dir, arquivo_java)
                                    and not arquivo_java.is_symlink()
                                    and arquivo_java.is_file()
                                    and arquivo_java.stat().st_size <= _MAX_BYTES_SAIDA_CFR * 2
                                ):
                                    with arquivo_java.open("r", encoding="utf-8", errors="replace") as fh:
                                        texto = fh.read(_MAX_BYTES_SAIDA_CFR)
                                    linhas = self._converter_saida_cfr_em_linhas(texto)
                                    if linhas is not None:
                                        self._salvar_no_cache(sha, linhas)
                                        resultados_sha[sha] = list(linhas)
                    except subprocess.TimeoutExpired:
                        lote_expirou = True
                    except OSError:
                        pass

        for _cam, sha, dados in chunk:
            if sha not in resultados_sha:
                resultados_sha[sha] = self._descompilar_bytes_unitario(
                    dados,
                    sha256_bytes=sha,
                    tentar_cfr=not lote_expirou,
                )

        return resultados_sha

    def descompilar_lote(
        self,
        caminho_pacote: CaminhoPath,
        caminhos_internos: Sequence[str],
        tamanho_lote: int = 25,
        max_workers: Optional[int] = None,
    ) -> Dict[str, Optional[List[str]]]:
        """Descompila vários arquivos .class em lote/paralelo reutilizando cache em memória."""
        unicos = list(dict.fromkeys(caminhos_internos))
        if not unicos:
            return {}

        caminho_pacote_path = Path(caminho_pacote).resolve()
        resultado: Dict[str, Optional[List[str]]] = {}
        mapa_caminho_sha: Dict[str, str] = {}
        pendentes_por_sha: Dict[str, Tuple[str, str, bytes]] = {}
        bytes_pendentes = 0

        def _descarregar_pendentes() -> None:
            nonlocal bytes_pendentes
            pendentes = list(pendentes_por_sha.values())
            pendentes_por_sha.clear()
            bytes_pendentes = 0
            if not pendentes:
                return
            step = max(1, int(tamanho_lote))
            chunks = [pendentes[i : i + step] for i in range(0, len(pendentes), step)]
            workers = max_workers if max_workers is not None else min(4, len(chunks))
            if workers <= 1 or len(chunks) == 1:
                for chunk in chunks:
                    self._executar_lote_cfr(chunk)
            else:
                with ThreadPoolExecutor(max_workers=workers) as pool:
                    list(pool.map(self._executar_lote_cfr, chunks))

        if caminho_pacote_path.is_dir():
            for cam in unicos:
                try:
                    dados = self._ler_bytecode_de_diretorio(caminho_pacote_path, cam)
                except Exception:
                    dados = None
                if dados is None:
                    resultado[cam] = None
                    continue
                sha = hashlib.sha256(dados).hexdigest()
                mapa_caminho_sha[cam] = sha
                em_cache = self._obter_do_cache(sha)
                if em_cache is not None:
                    resultado[cam] = em_cache
                elif sha not in pendentes_por_sha:
                    pendentes_por_sha[sha] = (cam, sha, dados)
                    bytes_pendentes += len(dados)
                    if bytes_pendentes >= _MAX_ORCAMENTO_LOTE_CFR:
                        _descarregar_pendentes()
        else:
            try:
                with zipfile.ZipFile(caminho_pacote_path, "r") as zf:
                    for cam in unicos:
                        try:
                            dados = ler_entrada_zip_segura(
                                zf,
                                candidatos_caminho_interno(cam),
                                cam,
                                self.configuracoes.tamanho_maximo_descompactado,
                                self.configuracoes.tamanho_bloco,
                            )
                        except Exception:
                            dados = None
                        if dados is None:
                            resultado[cam] = None
                            continue
                        sha = hashlib.sha256(dados).hexdigest()
                        mapa_caminho_sha[cam] = sha
                        em_cache = self._obter_do_cache(sha)
                        if em_cache is not None:
                            resultado[cam] = em_cache
                        elif sha not in pendentes_por_sha:
                            pendentes_por_sha[sha] = (cam, sha, dados)
                            bytes_pendentes += len(dados)
                            if bytes_pendentes >= _MAX_ORCAMENTO_LOTE_CFR:
                                _descarregar_pendentes()
            except Exception:
                return {cam: None for cam in unicos}

        _descarregar_pendentes()

        for cam, sha in mapa_caminho_sha.items():
            if cam not in resultado:
                resultado[cam] = self._obter_do_cache(sha)

        return resultado
