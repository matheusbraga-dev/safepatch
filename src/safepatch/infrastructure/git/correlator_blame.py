"""Correlator de linhas de diff com git blame, log -p e pickaxe (-S)."""

import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from safepatch.domain.modelos import (
    CommitGitInfo,
    LinhaDiffRastreada,
    RastreabilidadeArquivo,
)
from safepatch.infrastructure.git.cliente_git import validar_revisao_git
from safepatch.infrastructure.git.provedor_remoto_git import enriquecer_commit
from safepatch.shared.sanitizacao import validar_sha_git

JANELA_LOG_PATCH = 50
MAX_CONSULTAS_PICKAXE = 15
TAMANHO_MIN_PICKAXE = 8
MARCADOR_COMMIT = "__SP_COMMIT__"

_REGEX_HUNK = re.compile(r"^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@")


def norm_cmp(texto: str) -> str:
    """Normaliza linha de código para tolerar variações de espaçamento e 'this.'."""
    limpo = re.sub(r"\bthis\.", "", texto)
    return " ".join(limpo.strip().split())


def eh_linha_significativa(texto_limpo: str) -> bool:
    """Indica se o conteúdo normalizado não é apenas delimitador estrutural trivial."""
    return bool(texto_limpo) and texto_limpo not in ("{", "}", "};", ");", "(", "*/", "/*")


def executar_blame_arquivo(
    raiz: Path,
    caminho_relativo: str,
    executar_git_fn: Callable[[Path, Sequence[str]], Optional[str]],
    revisao: Optional[str] = None,
) -> Tuple[Dict[str, CommitGitInfo], List[Tuple[int, str, str]]]:
    """Executa git blame --porcelain e retorna metadados por SHA e linhas [(num_1based, sha, texto)]."""
    if not validar_revisao_git(revisao):
        return {}, []

    cmd: List[str] = ["-c", "core.fsmonitor=false", "blame", "--porcelain"]
    if revisao is not None:
        cmd.append(revisao)
    cmd.extend(["--", caminho_relativo])

    saida = executar_git_fn(raiz, cmd)
    if not saida:
        return {}, []

    meta_por_sha: Dict[str, Dict[str, str]] = {}
    linhas_blamed: List[Tuple[int, str, str]] = []
    sha_atual: Optional[str] = None
    num_linha_atual = 0

    for linha in saida.splitlines():
        if linha.startswith("\t"):
            if sha_atual is not None:
                linhas_blamed.append((num_linha_atual, sha_atual, linha[1:]))
                sha_atual = None
            continue

        if sha_atual is None:
            partes = linha.split()
            if (
                len(partes) >= 3
                and (
                    validar_sha_git(partes[0])
                    or (partes[0] == "0" * len(partes[0]) and len(partes[0]) >= 40)
                )
            ):
                sha_atual = partes[0]
                try:
                    num_linha_atual = int(partes[2])
                except ValueError:
                    num_linha_atual = len(linhas_blamed) + 1
                meta_por_sha.setdefault(sha_atual, {})
        elif " " in linha:
            chave, valor = linha.split(" ", 1)
            if chave in ("author", "author-time", "summary"):
                meta_por_sha[sha_atual][chave] = valor

    commits_meta: Dict[str, CommitGitInfo] = {}
    for sha, meta in meta_por_sha.items():
        if sha == "0" * len(sha):
            commits_meta[sha] = CommitGitInfo(
                hash_curto="WORKING",
                autor="Local",
                data_iso=datetime.now().astimezone().isoformat(timespec="seconds"),
                mensagem="Alteração local não commitada (working tree)",
                origem_diff=True,
            )
        else:
            ts_str = meta.get("author-time", "")
            try:
                data_iso = datetime.fromtimestamp(int(ts_str), tz=UTC).astimezone().isoformat(timespec="seconds")
            except ValueError:
                data_iso = ""
            commits_meta[sha] = CommitGitInfo(
                hash_curto=sha[:7],
                autor=meta.get("author", "Desconhecido").strip(),
                data_iso=data_iso,
                mensagem=meta.get("summary", "").strip(),
                origem_diff=True,
                hash_completo=sha if validar_sha_git(sha) else None,
            )

    return commits_meta, linhas_blamed


def parsear_saida_log_patches(saida: str, caminho_padrao: str) -> List[Dict[str, Any]]:
    """Parseia a saída de git log -p --follow em registros estruturados por commit."""
    registros: List[Dict[str, Any]] = []
    atual: Optional[Dict[str, Any]] = None
    caminho_corrente = caminho_padrao

    for linha in saida.splitlines():
        if linha.startswith(MARCADOR_COMMIT):
            if atual is not None:
                registros.append(atual)
            corpo = linha[len(MARCADOR_COMMIT) :]
            partes = corpo.split("\x1f", 3)
            if len(partes) == 4:
                sha_full = partes[0].strip()
                commit_obj = CommitGitInfo(
                    hash_curto=sha_full[:7],
                    autor=partes[1].strip(),
                    data_iso=partes[2].strip(),
                    mensagem=partes[3].strip(),
                    origem_diff=True,
                    hash_completo=sha_full if validar_sha_git(sha_full) else None,
                )
                atual = {
                    "commit": commit_obj,
                    "caminho_antes": caminho_corrente,
                    "removidas": [],
                    "adicionadas": [],
                }
            else:
                atual = None
            continue

        if atual is None:
            continue

        if linha.startswith("rename from "):
            antigo = linha[len("rename from ") :].strip().replace("\\", "/")
            if antigo:
                atual["caminho_antes"] = antigo
                caminho_corrente = antigo
            continue
        if linha.startswith("--- "):
            if linha.startswith("--- a/"):
                antigo = linha[len("--- a/") :].strip().replace("\\", "/")
                if antigo:
                    atual["caminho_antes"] = antigo
                    caminho_corrente = antigo
            continue
        if (
            linha.startswith("+++ ")
            or linha.startswith("diff --git ")
            or linha.startswith("@@")
            or linha.startswith("rename to ")
            or linha.startswith("index ")
            or linha.startswith("similarity index ")
            or linha.startswith("new file mode")
            or linha.startswith("deleted file mode")
        ):
            continue
        if linha.startswith("-"):
            norm = norm_cmp(linha[1:])
            if eh_linha_significativa(norm):
                atual["removidas"].append(norm)
        elif linha.startswith("+"):
            norm = norm_cmp(linha[1:])
            if eh_linha_significativa(norm):
                atual["adicionadas"].append(norm)

    if atual is not None:
        registros.append(atual)
    return registros


def carregar_patches_arquivo(
    raiz: Path,
    caminho_relativo: str,
    executar_git_fn: Callable[[Path, Sequence[str]], Optional[str]],
    limite: int = JANELA_LOG_PATCH,
) -> List[Dict[str, Any]]:
    """Executa git log -p --follow em passagem única para indexar remoções e adições."""
    saida = executar_git_fn(
        raiz,
        [
            "-c",
            "core.fsmonitor=false",
            "--no-pager",
            "log",
            "-n",
            str(limite),
            "--no-ext-diff",
            "--no-textconv",
            "--follow",
            "-M30%",
            "-p",
            "--date=iso-strict",
            f"--pretty=format:{MARCADOR_COMMIT}%H%x1f%an%x1f%ad%x1f%s",
            "--",
            caminho_relativo,
        ],
    )
    if not saida:
        return []
    return parsear_saida_log_patches(saida, caminho_relativo)


def consultar_commit_exclusao_arquivo(
    raiz: Path,
    caminho_relativo: str,
    executar_git_fn: Callable[[Path, Sequence[str]], Optional[str]],
) -> Optional[Tuple[CommitGitInfo, str]]:
    """Localiza o commit que excluiu um arquivo completo no Git."""
    saida = executar_git_fn(
        raiz,
        [
            "-c",
            "core.fsmonitor=false",
            "--no-pager",
            "log",
            "-n",
            "1",
            "--diff-filter=D",
            "--date=iso-strict",
            f"--pretty=format:{MARCADOR_COMMIT}%H%x1f%an%x1f%ad%x1f%s",
            "--name-only",
            "--",
            caminho_relativo,
        ],
    )
    if not saida:
        return None
    commit_info: Optional[CommitGitInfo] = None
    caminho_antes = caminho_relativo
    for linha in saida.splitlines():
        if linha.startswith(MARCADOR_COMMIT):
            partes = linha[len(MARCADOR_COMMIT) :].split("\x1f", 3)
            if len(partes) == 4:
                sha_full = partes[0].strip()
                commit_info = CommitGitInfo(
                    hash_curto=sha_full[:7],
                    autor=partes[1].strip(),
                    data_iso=partes[2].strip(),
                    mensagem=partes[3].strip(),
                    origem_diff=True,
                    hash_completo=sha_full if validar_sha_git(sha_full) else None,
                )
        elif linha.strip():
            caminho_antes = linha.strip().replace("\\", "/")
    if commit_info is None:
        return None
    return commit_info, caminho_antes


def casar_linha_em_blame(
    alvo_bruto: str,
    numero_linha_alvo: Optional[int],
    linhas_norm_repo: Sequence[Tuple[int, str, str]],
    commits_meta: Dict[str, CommitGitInfo],
    ultimo_idx: int,
) -> Tuple[Optional[CommitGitInfo], int]:
    """Correlaciona uma linha de texto contra a saída do git blame com tolerância a drift."""
    alvo_norm = norm_cmp(alvo_bruto)
    if not eh_linha_significativa(alvo_norm):
        return None, ultimo_idx

    if numero_linha_alvo is not None and 1 <= numero_linha_alvo <= len(linhas_norm_repo):
        idx_cand = numero_linha_alvo - 1
        _, sha_cand, repo_norm = linhas_norm_repo[idx_cand]
        if repo_norm and (
            repo_norm == alvo_norm
            or (len(repo_norm) >= 12 and repo_norm in alvo_norm)
            or (len(alvo_norm) >= 12 and alvo_norm in repo_norm)
        ):
            return commits_meta.get(sha_cand), idx_cand

    ocorrencias: List[Tuple[int, str]] = []
    for idx, (_, sha, repo_norm) in enumerate(linhas_norm_repo):
        if not repo_norm:
            continue
        if (
            repo_norm == alvo_norm
            or (len(repo_norm) >= 12 and repo_norm in alvo_norm)
            or (len(alvo_norm) >= 12 and alvo_norm in repo_norm)
        ):
            ocorrencias.append((idx, sha))

    if not ocorrencias:
        return None, ultimo_idx

    escolhida = next((par for par in ocorrencias if par[0] > ultimo_idx), ocorrencias[0])
    return commits_meta.get(escolhida[1]), escolhida[0]


def buscar_remocao_pickaxe(
    raiz: Path,
    caminho_relativo: str,
    texto_bruto: str,
    executar_git_fn: Callable[[Path, Sequence[str]], Optional[str]],
) -> Optional[Tuple[CommitGitInfo, str]]:
    """Busca pontual e segura com git log -S literal (sem regex) para linhas fora da janela."""
    texto_limpo = texto_bruto.strip()
    if len(texto_limpo) < TAMANHO_MIN_PICKAXE:
        return None
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in texto_limpo):
        return None

    saida = executar_git_fn(
        raiz,
        [
            "-c",
            "core.fsmonitor=false",
            "--no-pager",
            "log",
            "--no-ext-diff",
            "--no-textconv",
            "--follow",
            "-n",
            "5",
            "-p",
            "--date=iso-strict",
            f"--pretty=format:{MARCADOR_COMMIT}%H%x1f%an%x1f%ad%x1f%s",
            f"-S{texto_limpo}",
            "--",
            caminho_relativo,
        ],
    )
    if not saida:
        return None

    alvo_norm = norm_cmp(texto_bruto)
    for reg in parsear_saida_log_patches(saida, caminho_relativo):
        if any(
            rem == alvo_norm or (len(rem) >= 12 and rem in alvo_norm) or (len(alvo_norm) >= 12 and alvo_norm in rem)
            for rem in reg["removidas"]
        ):
            return reg["commit"], reg["caminho_antes"]
    return None


def estruturar_diff_e_rastrear(
    raiz: Path,
    caminho_pacote: str,
    arquivo_repo: str,
    diff_linhas: Sequence[str],
    info_remota: Optional[Tuple[str, str]],
    cache_enriquecido: Dict[str, CommitGitInfo],
    cache_ancestry: Dict[str, Optional[Tuple[str, Optional[str], str]]],
    cache_blame_rev: Dict[Tuple[str, str], Tuple[Dict[str, CommitGitInfo], List[Tuple[int, str, str]]]],
    incluir_linhas: bool,
    executar_git_fn: Callable[[Path, Sequence[str]], Optional[str]],
) -> Tuple[List[CommitGitInfo], Optional[RastreabilidadeArquivo]]:
    """Correlaciona linhas +, - e modificadas de um diff com os commits introdutores/removedores."""
    entradas_raw: List[Dict[str, Any]] = []
    linha_base = 0
    linha_alvo = 0
    eh_arquivo_deletado = False

    for idx, linha in enumerate(diff_linhas):
        limpa = linha.rstrip("\r\n")
        if limpa.startswith("deleted file mode"):
            eh_arquivo_deletado = True
        if (
            limpa.startswith("diff --git")
            or limpa.startswith("new file")
            or limpa.startswith("deleted file")
            or limpa.startswith("Binary file")
            or limpa.startswith("---")
            or limpa.startswith("+++")
            or limpa.startswith("# ")
        ):
            entradas_raw.append(
                {"idx": idx, "kind": "meta", "op": "meta", "conteudo": limpa, "base": None, "alvo": None}
            )
        elif limpa.startswith("@@"):
            m_hunk = _REGEX_HUNK.match(limpa)
            if m_hunk:
                linha_base = int(m_hunk.group(1))
                linha_alvo = int(m_hunk.group(2))
            entradas_raw.append(
                {"idx": idx, "kind": "hunk", "op": "hunk", "conteudo": limpa, "base": None, "alvo": None}
            )
        elif limpa.startswith("-"):
            entradas_raw.append(
                {
                    "idx": idx,
                    "kind": "del",
                    "op": "removido",
                    "conteudo": limpa,
                    "texto": limpa[1:],
                    "base": linha_base if linha_base > 0 else None,
                    "alvo": None,
                    "pair_idx": None,
                }
            )
            if linha_base > 0:
                linha_base += 1
        elif limpa.startswith("+"):
            entradas_raw.append(
                {
                    "idx": idx,
                    "kind": "add",
                    "op": "adicionado",
                    "conteudo": limpa,
                    "texto": limpa[1:],
                    "base": None,
                    "alvo": linha_alvo if linha_alvo > 0 else None,
                    "pair_idx": None,
                }
            )
            if linha_alvo > 0:
                linha_alvo += 1
        else:
            entradas_raw.append(
                {
                    "idx": idx,
                    "kind": "ctx",
                    "op": "contexto",
                    "conteudo": limpa,
                    "base": linha_base if linha_base > 0 else None,
                    "alvo": linha_alvo if linha_alvo > 0 else None,
                }
            )
            if linha_base > 0:
                linha_base += 1
            if linha_alvo > 0:
                linha_alvo += 1

    i = 0
    total_raw = len(entradas_raw)
    while i < total_raw:
        if entradas_raw[i]["kind"] not in ("del", "add"):
            i += 1
            continue
        j = i
        dels: List[int] = []
        adds: List[int] = []
        while j < total_raw and entradas_raw[j]["kind"] in ("del", "add"):
            if entradas_raw[j]["kind"] == "del":
                dels.append(j)
            else:
                adds.append(j)
            j += 1
        if dels and adds:
            for pos in dels:
                entradas_raw[pos]["op"] = "modificado"
            for pos in adds:
                entradas_raw[pos]["op"] = "modificado"
            pares = min(len(dels), len(adds))
            for k in range(pares):
                entradas_raw[dels[k]]["pair_idx"] = adds[k]
                entradas_raw[adds[k]]["pair_idx"] = dels[k]
        i = j

    def _obter_blame_cache(
        rev_key: str, cam_key: str
    ) -> Tuple[Dict[str, CommitGitInfo], List[Tuple[int, str, str]]]:
        par_chave = (rev_key, cam_key)
        if par_chave not in cache_blame_rev:
            rev_arg = None if rev_key == "WORK" else rev_key
            meta, lines = executar_blame_arquivo(raiz, cam_key, executar_git_fn, revisao=rev_arg)
            norm_lines = [(num, sha, norm_cmp(txt)) for num, sha, txt in lines]
            cache_blame_rev[par_chave] = (meta, norm_lines)
        return cache_blame_rev[par_chave]

    tem_adds = any(e["kind"] == "add" for e in entradas_raw)
    tem_dels = any(e["kind"] == "del" for e in entradas_raw)

    blame_work_meta, blame_work_norm = (
        _obter_blame_cache("WORK", arquivo_repo) if tem_adds else ({}, [])
    )

    ultimo_idx_add = -1
    for ent in entradas_raw:
        if ent["kind"] != "add":
            continue
        commit_add, ultimo_idx_add = casar_linha_em_blame(
            ent["texto"], ent["alvo"], blame_work_norm, blame_work_meta, ultimo_idx_add
        )
        ent["commit_principal"] = commit_add

    if tem_dels and incluir_linhas:
        if eh_arquivo_deletado:
            exc_info = consultar_commit_exclusao_arquivo(raiz, arquivo_repo, executar_git_fn)
            if exc_info:
                commit_del, cam_antes = exc_info
                sha_del = commit_del.hash_completo
                meta_pai, norm_pai = (
                    _obter_blame_cache(f"{sha_del}^", cam_antes)
                    if sha_del and validar_sha_git(sha_del)
                    else ({}, [])
                )
                ultimo_idx_del = -1
                for ent in entradas_raw:
                    if ent["kind"] != "del":
                        continue
                    ent["commit_principal"] = commit_del
                    if norm_pai:
                        orig_c, ultimo_idx_del = casar_linha_em_blame(
                            ent["texto"], ent["base"], norm_pai, meta_pai, ultimo_idx_del
                        )
                        ent["commit_origem"] = orig_c
        else:
            meta_head, norm_head = _obter_blame_cache("HEAD", arquivo_repo)
            patches_cache: Optional[List[Dict[str, Any]]] = None
            consultas_pickaxe = 0
            ultimo_idx_head = -1
            commit_working = CommitGitInfo(
                hash_curto="WORKING",
                autor="Local",
                data_iso=datetime.now().astimezone().isoformat(timespec="seconds"),
                mensagem="Alteração local não commitada (working tree)",
                origem_diff=True,
            )

            for ent in entradas_raw:
                if ent["kind"] != "del":
                    continue
                alvo_norm = norm_cmp(ent["texto"])
                if not eh_linha_significativa(alvo_norm):
                    continue

                orig_head, ultimo_idx_head = casar_linha_em_blame(
                    ent["texto"], ent["base"], norm_head, meta_head, ultimo_idx_head
                )
                if orig_head is not None:
                    ent["commit_principal"] = commit_working
                    ent["commit_origem"] = orig_head
                    continue

                if patches_cache is None:
                    patches_cache = carregar_patches_arquivo(raiz, arquivo_repo, executar_git_fn)

                reg_encontrado: Optional[Dict[str, Any]] = None
                for reg in patches_cache:
                    if any(
                        rem == alvo_norm
                        or (len(rem) >= 12 and rem in alvo_norm)
                        or (len(alvo_norm) >= 12 and alvo_norm in rem)
                        for rem in reg["removidas"]
                    ):
                        reg_encontrado = reg
                        break

                commit_rem: Optional[CommitGitInfo] = None
                cam_antes = arquivo_repo
                if reg_encontrado is not None:
                    commit_rem = reg_encontrado["commit"]
                    cam_antes = reg_encontrado["caminho_antes"]
                elif consultas_pickaxe < MAX_CONSULTAS_PICKAXE:
                    consultas_pickaxe += 1
                    res_pick = buscar_remocao_pickaxe(raiz, arquivo_repo, ent["texto"], executar_git_fn)
                    if res_pick is not None:
                        commit_rem, cam_antes = res_pick

                if commit_rem is not None:
                    ent["commit_principal"] = commit_rem
                    sha_rem = commit_rem.hash_completo
                    if sha_rem and validar_sha_git(sha_rem):
                        meta_pai, norm_pai = _obter_blame_cache(f"{sha_rem}^", cam_antes)
                        if norm_pai:
                            orig_c, _ = casar_linha_em_blame(
                                ent["texto"], ent["base"], norm_pai, meta_pai, -1
                            )
                            ent["commit_origem"] = orig_c

            for ent in entradas_raw:
                if ent["kind"] == "add" and ent.get("pair_idx") is not None:
                    par = entradas_raw[ent["pair_idx"]]
                    if par.get("commit_origem") is not None:
                        ent["commit_origem"] = par["commit_origem"]

    contagem_por_chave: Dict[str, int] = {}
    commits_por_chave: Dict[str, CommitGitInfo] = {}
    linhas_rastreadas: List[LinhaDiffRastreada] = []

    def _enriquecer_opt(c: Optional[CommitGitInfo]) -> Optional[CommitGitInfo]:
        if c is None:
            return None
        return enriquecer_commit(c, raiz, info_remota, cache_enriquecido, cache_ancestry, executar_git_fn)

    for ent in entradas_raw:
        cp = _enriquecer_opt(ent.get("commit_principal"))
        co = _enriquecer_opt(ent.get("commit_origem"))

        for c_ref in (cp, co):
            if c_ref is not None:
                chave_c = c_ref.hash_completo or c_ref.hash_curto
                commits_por_chave[chave_c] = c_ref

        if cp is not None:
            chave_cp = cp.hash_completo or cp.hash_curto
            contagem_por_chave[chave_cp] = contagem_por_chave.get(chave_cp, 0) + 1

        if incluir_linhas:
            linhas_rastreadas.append(
                LinhaDiffRastreada(
                    indice_linha=ent["idx"],
                    operacao=ent["op"],
                    conteudo=ent["conteudo"],
                    numero_linha_base=ent["base"],
                    numero_linha_alvo=ent["alvo"],
                    commit_principal=cp,
                    commit_origem_anterior=co,
                )
            )

    commits_diff: List[CommitGitInfo] = []
    for chave, qtd in sorted(contagem_por_chave.items(), key=lambda item: item[1], reverse=True):
        base_c = commits_por_chave[chave]
        commits_diff.append(
            CommitGitInfo(
                hash_curto=base_c.hash_curto,
                autor=base_c.autor,
                data_iso=base_c.data_iso,
                mensagem=base_c.mensagem,
                origem_diff=True,
                linhas_no_diff=qtd,
                hash_completo=base_c.hash_completo,
                url_commit=base_c.url_commit,
                mr_id=base_c.mr_id,
                mr_titulo=base_c.mr_titulo,
                url_mr=base_c.url_mr,
            )
        )

    rastreabilidade_arq: Optional[RastreabilidadeArquivo] = None
    if incluir_linhas and linhas_rastreadas:
        rastreabilidade_arq = RastreabilidadeArquivo(
            caminho=caminho_pacote,
            caminho_repo=arquivo_repo,
            linhas=tuple(linhas_rastreadas),
            commits_detalhes=commits_por_chave,
        )

    return commits_diff, rastreabilidade_arq
