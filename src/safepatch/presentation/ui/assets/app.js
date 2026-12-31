/* SafePatch Web UI v2 — Workbench Offline Zero-Dependências e Blindado contra XSS */
(() => {
  "use strict";

  const metaToken = document.querySelector('meta[name="safepatch-token"]');
  const TOKEN_SESSAO = metaToken ? (metaToken.getAttribute("content") || "") : "";
  const I18N_MOD = (typeof window !== "undefined" && window.SafePatchI18n) || null;
  const ARVORE_MOD = (typeof window !== "undefined" && window.SafePatchArvore) || null;

  const FALLBACK_TEXTOS = {
    msg_stream_incompleto: "Conexão encerrada antes do resultado final da tarefa.",
    msg_informe_base_alvo: "Informe os caminhos Base e Alvo antes de comparar.",
    msg_cmp_ok: "Comparação concluída com sucesso.",
    msg_pub_ok: "Pacote publicado com sucesso.",
    btn_ocultar_autoria: "Ocultar autoria",
    btn_exibir_autoria: "Exibir autoria",
    theme_light: "Tema Claro",
    theme_dark: "Tema Escuro",
    lang_toggle: "EN",
    arquivos_exibidos: "{visiveis} de {total} arquivos",
    arvore_vazia: "Nenhum arquivo corresponde aos filtros atuais.",
    diff_inalterado: "Arquivo inalterado (conteúdo idêntico por SHA-256).",
    diff_sem_diffs: "Sem diferenças textuais neste arquivo.",
    diff_truncado: "Exibindo {max} de {total} linhas. Exporte o relatório HTML para visualizar o arquivo completo.",
    pop_removido: "Commit que removeu",
    pop_modificado: "Commit da alteração",
    pop_adicionado: "Commit que introduziu",
    pop_origem: "Origem histórica (introduzido originalmente por)",
  };

  function lerPreferenciaLocal(chave, padrao) {
    if (I18N_MOD && typeof I18N_MOD.lerPreferencia === "function") {
      return I18N_MOD.lerPreferencia(chave, padrao);
    }
    return padrao;
  }

  function salvarPreferenciaLocal(chave, valor) {
    if (I18N_MOD && typeof I18N_MOD.salvarPreferencia === "function") {
      return I18N_MOD.salvarPreferencia(chave, valor);
    }
    return false;
  }

  const estado = {
    idioma: lerPreferenciaLocal("safepatch_ui_lang", "pt"),
    tema: lerPreferenciaLocal("safepatch_ui_theme", "dark"),
    guiaVisivel: lerPreferenciaLocal("safepatch_ui_guide", "shown") !== "hidden",
    cliShell: "bash",
    viewMode: "tree",
    pastasColapsadas: new Set(),
    perfisSsh: [],
    relatorio: null,
    sessionId: null,
    categoriaFiltro: "todos",
    riscoFiltro: "todos",
    arquivoSelecionado: null,
    previewDeployPendente: null,
    navTargetId: null,
    navLocalOnly: false,
    navOnlyDirs: false,
    navModo: "local",
    navLocalAtual: "",
    navLocalPai: null,
    navSshBaseUri: "",
    navCarregando: false,
    navReqSeq: 0,
    navAbortController: null,
    navCache: new Map(),
    audReqSeq: 0,
    audAbortController: null,
  };

  function tr(chave, vars) {
    if (I18N_MOD && typeof I18N_MOD.traduzir === "function") {
      return I18N_MOD.traduzir(estado.idioma, chave, vars);
    }
    let msg = Object.prototype.hasOwnProperty.call(FALLBACK_TEXTOS, chave) ? FALLBACK_TEXTOS[chave] : String(chave);
    if (vars && typeof vars === "object") {
      msg = msg.replace(/\{([A-Za-z0-9_]+)\}/g, (m, k) => (Object.prototype.hasOwnProperty.call(vars, k) ? String(vars[k]) : m));
    }
    return msg;
  }

  function urlSegura(url) {
    if (!url || typeof url !== "string") return null;
    try {
      const u = new URL(url.trim());
      if ((u.protocol === "http:" || u.protocol === "https:") && !u.username && !u.password) {
        return u.href;
      }
    } catch (_) {}
    return null;
  }

  function el(tag, props, children) {
    const node = document.createElement(tag);
    if (props) {
      for (const [k, v] of Object.entries(props)) {
        if (v === undefined || v === null) continue;
        const lower = k.toLowerCase();
        if (lower.startsWith("on") || lower === "srcdoc" || lower === "formaction" || lower === "innerhtml" || lower === "outerhtml") {
          continue;
        }
        if (k === "className") node.className = String(v);
        else if (k === "textContent") node.textContent = String(v);
        else if (k === "hidden") node.hidden = Boolean(v);
        else if (k === "disabled") node.disabled = Boolean(v);
        else if (k === "checked") node.checked = Boolean(v);
        else if (k === "value") node.value = String(v);
        else if (lower === "href" || lower === "src" || lower === "action") {
          const safe = urlSegura(String(v));
          if (safe) node.setAttribute(k, safe);
        } else {
          node.setAttribute(k, String(v));
        }
      }
    }
    if (children !== undefined && children !== null) {
      const arr = Array.isArray(children) ? children : [children];
      for (const c of arr) {
        if (c === null || c === undefined) continue;
        node.appendChild(typeof c === "string" ? document.createTextNode(c) : c);
      }
    }
    return node;
  }

  function limpar(node) {
    if (!node) return;
    if (typeof node.replaceChildren === "function") node.replaceChildren();
    else node.textContent = "";
  }

  const NIVEIS_RISCO_ALLOWLIST = new Set(["critico", "alto", "medio", "baixo", "nenhum"]);
  function nivelRiscoSeguro(nivel) {
    const norm = String(nivel || "nenhum").toLowerCase();
    return NIVEIS_RISCO_ALLOWLIST.has(norm) ? norm : "nenhum";
  }

  function obterCommitSeguro(commitsMapa, chave) {
    if (!commitsMapa || typeof commitsMapa !== "object" || !chave) return null;
    return Object.prototype.hasOwnProperty.call(commitsMapa, chave) ? commitsMapa[chave] : null;
  }

  function criarLinkSeguro(texto, url) {
    const safe = urlSegura(url);
    if (!safe) return el("span", { textContent: texto });
    return el("a", { href: safe, target: "_blank", rel: "noopener noreferrer", textContent: texto });
  }

  let toastTimer = null;
  function mostrarToast(mensagem, ok = false) {
    const box = document.getElementById("toast-box");
    if (!box) return;
    box.textContent = mensagem;
    box.className = "toast" + (ok ? " ok" : "");
    box.hidden = false;
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(() => {
      box.hidden = true;
    }, 5200);
  }

  async function apiPost(url, payload, signal) {
    const resp = await fetch(url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-SafePatch-Token": TOKEN_SESSAO,
      },
      body: JSON.stringify(payload || {}),
      signal,
    });
    const dados = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      throw new Error(dados.mensagem || "Erro HTTP " + resp.status);
    }
    return dados;
  }

  async function apiPostBlob(url, payload, signal) {
    const resp = await fetch(url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-SafePatch-Token": TOKEN_SESSAO,
      },
      body: JSON.stringify(payload || {}),
      signal,
    });
    if (!resp.ok) {
      const dados = await resp.json().catch(() => ({}));
      throw new Error(dados.mensagem || "Erro HTTP " + resp.status);
    }
    const disp = resp.headers.get("Content-Disposition") || "";
    const match = /filename="([^"]+)"/.exec(disp);
    return { blob: await resp.blob(), filename: match ? match[1] : "safepatch-relatorio" };
  }

  async function consumirStreamTarefa(jobId, aoProgresso) {
    const resp = await fetch("/api/tarefas/stream", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-SafePatch-Token": TOKEN_SESSAO,
      },
      body: JSON.stringify({ job_id: jobId }),
    });
    if (!resp.ok) {
      const errData = await resp.json().catch(() => ({}));
      throw new Error(errData.mensagem || "Falha ao acompanhar tarefa.");
    }
    const reader = resp.body.getReader();
    const decoder = new TextDecoder("utf-8");
    let buffer = "";
    let resultadoFinal = null;
    let recebeuResultado = false;

    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const linhas = buffer.split("\n");
      buffer = linhas.pop() || "";
      for (const ln of linhas) {
        const limpa = ln.trim();
        if (!limpa) continue;
        let evt = null;
        try {
          evt = JSON.parse(limpa);
        } catch (_) {
          continue;
        }
        if (evt.evento === "progresso" && aoProgresso) aoProgresso(evt);
        else if (evt.evento === "erro") throw new Error(evt.mensagem || "Erro na execução da tarefa.");
        else if (evt.evento === "resultado") {
          resultadoFinal = evt.dados;
          recebeuResultado = true;
        }
      }
    }
    if (!recebeuResultado) {
      throw new Error(tr("msg_stream_incompleto"));
    }
    return resultadoFinal;
  }

  // --- Tema e Idioma PT/EN ---
  function aplicarTema() {
    if (document.body) {
      document.body.setAttribute("data-theme", estado.tema === "light" ? "light" : "dark");
    }
    const btnTheme = document.getElementById("btn-theme");
    if (btnTheme) {
      btnTheme.textContent = estado.tema === "light" ? tr("theme_dark") : tr("theme_light");
    }
  }

  function aplicarEstadoGuia() {
    const card = document.getElementById("onboarding-card");
    const btnToggle = document.getElementById("btn-guide-toggle");
    if (card) card.hidden = !estado.guiaVisivel;
    if (btnToggle) {
      btnToggle.setAttribute("aria-expanded", estado.guiaVisivel ? "true" : "false");
      btnToggle.classList.toggle("active", Boolean(estado.guiaVisivel));
    }
  }

  function aplicarIdiomaUI() {
    if (document.documentElement) {
      document.documentElement.lang = estado.idioma === "en" ? "en-US" : "pt-BR";
    }
    document.querySelectorAll("[data-i18n]").forEach((node) => {
      const k = node.getAttribute("data-i18n");
      if (k) node.textContent = tr(k);
    });
    document.querySelectorAll("[data-i18n-ph]").forEach((node) => {
      const k = node.getAttribute("data-i18n-ph");
      if (k) node.setAttribute("placeholder", tr(k));
    });
    document.querySelectorAll("[data-i18n-title]").forEach((node) => {
      const k = node.getAttribute("data-i18n-title");
      if (k) node.setAttribute("title", tr(k));
    });
    const btnLang = document.getElementById("btn-lang");
    if (btnLang) {
      btnLang.textContent = tr("lang_toggle");
      btnLang.setAttribute("title", tr("lang_title"));
    }
    aplicarTema();
    aplicarEstadoGuia();
    const btnBlameEl = document.getElementById("btn-toggle-blame");
    const diffBoxEl = document.getElementById("insp-diff-box");
    if (
      btnBlameEl &&
      diffBoxEl &&
      diffBoxEl.classList &&
      typeof diffBoxEl.classList.contains === "function" &&
      diffBoxEl.classList.contains("hide-blame")
    ) {
      btnBlameEl.textContent = tr("btn_exibir_autoria");
      btnBlameEl.setAttribute("aria-pressed", "false");
    }
    atualizarTextoResumoAmbiente();
    atualizarEstadoSshComparador();
    atualizarEstadoSshPublicar();
    atualizarCliPreview();
    if (estado.relatorio) {
      renderizarListaArquivos();
    }
    renderizarTabelaPerfis();
  }

  const btnGuideToggleEl = document.getElementById("btn-guide-toggle");
  if (btnGuideToggleEl) {
    btnGuideToggleEl.addEventListener("click", () => {
      estado.guiaVisivel = !estado.guiaVisivel;
      salvarPreferenciaLocal("safepatch_ui_guide", estado.guiaVisivel ? "shown" : "hidden");
      aplicarEstadoGuia();
    });
  }

  const btnGuideCloseEl = document.getElementById("btn-guide-close");
  if (btnGuideCloseEl) {
    btnGuideCloseEl.addEventListener("click", () => {
      estado.guiaVisivel = false;
      salvarPreferenciaLocal("safepatch_ui_guide", "hidden");
      aplicarEstadoGuia();
    });
  }

  const btnThemeEl = document.getElementById("btn-theme");
  if (btnThemeEl) {
    btnThemeEl.addEventListener("click", () => {
      estado.tema = estado.tema === "light" ? "dark" : "light";
      salvarPreferenciaLocal("safepatch_ui_theme", estado.tema);
      aplicarTema();
    });
  }

  const btnLangEl = document.getElementById("btn-lang");
  if (btnLangEl) {
    btnLangEl.addEventListener("click", () => {
      estado.idioma = estado.idioma === "en" ? "pt" : "en";
      salvarPreferenciaLocal("safepatch_ui_lang", estado.idioma);
      aplicarIdiomaUI();
    });
  }

  // --- Preview CLI Seguro (Bash / PowerShell) ---
  function _limparEntradaCli(rawVal) {
    let s = String(rawVal == null ? "" : rawVal)
      .replace(/[\x00-\x1f\x7f\u0085\u2028\u2029]+/g, "")
      .trim();
    if (
      s.length >= 2 &&
      ((s.startsWith('"') && s.endsWith('"') && !s.slice(1, -1).includes('"')) ||
        (s.startsWith("'") && s.endsWith("'") && !s.slice(1, -1).includes("'")))
    ) {
      s = s.slice(1, -1).trim();
    }
    return s;
  }

  function _quoteCliArg(rawVal, shell, opts) {
    const { permitirTil = false, normalizarPastaFinal = true } = opts || {};
    let s = _limparEntradaCli(rawVal);
    if (!s) return "''";

    if (shell === "ps") {
      if (normalizarPastaFinal) {
        if (/^[A-Za-z]:\\$/.test(s)) {
          s = s.slice(0, 2) + "/";
        } else if (s.length > 1 && s.endsWith("\\") && !/^\\\\[^\\]+\\[^\\]+\\?$/.test(s)) {
          s = s.replace(/\\+$/, "") || s;
        }
      }
      return "'" + s.replace(/['\u2018\u2019\u201a\u201b]/g, (q) => q + q) + "'";
    }

    if (permitirTil && (s === "~" || s.startsWith("~/"))) {
      if (s === "~") return "~";
      const rest = s.slice(2);
      if (/^[A-Za-z0-9._/@:+-]+$/.test(rest)) return "~/" + rest;
      return "~/'".concat(rest.replace(/'/g, "'\\''"), "'");
    }

    if (/^[A-Za-z0-9._/:@+-]+$/.test(s) && !s.startsWith("-")) return s;
    return "'" + s.replace(/'/g, "'\\''") + "'";
  }

  function _formatFlagArg(flag, rawVal, shell, opts) {
    const limpo = _limparEntradaCli(rawVal);
    if (limpo.startsWith("-")) {
      const flagLonga = flag === "-f" ? "--filtro" : flag === "-i" ? "--ignorar" : flag;
      if (shell === "ps") {
        return _quoteCliArg(flagLonga + "=" + limpo, "ps", opts);
      }
      return flagLonga + "=" + _quoteCliArg(limpo, shell, opts);
    }
    return flag + " " + _quoteCliArg(limpo, shell, opts);
  }

  function _sanitizarUriParaCli(raw) {
    const limpo = _limparEntradaCli(raw);
    if (!limpo) return "";
    return _extrairSenhaUriSsh(limpo).uriLimpa;
  }

  function _sanitizarUrlHttpParaCli(raw) {
    const limpo = _limparEntradaCli(raw);
    if (!limpo) return "";
    try {
      const u = new URL(limpo);
      if (u.username || u.password) {
        u.username = "";
        u.password = "";
        return u.href;
      }
      return limpo;
    } catch (_) {
      return limpo.replace(/^(https?:\/\/)[^/@\s]+@/i, "$1");
    }
  }

  function atualizarCliPreview() {
    const codeEl = document.getElementById("cli-preview-code");
    const copyBtn = document.getElementById("cli-copy-btn");
    if (!codeEl) return;

    const shell = estado.cliShell === "ps" ? "ps" : "bash";
    const partes = ["safepatch", "comparar"];

    const baseVal = _sanitizarUriParaCli((document.getElementById("cmp-base") || {}).value);
    const alvoVal = _sanitizarUriParaCli((document.getElementById("cmp-alvo") || {}).value);
    const pBase = _limparEntradaCli((document.getElementById("cmp-perfil-base") || {}).value);
    const pAlvo = _limparEntradaCli((document.getElementById("cmp-perfil-alvo") || {}).value);
    const repoGit = _limparEntradaCli((document.getElementById("cmp-repo-git") || {}).value);
    const urlGit = _sanitizarUrlHttpParaCli((document.getElementById("cmp-url-git") || {}).value);
    const chaveSsh = _limparEntradaCli((document.getElementById("cmp-ssh-chave") || {}).value);
    const portaSsh = _limparEntradaCli((document.getElementById("cmp-ssh-porta") || {}).value);
    const filtros = listaPorVirgula((document.getElementById("cmp-filtros") || {}).value);
    const ignorar = listaPorVirgula((document.getElementById("cmp-ignorar") || {}).value);
    const comCommits = Boolean((document.getElementById("cmp-com-commits") || {}).checked);
    const analisarRisco = (document.getElementById("cmp-analise-risco") || {}).checked !== false;
    const semCfr = Boolean((document.getElementById("cmp-sem-cfr") || {}).checked);
    const semLinhas = Boolean((document.getElementById("cmp-sem-linhas") || {}).checked);
    const sshEstrito = Boolean((document.getElementById("cmp-ssh-estrito") || {}).checked);

    for (const f of filtros) partes.push(_formatFlagArg("-f", f, shell));
    for (const ig of ignorar) partes.push(_formatFlagArg("-i", ig, shell));
    if (pBase) partes.push(_formatFlagArg("--perfil-base", pBase, shell));
    if (pAlvo) partes.push(_formatFlagArg("--perfil-alvo", pAlvo, shell));
    if (chaveSsh) partes.push(_formatFlagArg("--chave-ssh", chaveSsh, shell, { permitirTil: true }));
    if (portaSsh) partes.push(_formatFlagArg("--porta-ssh", portaSsh, shell));
    if (sshEstrito) partes.push("--ssh-estrito");
    if (comCommits) partes.push("--com-commits");
    if (semLinhas) partes.push("--sem-commits-por-linha");
    if (repoGit) partes.push(_formatFlagArg("--repo-git", repoGit, shell, { permitirTil: true }));
    if (urlGit) partes.push(_formatFlagArg("--url-repo-git", urlGit, shell));
    if (!analisarRisco) partes.push("--sem-risco");
    if (semCfr) partes.push("--sem-cfr");
    if (estado.idioma === "en") partes.push("--idioma en-US");

    partes.push("--");
    partes.push(_quoteCliArg(baseVal || "<base>", shell, { permitirTil: true }));
    partes.push(_quoteCliArg(alvoVal || "<alvo>", shell, { permitirTil: true }));

    const cmdFinal = partes.join(" ");
    codeEl.textContent = cmdFinal;
    if (copyBtn) copyBtn.setAttribute("data-copy", cmdFinal);
  }

  document.querySelectorAll("[data-cli-shell]").forEach((btn) => {
    btn.addEventListener("click", () => {
      estado.cliShell = btn.getAttribute("data-cli-shell") === "ps" ? "ps" : "bash";
      document.querySelectorAll("[data-cli-shell]").forEach((b) => b.classList.toggle("active", b === btn));
      atualizarCliPreview();
    });
  });

  const cliCopyBtnEl = document.getElementById("cli-copy-btn");
  if (cliCopyBtnEl) {
    cliCopyBtnEl.addEventListener("click", async () => {
      const cmd = cliCopyBtnEl.getAttribute("data-copy") || "";
      if (!cmd) return;
      try {
        if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
          await navigator.clipboard.writeText(cmd);
          mostrarToast(tr("cli_copiado"), true);
        } else {
          mostrarToast(tr("cli_falha_copia"));
        }
      } catch (_) {
        mostrarToast(tr("cli_falha_copia"));
      }
    });
  }

  [
    "cmp-base", "cmp-alvo", "cmp-perfil-base", "cmp-perfil-alvo", "cmp-repo-git",
    "cmp-com-commits", "cmp-analise-risco", "cmp-usar-ssh", "cmp-filtros", "cmp-ignorar", "cmp-url-git",
    "cmp-ssh-chave", "cmp-ssh-porta", "cmp-sem-cfr", "cmp-sem-linhas", "cmp-ssh-estrito",
  ].forEach((idCampo) => {
    const elm = document.getElementById(idCampo);
    if (elm) {
      elm.addEventListener("input", atualizarCliPreview);
      elm.addEventListener("change", atualizarCliPreview);
    }
  });

  // --- Perfis SSH & UX Unificada ---
  function _obterPerfilPorNome(nome) {
    const n = String(nome || "").trim();
    if (!n) return null;
    return (estado.perfisSsh || []).find((p) => p && p.nome === n) || null;
  }

  function _perfilTemCredencial(p) {
    return Boolean(p && (p.senha_sessao_definida || p.env_definida || p.chave_ssh));
  }

  function _extrairCaminhoSemUri(raw) {
    const t = String(raw || "").trim();
    if (!t) return "";
    if (/^(?:ssh|sftp):\/\//i.test(t)) {
      try {
        const u = new URL(t);
        return u.pathname || "/";
      } catch (_) {}
    }
    const m = /^[^@\s]+@[^:\s]+:(.+)$/.exec(t);
    if (m) return m[1].trim();
    return t;
  }

  function atualizarEstadoSshComparador() {
    const boxEl = document.getElementById("cmp-ssh-box");
    const statusEl = document.getElementById("cmp-ssh-status");
    const usarEl = document.getElementById("cmp-usar-ssh");
    const baseEl = document.getElementById("cmp-base");
    const alvoEl = document.getElementById("cmp-alvo");
    const pBaseNome = ((document.getElementById("cmp-perfil-base") || {}).value || "").trim();
    const pAlvoNome = ((document.getElementById("cmp-perfil-alvo") || {}).value || "").trim();
    const ehSshBase = _ehUriSshTexto(baseEl ? baseEl.value : "");
    const ehSshAlvo = _ehUriSshTexto(alvoEl ? alvoEl.value : "");
    const temSsh = Boolean(pBaseNome || pAlvoNome || ehSshBase || ehSshAlvo);

    if (usarEl && temSsh && !usarEl.checked) {
      usarEl.checked = true;
    }
    if (boxEl) {
      boxEl.hidden = !(temSsh || (usarEl && usarEl.checked));
    }

    if (baseEl) {
      const pB = _obterPerfilPorNome(pBaseNome);
      baseEl.setAttribute(
        "placeholder",
        pB ? (pB.caminho_padrao || "/opt/app/app.jar") : "app-v1.jar, pasta/ ou usuario@host:/opt/app.jar"
      );
    }
    if (alvoEl) {
      const pA = _obterPerfilPorNome(pAlvoNome);
      alvoEl.setAttribute(
        "placeholder",
        pA ? (pA.caminho_padrao || "/opt/app/app.jar") : "app-v2.jar, src/main/java ou usuario@host:/opt/app.jar"
      );
    }

    if (!statusEl) return;
    const perfisSel = [pBaseNome, pAlvoNome].filter(Boolean).map(_obterPerfilPorNome).filter(Boolean);
    if (perfisSel.length > 0) {
      const prontos = perfisSel.every(_perfilTemCredencial);
      const nomes = perfisSel.map((p) => p.nome).join(", ");
      statusEl.textContent = tr(prontos ? "cmp_ssh_status_pronto" : "cmp_ssh_status_pendente", { detalhe: nomes });
      statusEl.className = "status-hint " + (prontos ? "ok" : "warn");
    } else {
      statusEl.textContent = tr("cmp_ssh_status_padrao");
      statusEl.className = "status-hint";
    }
  }

  function atualizarEstadoSshPublicar() {
    const statusEl = document.getElementById("pub-ssh-status");
    const pubRemEl = document.getElementById("pub-remoto");
    const pNome = ((document.getElementById("pub-perfil") || {}).value || "").trim();
    const perfil = _obterPerfilPorNome(pNome);
    if (pubRemEl) {
      pubRemEl.setAttribute(
        "placeholder",
        perfil ? ((perfil.caminho_padrao || "/opt/app").replace(/\/+$/, "") + "/app.jar") : "deploy@servidor:/opt/app/app.jar"
      );
    }
    if (!statusEl) return;
    if (perfil) {
      const pronto = _perfilTemCredencial(perfil);
      statusEl.textContent = tr(pronto ? "cmp_ssh_status_pronto" : "cmp_ssh_status_pendente", { detalhe: perfil.nome });
      statusEl.className = "status-hint " + (pronto ? "ok" : "warn");
    } else {
      statusEl.textContent = tr("pub_ssh_status_padrao");
      statusEl.className = "status-hint";
    }
  }

  ["cmp-base", "cmp-alvo"].forEach((idCampo) => {
    const cEl = document.getElementById(idCampo);
    if (cEl) cEl.addEventListener("input", atualizarEstadoSshComparador);
  });
  const cmpUsarSshEl = document.getElementById("cmp-usar-ssh");
  if (cmpUsarSshEl) cmpUsarSshEl.addEventListener("change", atualizarEstadoSshComparador);

  [["cmp-perfil-base", "cmp-base"], ["cmp-perfil-alvo", "cmp-alvo"]].forEach(([selId, inputId]) => {
    const selEl = document.getElementById(selId);
    if (selEl) {
      selEl.addEventListener("change", () => {
        const inpEl = document.getElementById(inputId);
        if (selEl.value && inpEl && _ehUriSshTexto(inpEl.value)) {
          inpEl.value = _extrairCaminhoSemUri(inpEl.value);
        }
        atualizarEstadoSshComparador();
        atualizarCliPreview();
      });
    }
  });

  const pubPerfilEl = document.getElementById("pub-perfil");
  if (pubPerfilEl) {
    pubPerfilEl.addEventListener("change", () => {
      const remEl = document.getElementById("pub-remoto");
      if (pubPerfilEl.value && remEl && _ehUriSshTexto(remEl.value)) {
        remEl.value = _extrairCaminhoSemUri(remEl.value);
      }
      atualizarEstadoSshPublicar();
    });
  }

  const btnLimparCmpSenha = document.getElementById("btn-limpar-cmp-senha");
  if (btnLimparCmpSenha) {
    btnLimparCmpSenha.addEventListener("click", () => {
      const snEl = document.getElementById("cmp-ssh-senha");
      if (snEl) snEl.value = "";
    });
  }

  function preencherSelectoresPerfis() {
    const selects = ["cmp-perfil-base", "cmp-perfil-alvo", "pub-perfil", "nav-ssh-perfil"];
    for (const sid of selects) {
      const sel = document.getElementById(sid);
      if (!sel) continue;
      const atual = sel.value;
      limpar(sel);
      sel.appendChild(el("option", { value: "", textContent: tr("perfil_nenhum") }));
      for (const p of estado.perfisSsh) {
        const rotulo = p.nome + " (" + (p.usuario || "") + "@" + p.host + ":" + p.porta + (p.caminho_padrao || "/") + ")";
        sel.appendChild(el("option", { value: p.nome, textContent: rotulo }));
      }
      if (atual && estado.perfisSsh.some((p) => p.nome === atual)) sel.value = atual;
    }
    atualizarEstadoSshComparador();
    atualizarEstadoSshPublicar();
  }

  function renderizarTabelaPerfis() {
    const tbody = document.getElementById("perfis-tbody");
    const vazioEl = document.getElementById("perfis-vazio");
    if (!tbody) return;
    limpar(tbody);
    const lista = estado.perfisSsh || [];
    if (vazioEl) vazioEl.hidden = lista.length > 0;

    for (const p of lista) {
      const badges = [
        el("span", {
          className: "badge" + (p.ssh_estrito ? " ok" : ""),
          textContent: p.ssh_estrito ? "StrictHostKey: ON" : "HostKey: accept-new",
        }),
      ];
      if (p.senha_sessao_definida) {
        badges.push(el("span", { className: "badge ok", textContent: tr("perfil_sessao_ok") }));
      }
      if (p.chave_ssh) {
        badges.push(el("span", { className: "badge ok", textContent: "key: " + p.chave_ssh }));
      }
      if (p.env_senha) {
        badges.push(
          el("span", {
            className: "badge" + (p.env_definida ? " ok" : ""),
            textContent: p.env_senha + " (" + tr(p.env_definida ? "perfil_env_ok" : "perfil_env_ausente") + ")",
          })
        );
      }
      if (!_perfilTemCredencial(p)) {
        badges.push(el("span", { className: "badge", textContent: tr("perfil_sem_credencial") }));
      }

      const btnBase = el("button", { type: "button", className: "btn btn-secondary btn-sm", textContent: tr("perfil_usar_base") });
      btnBase.addEventListener("click", () => {
        const s = document.getElementById("cmp-perfil-base");
        const baseInp = document.getElementById("cmp-base");
        if (s) s.value = p.nome;
        if (baseInp && _ehUriSshTexto(baseInp.value)) baseInp.value = _extrairCaminhoSemUri(baseInp.value);
        atualizarEstadoSshComparador();
        atualizarCliPreview();
        const cmpTab = document.querySelector('.tab-btn[data-tab="comparador"]');
        if (cmpTab) cmpTab.click();
      });

      const btnAlvo = el("button", { type: "button", className: "btn btn-secondary btn-sm", textContent: tr("perfil_usar_alvo") });
      btnAlvo.addEventListener("click", () => {
        const s = document.getElementById("cmp-perfil-alvo");
        const alvoInp = document.getElementById("cmp-alvo");
        if (s) s.value = p.nome;
        if (alvoInp && _ehUriSshTexto(alvoInp.value)) alvoInp.value = _extrairCaminhoSemUri(alvoInp.value);
        atualizarEstadoSshComparador();
        atualizarCliPreview();
        const cmpTab = document.querySelector('.tab-btn[data-tab="comparador"]');
        if (cmpTab) cmpTab.click();
      });

      const btnPub = el("button", { type: "button", className: "btn btn-secondary btn-sm", textContent: tr("perfil_usar_pub") });
      btnPub.addEventListener("click", () => {
        const s = document.getElementById("pub-perfil");
        const remInp = document.getElementById("pub-remoto");
        if (s) s.value = p.nome;
        if (remInp && _ehUriSshTexto(remInp.value)) remInp.value = _extrairCaminhoSemUri(remInp.value);
        atualizarEstadoSshPublicar();
        const pubTab = document.querySelector('.tab-btn[data-tab="publicar"]');
        if (pubTab) pubTab.click();
      });

      const btnEdit = el("button", { type: "button", className: "btn btn-ghost btn-sm", textContent: tr("perfil_editar") });
      btnEdit.addEventListener("click", () => {
        document.getElementById("perfil-nome").value = p.nome || "";
        document.getElementById("perfil-host").value = p.host || "";
        document.getElementById("perfil-usuario").value = p.usuario || "";
        document.getElementById("perfil-porta").value = String(p.porta || 22);
        document.getElementById("perfil-caminho").value = p.caminho_padrao || "";
        document.getElementById("perfil-chave").value = p.chave_ssh || "";
        document.getElementById("perfil-env-senha").value = p.env_senha || "";
        document.getElementById("perfil-descricao").value = p.descricao || "";
        document.getElementById("perfil-ssh-estrito").checked = Boolean(p.ssh_estrito);
        const snPerf = document.getElementById("perfil-senha-sessao");
        if (snPerf) snPerf.value = "";
      });

      const acoes = [btnBase, btnAlvo, btnPub];
      if (p.senha_sessao_definida) {
        const btnClrPwd = el("button", { type: "button", className: "btn btn-ghost btn-sm", textContent: tr("perfil_limpar_senha") });
        btnClrPwd.addEventListener("click", async () => {
          try {
            const resp = await apiPost("/api/perfis-ssh/senha-sessao", { nome: p.nome, senha: "" });
            estado.perfisSsh = resp.perfis || [];
            preencherSelectoresPerfis();
            renderizarTabelaPerfis();
            mostrarToast(tr("perfil_senha_limpa_ok", { nome: p.nome }), true);
          } catch (err) {
            mostrarToast(err.message);
          }
        });
        acoes.push(btnClrPwd);
      }
      acoes.push(btnEdit);

      const btnRem = el("button", { type: "button", className: "btn btn-danger btn-sm", textContent: tr("perfil_remover") });
      btnRem.addEventListener("click", async () => {
        try {
          const resp = await apiPost("/api/perfis-ssh/remover", { nome: p.nome });
          estado.perfisSsh = resp.perfis || [];
          preencherSelectoresPerfis();
          renderizarTabelaPerfis();
          mostrarToast(tr("perfil_removido_ok", { nome: p.nome }), true);
        } catch (err) {
          mostrarToast(err.message);
        }
      });
      acoes.push(btnRem);

      tbody.appendChild(
        el("tr", null, [
          el("td", null, [
            el("strong", { textContent: p.nome }),
            p.descricao ? el("div", { className: "muted-small", textContent: p.descricao }) : null,
          ]),
          el("td", null, el("code", { textContent: (p.usuario || "") + "@" + p.host + ":" + p.porta + (p.caminho_padrao || "/") })),
          el("td", null, el("div", { className: "badges" }, badges)),
          el("td", null, el("div", { className: "perfil-actions" }, acoes)),
        ])
      );
    }
  }

  async function carregarPerfisSsh() {
    try {
      const dados = await apiPost("/api/perfis-ssh/listar", {});
      estado.perfisSsh = dados.perfis || [];
      preencherSelectoresPerfis();
      renderizarTabelaPerfis();
    } catch (_) {}
  }

  const formPerfilEl = document.getElementById("form-perfil-ssh");
  if (formPerfilEl) {
    formPerfilEl.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const btn = document.getElementById("btn-perfil-salvar");
      if (btn) btn.disabled = true;
      try {
        const portaNum = Number(document.getElementById("perfil-porta").value || 22);
        const nomePerfil = document.getElementById("perfil-nome").value.trim();
        const snPerfEl = document.getElementById("perfil-senha-sessao");
        const senhaSessao = snPerfEl ? snPerfEl.value : "";

        let resp = await apiPost("/api/perfis-ssh/salvar", {
          nome: nomePerfil,
          host: document.getElementById("perfil-host").value.trim(),
          usuario: document.getElementById("perfil-usuario").value.trim(),
          porta: portaNum,
          caminho_padrao: document.getElementById("perfil-caminho").value.trim() || null,
          chave_ssh: document.getElementById("perfil-chave").value.trim() || null,
          env_senha: document.getElementById("perfil-env-senha").value.trim() || null,
          descricao: document.getElementById("perfil-descricao").value.trim() || null,
          ssh_estrito: Boolean((document.getElementById("perfil-ssh-estrito") || {}).checked),
        });

        let ativouSenhaSessao = false;
        if (senhaSessao) {
          resp = await apiPost("/api/perfis-ssh/senha-sessao", {
            nome: nomePerfil,
            senha: senhaSessao,
          });
          ativouSenhaSessao = true;
          if (snPerfEl) snPerfEl.value = "";
        }

        estado.perfisSsh = resp.perfis || [];
        preencherSelectoresPerfis();
        renderizarTabelaPerfis();
        mostrarToast(
          tr(ativouSenhaSessao ? "perfil_salvo_com_senha_ok" : "perfil_salvo_ok", { nome: nomePerfil }),
          true
        );
      } catch (err) {
        mostrarToast(err.message);
      } finally {
        if (btn) btn.disabled = false;
      }
    });
  }

  const btnPerfilLimparEl = document.getElementById("btn-perfil-limpar");
  if (btnPerfilLimparEl) {
    btnPerfilLimparEl.addEventListener("click", () => {
      ["perfil-nome", "perfil-host", "perfil-usuario", "perfil-caminho", "perfil-senha-sessao", "perfil-chave", "perfil-env-senha", "perfil-descricao"].forEach((id) => {
        const elm = document.getElementById(id);
        if (elm) elm.value = "";
      });
      const portaEl = document.getElementById("perfil-porta");
      if (portaEl) portaEl.value = "22";
      const estEl = document.getElementById("perfil-ssh-estrito");
      if (estEl) estEl.checked = false;
    });
  }

  // --- Inicialização de Estado ---
  function atualizarTextoResumoAmbiente() {
    const summaryBtn = document.getElementById("env-summary-btn");
    if (!summaryBtn || !estado.envResumo) return;
    const { ok, total } = estado.envResumo;
    summaryBtn.textContent = tr("env_status_btn", { ok, total });
    summaryBtn.classList.toggle("ok", ok === total);
  }

  function fecharEnvPopover() {
    const popover = document.getElementById("env-popover");
    const summaryBtn = document.getElementById("env-summary-btn");
    if (popover) popover.hidden = true;
    if (summaryBtn) summaryBtn.setAttribute("aria-expanded", "false");
  }

  function renderizarAmbientePopover(amb) {
    const items = [
      ["Java", amb.java_disponivel],
      ["CFR", amb.cfr_disponivel],
      ["Git", amb.git_disponivel],
      ["SSH", amb.openssh_disponivel || amb.paramiko_disponivel],
      ["Paramiko", amb.paramiko_disponivel],
    ];
    let ok = 0;
    const popover = document.getElementById("env-popover");
    if (popover) limpar(popover);
    for (const [nome, disponivel] of items) {
      const ativo = Boolean(disponivel);
      if (ativo) ok += 1;
      if (popover) {
        popover.appendChild(
          el("div", { className: "env-row" }, [
            el("span", { className: "env-row-name", textContent: nome }),
            el("span", {
              className: "badge" + (ativo ? " ok" : ""),
              textContent: ativo ? "OK" : "N/D",
            }),
          ])
        );
      }
    }
    estado.envResumo = { ok, total: items.length };
    atualizarTextoResumoAmbiente();
  }

  const envSummaryBtnEl = document.getElementById("env-summary-btn");
  const envPopoverEl = document.getElementById("env-popover");
  if (envSummaryBtnEl && envPopoverEl) {
    envSummaryBtnEl.addEventListener("click", (ev) => {
      if (ev && typeof ev.stopPropagation === "function") ev.stopPropagation();
      const abrir = Boolean(envPopoverEl.hidden);
      envPopoverEl.hidden = !abrir;
      envSummaryBtnEl.setAttribute("aria-expanded", abrir ? "true" : "false");
      if (abrir) atualizarTextoResumoAmbiente();
    });
  }

  if (typeof document.addEventListener === "function") {
    document.addEventListener("click", (ev) => {
      if (!envPopoverEl || envPopoverEl.hidden) return;
      const tgt = ev && ev.target;
      if (tgt && typeof tgt.closest === "function" && tgt.closest(".env-wrap")) {
        return;
      }
      fecharEnvPopover();
    });
    document.addEventListener("keydown", (ev) => {
      if (ev && ev.key === "Escape" && envPopoverEl && !envPopoverEl.hidden) {
        fecharEnvPopover();
      }
    });
  }

  function inicializarAmbiente() {
    const scriptInit = document.getElementById("safepatch-init");
    if (!scriptInit) return;
    try {
      const dados = JSON.parse(scriptInit.textContent || "{}");
      const amb = dados.ambiente || {};
      const verEl = document.getElementById("app-version");
      if (amb.versao && verEl) verEl.textContent = "v" + amb.versao;

      renderizarAmbientePopover(amb);

      if (Array.isArray(dados.perfis_ssh)) {
        estado.perfisSsh = dados.perfis_ssh;
        preencherSelectoresPerfis();
        renderizarTabelaPerfis();
      }

      const ini = dados.iniciais || {};
      if (ini.idioma && !lerPreferenciaLocal("safepatch_ui_lang", "")) {
        estado.idioma = String(ini.idioma).toLowerCase().startsWith("en") ? "en" : "pt";
      }
      if (ini.base) document.getElementById("cmp-base").value = ini.base;
      if (ini.alvo) document.getElementById("cmp-alvo").value = ini.alvo;
      aplicarIdiomaUI();
      atualizarTextoResumoAmbiente();
      if (ini.auto_comparar) {
        iniciarComparacao();
      }
    } catch (_) {
      aplicarIdiomaUI();
    }
  }

  // --- Navegação por Abas ---
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const alvo = btn.getAttribute("data-tab");
      document.querySelectorAll(".tab-btn").forEach((b) => b.classList.toggle("active", b === btn));
      document.querySelectorAll(".tab-panel").forEach((p) => {
        p.hidden = p.id !== "tab-" + alvo;
      });
      if (alvo === "auditoria") carregarAuditoria();
      if (alvo === "perfis") carregarPerfisSsh();
    });
  });

  const btnInvEl = document.getElementById("btn-inverter");
  if (btnInvEl) {
    btnInvEl.addEventListener("click", () => {
      const baseEl = document.getElementById("cmp-base");
      const alvoEl = document.getElementById("cmp-alvo");
      const pBaseEl = document.getElementById("cmp-perfil-base");
      const pAlvoEl = document.getElementById("cmp-perfil-alvo");
      const tmp = baseEl.value;
      baseEl.value = alvoEl.value;
      alvoEl.value = tmp;
      if (pBaseEl && pAlvoEl) {
        const tmpP = pBaseEl.value;
        pBaseEl.value = pAlvoEl.value;
        pAlvoEl.value = tmpP;
      }
      atualizarEstadoSshComparador();
      atualizarCliPreview();
    });
  }

  // --- Comparação ---
  function listaPorVirgula(val) {
    return (val || "")
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
  }

  async function iniciarComparacao() {
    const baseEl = document.getElementById("cmp-base");
    const alvoEl = document.getElementById("cmp-alvo");
    const senhaCmpEl = document.getElementById("cmp-ssh-senha");
    const pBase = ((document.getElementById("cmp-perfil-base") || {}).value || "").trim() || null;
    const pAlvo = ((document.getElementById("cmp-perfil-alvo") || {}).value || "").trim() || null;

    const extrBase = _extrairSenhaUriSsh(baseEl.value);
    const extrAlvo = _extrairSenhaUriSsh(alvoEl.value);
    if (extrBase.senhaEmbutida) {
      baseEl.value = pBase ? _extrairCaminhoSemUri(extrBase.uriLimpa) : extrBase.uriLimpa;
      if (senhaCmpEl && !senhaCmpEl.value) senhaCmpEl.value = extrBase.senhaEmbutida;
    } else if (pBase && _ehUriSshTexto(baseEl.value)) {
      baseEl.value = _extrairCaminhoSemUri(baseEl.value);
    }
    if (extrAlvo.senhaEmbutida) {
      alvoEl.value = pAlvo ? _extrairCaminhoSemUri(extrAlvo.uriLimpa) : extrAlvo.uriLimpa;
      if (senhaCmpEl && !senhaCmpEl.value) senhaCmpEl.value = extrAlvo.senhaEmbutida;
    } else if (pAlvo && _ehUriSshTexto(alvoEl.value)) {
      alvoEl.value = _extrairCaminhoSemUri(alvoEl.value);
    }

    const caminhoBase = baseEl.value.trim();
    const caminhoAlvo = alvoEl.value.trim();
    if ((!caminhoBase && !pBase) || (!caminhoAlvo && !pAlvo)) {
      mostrarToast(tr("msg_informe_base_alvo"));
      return;
    }

    const senhaDigitada = senhaCmpEl ? senhaCmpEl.value : "";
    const senhaEnviar = senhaDigitada || extrBase.senhaEmbutida || extrAlvo.senhaEmbutida || null;

    const btn = document.getElementById("btn-comparar");
    const progCard = document.getElementById("comp-progresso");
    const progMsg = document.getElementById("comp-progresso-msg");
    const progPct = document.getElementById("comp-progresso-pct");
    const progBar = document.getElementById("comp-progresso-bar");

    btn.disabled = true;
    progCard.hidden = false;
    progMsg.textContent = "Iniciando...";
    progPct.textContent = "0%";
    progBar.style.width = "4%";

    try {
      const analisarRiscoEl = document.getElementById("cmp-analise-risco");
      const semRisco = analisarRiscoEl ? !analisarRiscoEl.checked : false;
      const resp = await apiPost("/api/comparar", {
        caminho_base: caminhoBase,
        caminho_alvo: caminhoAlvo,
        perfil_ssh_base: pBase,
        perfil_ssh_alvo: pAlvo,
        filtros: listaPorVirgula(document.getElementById("cmp-filtros").value),
        ignorar: listaPorVirgula(document.getElementById("cmp-ignorar").value),
        analisar_risco: !semRisco,
        desativar_risco: semRisco,
        desativar_cfr: Boolean((document.getElementById("cmp-sem-cfr") || {}).checked),
        incluir_commits: document.getElementById("cmp-com-commits").checked,
        desativar_commits_por_linha: document.getElementById("cmp-sem-linhas").checked,
        limite_commits: Number(document.getElementById("cmp-limite-commits").value || 5),
        caminho_repo_git: document.getElementById("cmp-repo-git").value.trim() || null,
        url_repo_git: document.getElementById("cmp-url-git").value.trim() || null,
        chave_ssh: document.getElementById("cmp-ssh-chave").value.trim() || null,
        porta_ssh: document.getElementById("cmp-ssh-porta").value.trim() || null,
        senha_ssh: senhaEnviar,
        senha_ssh_base: senhaDigitada || extrBase.senhaEmbutida || null,
        senha_ssh_alvo: senhaDigitada || extrAlvo.senhaEmbutida || null,
        ssh_estrito: Boolean((document.getElementById("cmp-ssh-estrito") || {}).checked),
        idioma: estado.idioma === "en" ? "en-US" : "pt-BR",
      });

      const relatorio = await consumirStreamTarefa(resp.job_id, (evt) => {
        const pct = Math.max(0, Math.min(100, Number(evt.percentual || 0)));
        progMsg.textContent = evt.mensagem || evt.etapa || "Processando...";
        progPct.textContent = Math.round(pct) + "%";
        progBar.style.width = pct + "%";
      });

      estado.relatorio = relatorio;
      estado.sessionId = relatorio ? relatorio.session_id : null;
      estado.categoriaFiltro = "todos";
      estado.riscoFiltro = "todos";
      estado.arquivoSelecionado = null;
      estado.pastasColapsadas = new Set();
      renderizarRelatorio(relatorio);
      mostrarToast(tr("msg_cmp_ok"), true);
    } catch (err) {
      mostrarToast(err.message || "Falha ao comparar pacotes.");
    } finally {
      btn.disabled = false;
      progCard.hidden = true;
    }
  }

  document.getElementById("form-comparar").addEventListener("submit", (ev) => {
    ev.preventDefault();
    iniciarComparacao();
  });

  function definirValorEl(id, valor) {
    const node = document.getElementById(id);
    if (node) node.value = valor;
  }

  function definirCheckEl(id, marcado) {
    const node = document.getElementById(id);
    if (node) node.checked = Boolean(marcado);
  }

  function definirOcultoEl(id, oculto) {
    const node = document.getElementById(id);
    if (node) node.hidden = Boolean(oculto);
  }

  function limparElPorId(id) {
    const node = document.getElementById(id);
    if (node) limpar(node);
  }

  function resetarComparador() {
    for (const id of [
      "cmp-base",
      "cmp-alvo",
      "cmp-perfil-base",
      "cmp-perfil-alvo",
      "cmp-repo-git",
      "cmp-filtros",
      "cmp-ignorar",
      "cmp-url-git",
      "cmp-ssh-senha",
      "cmp-ssh-chave",
      "cmp-ssh-porta",
      "file-search",
    ]) {
      definirValorEl(id, "");
    }
    definirValorEl("cmp-limite-commits", "5");

    definirCheckEl("cmp-com-commits", false);
    definirCheckEl("cmp-analise-risco", true);
    definirCheckEl("cmp-usar-ssh", false);
    definirCheckEl("cmp-sem-cfr", false);
    definirCheckEl("cmp-sem-linhas", false);
    definirCheckEl("cmp-ssh-estrito", false);

    estado.relatorio = null;
    estado.sessionId = null;
    estado.arquivoSelecionado = null;
    estado.categoriaFiltro = "todos";
    estado.riscoFiltro = "todos";
    estado.pastasColapsadas = new Set();

    definirOcultoEl("comp-progresso", true);
    definirOcultoEl("comp-resultados", true);
    definirOcultoEl("cmp-collapsed-bar", true);
    definirOcultoEl("inspector-content", true);
    definirOcultoEl("blame-popover", true);
    definirOcultoEl("comp-risco-painel", true);
    definirOcultoEl("deps-box", true);
    definirOcultoEl("form-comparar", false);
    definirOcultoEl("inspector-empty", false);

    const resumoCmpEl = document.getElementById("cmp-collapsed-resumo");
    if (resumoCmpEl) resumoCmpEl.textContent = "";
    const resBaseEl = document.getElementById("res-base");
    if (resBaseEl) resBaseEl.textContent = "-";
    const resAlvoEl = document.getElementById("res-alvo");
    if (resAlvoEl) resAlvoEl.textContent = "-";

    for (const id of [
      "file-tree",
      "file-list",
      "deps-tbody",
      "insp-achados",
      "insp-commits",
      "insp-diff-box",
    ]) {
      limparElPorId(id);
    }

    document.querySelectorAll(".cat-btn").forEach((b) => {
      b.classList.toggle("active", b.getAttribute("data-cat") === "todos");
    });
    document.querySelectorAll(".risk-pill").forEach((b) => {
      b.classList.toggle("active", b.getAttribute("data-risco") === "todos");
    });

    atualizarEstadoSshComparador();
    atualizarCliPreview();
    mostrarToast(tr("msg_cmp_limpo"), true);

    const baseEl = document.getElementById("cmp-base");
    if (baseEl && typeof baseEl.focus === "function") baseEl.focus();
  }

  function resetarPublicacao() {
    for (const id of [
      "pub-perfil",
      "pub-local",
      "pub-remoto",
      "pub-ssh-senha",
      "pub-ssh-chave",
      "pub-ssh-porta",
    ]) {
      definirValorEl(id, "");
    }
    definirCheckEl("pub-backup", true);
    definirCheckEl("pub-verify", true);
    definirCheckEl("pub-ssh-estrito", false);

    definirOcultoEl("pub-progresso", true);
    const pubResEl = document.getElementById("pub-resultado");
    if (pubResEl) {
      pubResEl.hidden = true;
      if (
        typeof pubResEl.querySelectorAll === "function" &&
        pubResEl.querySelectorAll("[id]").length === 0
      ) {
        limpar(pubResEl);
      }
    }

    estado.previewDeployPendente = null;
    atualizarEstadoSshPublicar();
    mostrarToast(tr("msg_pub_limpo"), true);

    const localEl = document.getElementById("pub-local");
    if (localEl && typeof localEl.focus === "function") localEl.focus();
  }

  const btnCmpExpandEl = document.getElementById("btn-cmp-expand");
  if (btnCmpExpandEl) {
    btnCmpExpandEl.addEventListener("click", () => {
      definirOcultoEl("form-comparar", false);
      definirOcultoEl("cmp-collapsed-bar", true);
      const baseEl = document.getElementById("cmp-base");
      if (baseEl && typeof baseEl.focus === "function") baseEl.focus();
    });
  }

  for (const resetBtnId of ["btn-cmp-reset", "btn-cmp-reset-top"]) {
    const resetBtn = document.getElementById(resetBtnId);
    if (resetBtn) {
      resetBtn.addEventListener("click", resetarComparador);
    }
  }

  const btnPubResetEl = document.getElementById("btn-pub-reset");
  if (btnPubResetEl) {
    btnPubResetEl.addEventListener("click", resetarPublicacao);
  }

  function renderizarRelatorio(rel) {
    if (!rel) return;
    document.getElementById("comp-resultados").hidden = false;
    const baseNome = rel.metadados.pacote_base || "-";
    const alvoNome = rel.metadados.pacote_alvo || "-";
    document.getElementById("res-base").textContent = baseNome;
    document.getElementById("res-alvo").textContent = alvoNome;
    const resumoCmpEl = document.getElementById("cmp-collapsed-resumo");
    if (resumoCmpEl) {
      resumoCmpEl.textContent = baseNome + "  \u2194  " + alvoNome;
    }
    const formCmpEl = document.getElementById("form-comparar");
    const barCmpEl = document.getElementById("cmp-collapsed-bar");
    if (formCmpEl && barCmpEl) {
      formCmpEl.hidden = true;
      barCmpEl.hidden = false;
    }

    const t = rel.totais || {};
    document.getElementById("st-mod").textContent = String(t.modificados || 0);
    document.getElementById("st-add").textContent = String(t.adicionados || 0);
    document.getElementById("st-rem").textContent = String(t.removidos || 0);
    document.getElementById("st-inalt").textContent = String(t.inalterados || 0);
    document.getElementById("st-total").textContent = String((t.modificados || 0) + (t.adicionados || 0) + (t.removidos || 0));

    const riscoPainel = document.getElementById("comp-risco-painel");
    const stRisco = document.getElementById("st-risco");
    const stRiscoBox = document.getElementById("st-risco-box");
    stRiscoBox.className = "stat-card stat-risco";

    if (rel.risco) {
      riscoPainel.hidden = false;
      const nivel = nivelRiscoSeguro(rel.risco.nivel_geral || "nenhum");
      stRisco.textContent = nivel.toUpperCase();
      stRiscoBox.classList.add("risco-" + nivel);
      document.getElementById("risco-subtitulo").textContent =
        "Análise profunda Java: " + (rel.risco.analise_profunda_executada ? "Ativa" : "Desativada");
      const totaisRisco = rel.risco.totais_por_nivel || {};
      document.getElementById("cnt-critico").textContent = String(totaisRisco.critico || 0);
      document.getElementById("cnt-alto").textContent = String(totaisRisco.alto || 0);
      document.getElementById("cnt-medio").textContent = String(totaisRisco.medio || 0);
      document.getElementById("cnt-baixo").textContent = String(totaisRisco.baixo || 0);

      const deps = rel.risco.dependencias || [];
      const depsBox = document.getElementById("deps-box");
      const depsBody = document.getElementById("deps-tbody");
      limpar(depsBody);
      if (deps.length > 0) {
        depsBox.hidden = false;
        document.getElementById("deps-count").textContent = String(deps.length);
        for (const d of deps) {
          const dNivel = nivelRiscoSeguro(d.nivel_risco);
          depsBody.appendChild(
            el("tr", null, [
              el("td", null, el("code", { textContent: d.caminho_alvo || d.caminho_base || "" })),
              el("td", { textContent: d.status || "" }),
              el("td", { textContent: d.versao_base || "-" }),
              el("td", { textContent: d.versao_alvo || "-" }),
              el("td", { textContent: d.tipo_bump || "-" }),
              el("td", null, el("span", { className: "tag risco-" + dNivel, textContent: dNivel.toUpperCase() })),
            ])
          );
        }
      } else {
        depsBox.hidden = true;
      }
    } else {
      riscoPainel.hidden = true;
      stRisco.textContent = "N/A";
    }

    document.getElementById("inspector-empty").hidden = false;
    document.getElementById("inspector-content").hidden = true;
    renderizarListaArquivos();
  }

  function coletarArquivosFiltrados() {
    const rel = estado.relatorio;
    if (!rel) return { itens: [], totalGeral: 0 };

    const todos = [];
    for (const m of rel.modificados || []) todos.push({ ...m, categoria: "modificados", status: "modificado" });
    for (const a of rel.adicionados || []) todos.push({ ...a, categoria: "adicionados", status: "adicionado" });
    for (const r of rel.removidos || []) todos.push({ ...r, categoria: "removidos", status: "removido" });
    for (const inalt of rel.inalterados || []) todos.push({ caminho: inalt, categoria: "inalterados", status: "inalterado" });

    const busca = ((document.getElementById("file-search") || {}).value || "").trim().toLowerCase();
    const filtrados = todos.filter((item) => {
      if (estado.categoriaFiltro !== "todos" && item.categoria !== estado.categoriaFiltro) return false;
      if (estado.riscoFiltro !== "todos") {
        const nivelItem = (item.risco && item.risco.nivel) || "nenhum";
        if (nivelItem !== estado.riscoFiltro) return false;
      }
      if (busca && !String(item.caminho || "").toLowerCase().includes(busca)) return false;
      return true;
    });
    return { itens: filtrados, totalGeral: todos.length };
  }

  function _rotuloStatus(st) {
    return st === "modificado" ? "[~]" : st === "adicionado" ? "[+]" : st === "removido" ? "[-]" : "[=]";
  }

  function renderizarListaArquivos() {
    const { itens, totalGeral } = coletarArquivosFiltrados();
    const countEl = document.getElementById("file-count-label");
    if (countEl) {
      countEl.textContent = tr("arquivos_exibidos", { visiveis: itens.length, total: totalGeral });
    }

    const treeEl = document.getElementById("file-tree");
    const listEl = document.getElementById("file-list");
    const usarArvore = estado.viewMode === "tree" && ARVORE_MOD && treeEl;

    if (treeEl) treeEl.hidden = !usarArvore;
    if (listEl) listEl.hidden = usarArvore;

    if (usarArvore) {
      const arvore = ARVORE_MOD.construirArvoreArquivos(itens);
      ARVORE_MOD.renderizarArvoreDOM(treeEl, arvore, {
        el,
        pastasColapsadas: estado.pastasColapsadas,
        arquivoSelecionado: estado.arquivoSelecionado,
        textoVazio: tr("arvore_vazia"),
        statusLabel: _rotuloStatus,
        onTogglePasta: (caminhoPasta) => {
          if (estado.pastasColapsadas.has(caminhoPasta)) estado.pastasColapsadas.delete(caminhoPasta);
          else estado.pastasColapsadas.add(caminhoPasta);
          renderizarListaArquivos();
        },
        onSelectArquivo: (item) => selecionarArquivo(item),
      });
      return;
    }

    if (!listEl) return;
    limpar(listEl);
    if (itens.length === 0) {
      listEl.appendChild(el("li", { className: "empty-state", textContent: tr("arvore_vazia") }));
      return;
    }
    for (const item of itens) {
      const st = item.status || "modificado";
      const rNivel = (item.risco && item.risco.nivel) || "nenhum";
      const rowChildren = [
        el("span", { className: "st-tag st-" + st, textContent: _rotuloStatus(st) }),
        el("span", { className: "tree-file-name", textContent: item.caminho, title: item.caminho }),
      ];
      if (rNivel !== "nenhum") {
        rowChildren.push(el("span", { className: "tag tag-sm risco-" + rNivel, textContent: rNivel.toUpperCase() }));
      }
      const btn = el(
        "button",
        {
          type: "button",
          className: "file-row-btn" + (estado.arquivoSelecionado === item.caminho ? " active" : ""),
        },
        rowChildren
      );
      btn.addEventListener("click", () => selecionarArquivo(item));
      listEl.appendChild(el("li", null, btn));
    }
  }

  const btnTreeEl = document.getElementById("btn-view-tree");
  const btnListEl = document.getElementById("btn-view-list");
  if (btnTreeEl && btnListEl) {
    btnTreeEl.addEventListener("click", () => {
      estado.viewMode = "tree";
      btnTreeEl.classList.add("active");
      btnListEl.classList.remove("active");
      renderizarListaArquivos();
    });
    btnListEl.addEventListener("click", () => {
      estado.viewMode = "list";
      btnListEl.classList.add("active");
      btnTreeEl.classList.remove("active");
      renderizarListaArquivos();
    });
  }

  document.querySelectorAll(".cat-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      estado.categoriaFiltro = btn.getAttribute("data-cat") || "todos";
      document.querySelectorAll(".cat-btn").forEach((b) => b.classList.toggle("active", b === btn));
      renderizarListaArquivos();
    });
  });

  document.querySelectorAll(".risk-pill").forEach((btn) => {
    btn.addEventListener("click", () => {
      estado.riscoFiltro = btn.getAttribute("data-risco") || "todos";
      document.querySelectorAll(".risk-pill").forEach((b) => b.classList.toggle("active", b === btn));
      renderizarListaArquivos();
    });
  });

  const fileSearchEl = document.getElementById("file-search");
  if (fileSearchEl) {
    fileSearchEl.addEventListener("input", renderizarListaArquivos);
  }

  async function selecionarArquivo(item) {
    estado.arquivoSelecionado = item.caminho;
    renderizarListaArquivos();
    if (!estado.sessionId) return;

    try {
      const dados = await apiPost("/api/diff", {
        session_id: estado.sessionId,
        caminho: item.caminho,
      });
      renderizarInspetor(dados, item);
    } catch (err) {
      mostrarToast("Erro ao carregar diff: " + err.message);
    }
  }

  function renderizarInspetor(dados, itemResumo) {
    document.getElementById("inspector-empty").hidden = true;
    document.getElementById("inspector-content").hidden = false;
    document.getElementById("insp-caminho").textContent = dados.caminho;

    const metaBits = [String(dados.status || "").toUpperCase()];
    if (itemResumo && itemResumo.delta_formatado) metaBits.push("Delta: " + itemResumo.delta_formatado);
    const origem = dados.caminho_origem || (itemResumo && itemResumo.alvo && itemResumo.alvo.caminho_origem) || (itemResumo && itemResumo.caminho_origem);
    if (origem && origem !== dados.caminho) metaBits.push("Fonte: " + origem);
    document.getElementById("insp-meta").textContent = metaBits.join(" · ");

    const achBox = document.getElementById("insp-achados");
    limpar(achBox);
    const achados = (dados.risco && dados.risco.achados) || [];
    for (const a of achados) {
      const rNivel = nivelRiscoSeguro(a.nivel);
      achBox.appendChild(
        el("div", { className: "finding-item" }, [
          el("span", { className: "tag risco-" + rNivel, textContent: rNivel.toUpperCase() }),
          " ",
          el("strong", { textContent: a.titulo || "" }),
          a.detalhe ? el("div", { className: "muted-small", textContent: a.detalhe }) : null,
        ])
      );
    }

    const commitsBox = document.getElementById("insp-commits");
    limpar(commitsBox);
    for (const c of dados.commits || []) {
      const bits = [
        el("code", { textContent: c.hash || "" }),
        " ",
        el("strong", { textContent: c.autor || "" }),
        " — ",
        c.mensagem || "",
      ];
      if (c.url_commit) {
        bits.push(" ");
        bits.push(criarLinkSeguro("[commit]", c.url_commit));
      }
      if (c.mr_id) {
        bits.push(" ");
        bits.push(c.url_mr ? criarLinkSeguro("[MR " + c.mr_id + "]", c.url_mr) : el("span", { className: "mr-chip", textContent: "MR " + c.mr_id }));
      }
      commitsBox.appendChild(el("div", { className: "finding-item" }, bits));
    }

    const diffBox = document.getElementById("insp-diff-box");
    limpar(diffBox);
    const linhas = Array.isArray(dados.linhas) ? dados.linhas : [];
    const linhasRast = (dados.rastreabilidade && dados.rastreabilidade.linhas) || [];

    if (dados.status === "inalterado") {
      diffBox.appendChild(el("div", { className: "empty-state", textContent: tr("diff_inalterado") }));
      return;
    }
    if (linhas.length === 0) {
      diffBox.appendChild(el("div", { className: "empty-state", textContent: tr("diff_sem_diffs") }));
      return;
    }

    const commitsMapa = (dados.rastreabilidade && dados.rastreabilidade.commits) || {};
    const mapaRast = new Map();
    for (const rl of linhasRast) {
      if (rl.indice_linha !== undefined && rl.indice_linha !== null) {
        mapaRast.set(rl.indice_linha, rl);
      }
    }

    const MAX_DIFF_LINHAS = 5000;
    const limiteRender = Math.min(linhas.length, MAX_DIFF_LINHAS);
    const REGEX_HUNK = /^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@/;
    let fallbackBase = 0;
    let fallbackAlvo = 0;
    let ultimoGrupoSig = "";

    const grid = el("div", { className: "diff-blame-grid" });
    const frag = document.createDocumentFragment();

    for (let idx = 0; idx < limiteRender; idx++) {
      const linha = String(linhas[idx] || "").replace(/\r?\n$/, "");
      let cls = "diff-code";
      let numBaseTxt = "";
      let numAlvoTxt = "";

      if (linha.startsWith("+++") || linha.startsWith("---") || linha.startsWith("diff ")) {
        cls += " diff-meta";
      } else if (linha.startsWith("@@")) {
        cls += " diff-hunk";
        const mh = REGEX_HUNK.exec(linha);
        if (mh) {
          fallbackBase = Number(mh[1]) - 1;
          fallbackAlvo = Number(mh[2]) - 1;
        }
      } else if (linha.startsWith("+")) {
        cls += " diff-add";
        fallbackAlvo += 1;
        numAlvoTxt = String(fallbackAlvo);
      } else if (linha.startsWith("-")) {
        cls += " diff-del";
        fallbackBase += 1;
        numBaseTxt = String(fallbackBase);
      } else {
        cls += " diff-ctx";
        if (!linha.startsWith("\\")) {
          fallbackBase += 1;
          fallbackAlvo += 1;
          numBaseTxt = String(fallbackBase);
          numAlvoTxt = String(fallbackAlvo);
        }
      }

      const infoBlame = mapaRast.get(idx);
      if (infoBlame) {
        if (infoBlame.linha_base !== null && infoBlame.linha_base !== undefined) numBaseTxt = String(infoBlame.linha_base);
        if (infoBlame.linha_alvo !== null && infoBlame.linha_alvo !== undefined) numAlvoTxt = String(infoBlame.linha_alvo);
      }

      const blameCell = el("div", { className: "diff-blame-cell" });
      const commitPrincipal = infoBlame && infoBlame.commit_hash ? obterCommitSeguro(commitsMapa, infoBlame.commit_hash) : null;
      const commitOrigem = infoBlame && infoBlame.commit_origem_hash ? obterCommitSeguro(commitsMapa, infoBlame.commit_origem_hash) : null;

      if (infoBlame && (commitPrincipal || commitOrigem)) {
        const op = infoBlame.operacao || "";
        const opCls = op === "adicionado" ? "op-add" : op === "modificado" ? "op-mod" : op === "removido" ? "op-del" : "";
        const hashP = commitPrincipal ? String(commitPrincipal.hash || commitPrincipal.hash_completo || "") : "";
        const hashO = commitOrigem ? String(commitOrigem.hash || commitOrigem.hash_completo || "") : "";
        const sig = hashP + "|" + hashO + "|" + op;

        if (sig === ultimoGrupoSig) {
          blameCell.appendChild(el("span", { className: "blame-cont" + (opCls ? " " + opCls : "") }));
        } else {
          ultimoGrupoSig = sig;
          const primeiroAutor = commitPrincipal && commitPrincipal.autor ? String(commitPrincipal.autor).split(" ")[0] : "";
          const primeiroOrig = commitOrigem && commitOrigem.autor ? String(commitOrigem.autor).split(" ")[0] : "";
          let pillTxt = "";
          if (commitPrincipal && commitOrigem && hashO && hashP !== hashO) {
            pillTxt = hashP + " \u2190 " + hashO + (primeiroAutor ? " \u00b7 " + primeiroAutor : "");
          } else if (commitPrincipal) {
            pillTxt = hashP + (primeiroAutor ? " \u00b7 " + primeiroAutor : "");
          } else if (commitOrigem) {
            pillTxt = "\u2190 " + hashO + (primeiroOrig ? " \u00b7 " + primeiroOrig : "");
          }
          const childrenPill = [el("span", { className: "pill-txt", textContent: pillTxt })];
          const mrBadge = (commitPrincipal && commitPrincipal.mr_id) || (commitOrigem && commitOrigem.mr_id) || "";
          if (mrBadge) childrenPill.push(el("span", { className: "pill-mr", textContent: String(mrBadge) }));
          const btnBlame = el("button", { type: "button", className: "blame-pill" + (opCls ? " " + opCls : "") }, childrenPill);
          btnBlame.addEventListener("click", (ev) => {
            ev.stopPropagation();
            abrirBlamePopover(btnBlame, infoBlame, commitsMapa);
          });
          blameCell.appendChild(btnBlame);
        }
      } else {
        ultimoGrupoSig = "";
      }

      frag.appendChild(
        el("div", { className: "diff-grid-row" }, [
          blameCell,
          el("span", { className: "diff-lnum", textContent: numBaseTxt }),
          el("span", { className: "diff-lnum", textContent: numAlvoTxt }),
          el("div", { className: cls, textContent: linha }),
        ])
      );
    }

    grid.appendChild(frag);
    diffBox.appendChild(grid);

    if (linhas.length > MAX_DIFF_LINHAS) {
      diffBox.appendChild(
        el("div", {
          className: "diff-truncated-banner",
          textContent: tr("diff_truncado", { max: MAX_DIFF_LINHAS, total: linhas.length }),
        })
      );
    }
  }

  const btnToggleBlame = document.getElementById("btn-toggle-blame");
  if (btnToggleBlame) {
    btnToggleBlame.addEventListener("click", () => {
      const diffBox = document.getElementById("insp-diff-box");
      const oculto = diffBox.classList.toggle("hide-blame");
      btnToggleBlame.textContent = oculto ? tr("btn_exibir_autoria") : tr("btn_ocultar_autoria");
      btnToggleBlame.setAttribute("aria-pressed", oculto ? "false" : "true");
    });
  }

  function construirSecaoCommitPopover(tituloSecao, dadosCommit) {
    const sec = el("div", { className: "blame-pop-sec" });
    sec.appendChild(el("div", { className: "blame-pop-title", textContent: tituloSecao }));
    const shaExibir = dadosCommit.hash || (dadosCommit.hash_completo || "").slice(0, 7) || "WORKTREE";
    sec.appendChild(el("div", {
      className: "blame-pop-meta",
      textContent: shaExibir + " \u2022 " + (dadosCommit.autor || "Desconhecido") + " \u2022 " + (dadosCommit.data || ""),
    }));
    if (dadosCommit.mensagem) {
      sec.appendChild(el("div", { className: "blame-pop-msg", textContent: dadosCommit.mensagem }));
    }
    const linksEl = el("div", { className: "blame-pop-links" });
    const safeCommit = urlSegura(dadosCommit.url_commit);
    if (safeCommit) {
      linksEl.appendChild(el("a", {
        className: "blame-pop-btn",
        href: safeCommit,
        target: "_blank",
        rel: "noopener noreferrer",
        textContent: "Abrir Commit \u2197",
      }));
    }
    const safeMr = urlSegura(dadosCommit.url_mr);
    if (safeMr && dadosCommit.mr_id) {
      linksEl.appendChild(el("a", {
        className: "blame-pop-btn",
        href: safeMr,
        target: "_blank",
        rel: "noopener noreferrer",
        textContent: "Abrir MR " + dadosCommit.mr_id + " \u2197",
      }));
    } else if (dadosCommit.mr_id) {
      linksEl.appendChild(el("span", { className: "mr-chip", textContent: "MR " + dadosCommit.mr_id }));
    }
    if (linksEl.childNodes.length > 0) sec.appendChild(linksEl);
    return sec;
  }

  function abrirBlamePopover(ancora, info, commitsMapa) {
    const pop = document.getElementById("blame-popover");
    const c = info.commit_hash ? obterCommitSeguro(commitsMapa, info.commit_hash) : null;
    const o = info.commit_origem_hash ? obterCommitSeguro(commitsMapa, info.commit_origem_hash) : null;
    if (!c && !o) return;
    limpar(pop);

    const header = el("div", { className: "blame-popover-header" });
    const op = info.operacao || "";
    const badge = el("span", {
      className: "legend-chip " + (op === "adicionado" ? "legend-add" : op === "modificado" ? "legend-mod" : "legend-del"),
      textContent: op === "adicionado" ? tr("legenda_add") : op === "modificado" ? tr("legenda_mod") : tr("legenda_del"),
    });
    const fechar = el("button", { type: "button", className: "blame-popover-close", textContent: "×" });
    fechar.addEventListener("click", () => { pop.hidden = true; });
    header.appendChild(badge);
    header.appendChild(fechar);
    pop.appendChild(header);

    if (c) {
      const rotulo = op === "removido" ? tr("pop_removido") : op === "modificado" ? tr("pop_modificado") : tr("pop_adicionado");
      pop.appendChild(construirSecaoCommitPopover(rotulo, c));
    }
    if (o) {
      pop.appendChild(construirSecaoCommitPopover(tr("pop_origem"), o));
    }
    pop.hidden = false;
    const rect = ancora.getBoundingClientRect();
    const pRect = pop.getBoundingClientRect();
    pop.style.top = Math.min(window.innerHeight - pRect.height - 12, Math.max(12, rect.bottom + 6)) + "px";
    pop.style.left = Math.min(window.innerWidth - pRect.width - 12, Math.max(12, rect.left)) + "px";
  }

  document.addEventListener("click", (ev) => {
    const pop = document.getElementById("blame-popover");
    if (pop && !pop.hidden && !pop.contains(ev.target)) pop.hidden = true;
  });

  // --- Exportação ---
  document.querySelectorAll(".btn-export").forEach((btn) => {
    btn.addEventListener("click", async () => {
      if (!estado.sessionId) return;
      const fmt = btn.getAttribute("data-formato") || "html";
      try {
        const { blob, filename } = await apiPostBlob("/api/exportar", {
          session_id: estado.sessionId,
          formato: fmt,
        });
        const urlBlob = URL.createObjectURL(blob);
        const link = document.createElement("a");
        link.href = urlBlob;
        link.download = filename;
        document.body.appendChild(link);
        link.click();
        link.remove();
        setTimeout(() => URL.revokeObjectURL(urlBlob), 2000);
      } catch (err) {
        mostrarToast("Erro ao exportar: " + err.message);
      }
    });
  });

  // --- Navegador Local / SSH ---
  function definirCarregandoNavegador(ativo, mensagem) {
    estado.navCarregando = ativo;
    const statusBox = document.getElementById("nav-status");
    const statusTxt = document.getElementById("nav-status-texto");
    if (statusBox) statusBox.hidden = !ativo;
    if (statusTxt && mensagem) statusTxt.textContent = mensagem;
    ["nav-ssh-conectar", "nav-ssh-subir", "nav-ssh-atualizar", "nav-local-ir", "nav-local-subir", "nav-local-atualizar"].forEach((id) => {
      const b = document.getElementById(id);
      if (b) b.disabled = ativo;
    });
  }

  function _obterCacheNav(chave) {
    if (!estado.navCache.has(chave)) return null;
    const item = estado.navCache.get(chave);
    estado.navCache.delete(chave);
    estado.navCache.set(chave, item);
    return item;
  }

  function _salvarCacheNav(chave, dados) {
    if (estado.navCache.has(chave)) estado.navCache.delete(chave);
    estado.navCache.set(chave, dados);
    if (estado.navCache.size > 40) {
      const kOld = estado.navCache.keys().next().value;
      estado.navCache.delete(kOld);
    }
  }

  function _prefixoSshPorTarget(targetId) {
    return targetId && targetId.startsWith("pub-") ? "pub" : "cmp";
  }

  function _ehUriSshTexto(val) {
    const t = (val || "").trim();
    return Boolean(t && (/^(?:ssh|sftp):\/\//i.test(t) || /^[^@\s]+@[^:\s]+:.+/.test(t)));
  }

  function _perfilAssociadoAoTarget(targetId) {
    if (targetId === "cmp-base") return ((document.getElementById("cmp-perfil-base") || {}).value || "").trim() || "";
    if (targetId === "cmp-alvo") return ((document.getElementById("cmp-perfil-alvo") || {}).value || "").trim() || "";
    if (targetId === "pub-remoto") return ((document.getElementById("pub-perfil") || {}).value || "").trim() || "";
    return "";
  }

  function atualizarHintNavegadorPerfil() {
    const perfilSel = ((document.getElementById("nav-ssh-perfil") || {}).value || "").trim();
    const hintEl = document.getElementById("nav-ssh-perfil-hint");
    const mUri = document.getElementById("nav-ssh-uri");
    const perfil = _obterPerfilPorNome(perfilSel);
    if (perfil) {
      if (mUri) {
        if (_ehUriSshTexto(mUri.value)) mUri.value = _extrairCaminhoSemUri(mUri.value);
        mUri.setAttribute("placeholder", perfil.caminho_padrao || "/opt/app");
      }
      if (hintEl) {
        hintEl.textContent = tr("nav_ssh_hint_perfil", {
          nome: perfil.nome,
          caminho: perfil.caminho_padrao || "/",
        });
        hintEl.hidden = false;
      }
    } else {
      if (mUri) mUri.setAttribute("placeholder", "usuario@servidor:/opt/app");
      if (hintEl) {
        hintEl.textContent = "";
        hintEl.hidden = true;
      }
    }
  }

  function carregarCredenciaisSshParaModal() {
    const pref = _prefixoSshPorTarget(estado.navTargetId);
    const ch = document.getElementById(pref + "-ssh-chave");
    const pt = document.getElementById(pref + "-ssh-porta");
    const sn = document.getElementById(pref + "-ssh-senha");
    const es = document.getElementById(pref + "-ssh-estrito");
    const mPf = document.getElementById("nav-ssh-perfil");
    const mCh = document.getElementById("nav-ssh-chave");
    const mPt = document.getElementById("nav-ssh-porta");
    const mSn = document.getElementById("nav-ssh-senha");
    const mEs = document.getElementById("nav-ssh-estrito");

    const perfilAssoc = _perfilAssociadoAoTarget(estado.navTargetId);
    if (mPf) mPf.value = perfilAssoc;
    const objPerfil = _obterPerfilPorNome(perfilAssoc);

    if (mCh) mCh.value = (ch && ch.value.trim()) ? ch.value.trim() : (objPerfil && objPerfil.chave_ssh ? objPerfil.chave_ssh : "");
    if (mPt) mPt.value = (pt && pt.value.trim()) ? pt.value.trim() : (objPerfil && objPerfil.porta ? String(objPerfil.porta) : "");
    if (mSn && sn) mSn.value = sn.value;
    if (mEs) mEs.checked = (es && es.checked) || Boolean(objPerfil && objPerfil.ssh_estrito);

    const campoAlvo = estado.navTargetId ? document.getElementById(estado.navTargetId) : null;
    const mUri = document.getElementById("nav-ssh-uri");
    if (mUri && campoAlvo) {
      const valCampo = campoAlvo.value.trim();
      if (objPerfil) {
        mUri.value = _extrairCaminhoSemUri(valCampo);
      } else if (_ehUriSshTexto(valCampo)) {
        mUri.value = _uriSemSenhaParaCache(valCampo);
      }
    }
    atualizarHintNavegadorPerfil();
  }

  function sincronizarCredenciaisSshDoModal() {
    const pref = _prefixoSshPorTarget(estado.navTargetId);
    const ch = document.getElementById(pref + "-ssh-chave");
    const pt = document.getElementById(pref + "-ssh-porta");
    const sn = document.getElementById(pref + "-ssh-senha");
    const es = document.getElementById(pref + "-ssh-estrito");
    const mPf = document.getElementById("nav-ssh-perfil");
    const mCh = document.getElementById("nav-ssh-chave");
    const mPt = document.getElementById("nav-ssh-porta");
    const mSn = document.getElementById("nav-ssh-senha");
    const mEs = document.getElementById("nav-ssh-estrito");
    if (ch && mCh && mCh.value.trim()) ch.value = mCh.value.trim();
    if (pt && mPt && mPt.value.trim()) pt.value = mPt.value.trim();
    if (sn && mSn && mSn.value) sn.value = mSn.value;
    if (es && mEs) es.checked = mEs.checked;

    if (mPf) {
      if (estado.navTargetId === "cmp-base") {
        const s = document.getElementById("cmp-perfil-base");
        if (s) s.value = mPf.value;
      } else if (estado.navTargetId === "cmp-alvo") {
        const s = document.getElementById("cmp-perfil-alvo");
        if (s) s.value = mPf.value;
      } else if (estado.navTargetId === "pub-remoto") {
        const s = document.getElementById("pub-perfil");
        if (s) s.value = mPf.value;
      }
    }
  }

  function alternarModoNavegador(modo) {
    estado.navModo = estado.navLocalOnly ? "local" : modo;
    const ehLocal = estado.navModo === "local";
    document.getElementById("nav-tab-local").classList.toggle("active", ehLocal);
    document.getElementById("nav-tab-ssh").classList.toggle("active", !ehLocal);
    document.getElementById("nav-tab-ssh").hidden = estado.navLocalOnly;
    document.getElementById("nav-local-controls").hidden = !ehLocal;
    document.getElementById("nav-ssh-controls").hidden = ehLocal;

    const campoAlvo = estado.navTargetId ? document.getElementById(estado.navTargetId) : null;
    if (ehLocal) {
      const val = campoAlvo ? campoAlvo.value.trim() : "";
      const caminhoIni = val && !_ehUriSshTexto(val) ? val : "";
      carregarPastaLocal(caminhoIni);
    } else {
      carregarCredenciaisSshParaModal();
      const mUri = document.getElementById("nav-ssh-uri");
      const mPf = document.getElementById("nav-ssh-perfil");
      const perfil = _obterPerfilPorNome(mPf ? mPf.value : "");
      const snVal = ((document.getElementById("nav-ssh-senha") || {}).value || "");
      const podeAutoConectar = Boolean(
        (mUri && _ehUriSshTexto(mUri.value) && (snVal || (document.getElementById("nav-ssh-chave") || {}).value)) ||
          (perfil && (_perfilTemCredencial(perfil) || snVal))
      );
      if (podeAutoConectar) {
        carregarPastaSsh(mUri ? mUri.value.trim() : "");
      } else {
        limpar(document.getElementById("nav-tbody"));
        const mSn = document.getElementById("nav-ssh-senha");
        if (mSn && typeof mSn.focus === "function") mSn.focus();
      }
    }
  }

  function renderizarPastaLocal(dados) {
    estado.navLocalAtual = dados.caminho_atual || "";
    estado.navLocalPai = dados.caminho_pai || null;
    document.getElementById("nav-local-path").value = estado.navLocalAtual;

    const selUnidades = document.getElementById("nav-unidades");
    if (selUnidades) {
      limpar(selUnidades);
      for (const unid of dados.unidades || []) {
        selUnidades.appendChild(el("option", { value: unid, textContent: unid }));
      }
      const unidAtual = (dados.unidades || []).find((u) => estado.navLocalAtual.startsWith(u));
      if (unidAtual) selUnidades.value = unidAtual;
    }

    const tbody = document.getElementById("nav-tbody");
    limpar(tbody);
    for (const item of dados.itens || []) {
      if (estado.navOnlyDirs && !item.eh_diretorio) continue;
      const acoes = [];
      if (item.eh_diretorio) {
        const btnAbrir = el("button", { type: "button", className: "btn btn-secondary btn-sm", textContent: tr("nav_abrir") });
        btnAbrir.addEventListener("click", () => carregarPastaLocal(item.caminho));
        acoes.push(btnAbrir);
      }
      if (!estado.navOnlyDirs || item.eh_diretorio) {
        const btnSel = el("button", { type: "button", className: "btn btn-primary btn-sm", textContent: tr("nav_selecionar") });
        btnSel.addEventListener("click", () => confirmarSelecaoNavegador(item.caminho));
        acoes.push(btnSel);
      }
      const trEl = el("tr", null, [
        el("td", null, el("code", { textContent: (item.eh_diretorio ? "[DIR] " : "") + item.nome })),
        el("td", { textContent: item.tamanho_formatado || "-" }),
        el("td", { textContent: item.permissoes || "-" }),
        el("td", null, el("div", { className: "perfil-actions" }, acoes)),
      ]);
      trEl.addEventListener("dblclick", () => {
        if (item.eh_diretorio) carregarPastaLocal(item.caminho);
        else confirmarSelecaoNavegador(item.caminho);
      });
      tbody.appendChild(trEl);
    }
  }

  async function carregarPastaLocal(caminho, forcar) {
    const chave = "local::" + (caminho || "__CWD__");
    if (!forcar) {
      const cached = _obterCacheNav(chave);
      if (cached) {
        renderizarPastaLocal(cached);
        return;
      }
    }
    definirCarregandoNavegador(true, tr("carregando"));
    try {
      const dados = await apiPost("/api/local/listar", { caminho: caminho || null });
      _salvarCacheNav(chave, dados);
      renderizarPastaLocal(dados);
    } catch (err) {
      mostrarToast(err.message);
    } finally {
      definirCarregandoNavegador(false);
    }
  }

  function renderizarPastaSsh(uri, dados) {
    const perfilSel = ((document.getElementById("nav-ssh-perfil") || {}).value || "").trim();
    const uriLimpa = _uriSemSenhaParaCache(uri);
    const valorExibicao = perfilSel ? _extrairCaminhoSemUri(uriLimpa) : uriLimpa;
    estado.navSshBaseUri = valorExibicao;
    document.getElementById("nav-ssh-uri").value = valorExibicao;
    const tbody = document.getElementById("nav-tbody");
    limpar(tbody);
    for (const item of dados.itens || []) {
      const baseJoin = (valorExibicao || "/").replace(/\/+$/, "");
      const uriItem = (baseJoin === "/" ? "" : baseJoin) + "/" + item.nome;
      const btnAcao = el("button", {
        type: "button",
        className: "btn btn-sm " + (item.eh_diretorio ? "btn-secondary" : "btn-primary"),
        textContent: item.eh_diretorio ? tr("nav_abrir") : tr("nav_selecionar"),
      });
      btnAcao.addEventListener("click", () => {
        if (estado.navCarregando) return;
        if (item.eh_diretorio) carregarPastaSsh(uriItem);
        else confirmarSelecaoNavegador(uriItem);
      });
      const modTexto = (item.modificado_em || "").slice(0, 19).replace("T", " ");
      const row = el("tr", null, [
        el("td", null, el("code", { textContent: (item.eh_diretorio ? "[DIR] " : "") + item.nome })),
        el("td", { textContent: item.tamanho_formatado || "-" }),
        el("td", { textContent: ((item.permissoes || "") + " " + modTexto).trim() || "-" }),
        el("td", null, btnAcao),
      ]);
      row.addEventListener("dblclick", () => {
        if (estado.navCarregando) return;
        if (item.eh_diretorio) carregarPastaSsh(uriItem);
        else confirmarSelecaoNavegador(uriItem);
      });
      tbody.appendChild(row);
    }
  }

  function _extrairSenhaUriSsh(uri) {
    const t = (uri || "").trim();
    if (!/^(?:ssh|sftp):\/\//i.test(t)) return { uriLimpa: t, senhaEmbutida: null };
    try {
      const u = new URL(t);
      if (u.password) {
        const senha = decodeURIComponent(u.password);
        u.password = "";
        return { uriLimpa: u.href, senhaEmbutida: senha };
      }
    } catch (_) {
      const m = t.match(/^((?:ssh|sftp):\/\/)([^:/@\s]+):([^@\s]+)@(.*)$/i);
      if (m) {
        let senhaDec = m[3];
        try {
          senhaDec = decodeURIComponent(m[3]);
        } catch (_) {}
        return { uriLimpa: m[1] + m[2] + "@" + m[4], senhaEmbutida: senhaDec };
      }
    }
    return { uriLimpa: t, senhaEmbutida: null };
  }

  function _uriSemSenhaParaCache(uri) {
    return _extrairSenhaUriSsh(uri).uriLimpa;
  }

  async function carregarPastaSsh(uriForcada, forcar) {
    if (estado.navCarregando) {
      if (forcar && estado.navAbortController) estado.navAbortController.abort();
      else return;
    }
    const perfilSel = ((document.getElementById("nav-ssh-perfil") || {}).value || "").trim() || null;
    let uriBruta = (uriForcada !== undefined && uriForcada !== null ? uriForcada : document.getElementById("nav-ssh-uri").value).trim();
    if (!uriBruta && !perfilSel) {
      mostrarToast("Informe a URI SSH para listar ou selecione um perfil.");
      return;
    }
    const { uriLimpa: uriExtraida, senhaEmbutida } = _extrairSenhaUriSsh(uriBruta);
    const uri = perfilSel ? _extrairCaminhoSemUri(uriExtraida) : uriExtraida;
    const inputNavUri = document.getElementById("nav-ssh-uri");
    const inputNavSenha = document.getElementById("nav-ssh-senha");
    if (senhaEmbutida) {
      if (inputNavUri) inputNavUri.value = uri;
      if (inputNavSenha) inputNavSenha.value = senhaEmbutida;
    }
    sincronizarCredenciaisSshDoModal();

    const porta = ((document.getElementById("nav-ssh-porta") || {}).value || "").trim() || "";
    const chaveSsh = ((document.getElementById("nav-ssh-chave") || {}).value || "").trim() || "";
    const senhaSsh = senhaEmbutida || (inputNavSenha ? inputNavSenha.value : "") || null;
    const sshEstrito = Boolean((document.getElementById("nav-ssh-estrito") || {}).checked);
    const chaveCache = "ssh::" + (perfilSel || "") + "::" + uri + "::" + porta + "::" + chaveSsh + "::" + sshEstrito;

    if (!forcar) {
      const cached = _obterCacheNav(chaveCache);
      if (cached) {
        renderizarPastaSsh(cached.destino || uri, cached);
        return;
      }
    }

    const controller = new AbortController();
    estado.navAbortController = controller;
    const reqSeq = ++estado.navReqSeq;
    definirCarregandoNavegador(true, "Conectando SSH...");

    try {
      const dados = await apiPost(
        "/api/remoto/listar",
        {
          destino_uri: uri,
          perfil_ssh: perfilSel,
          porta_ssh: porta || null,
          chave_ssh: chaveSsh || null,
          senha_ssh: senhaSsh,
          ssh_estrito: sshEstrito,
        },
        controller.signal
      );
      if (reqSeq !== estado.navReqSeq) return;
      _salvarCacheNav(chaveCache, dados);
      renderizarPastaSsh(dados.destino || uri, dados);
    } catch (err) {
      if (err && err.name === "AbortError") return;
      mostrarToast("Erro SSH: " + err.message);
    } finally {
      if (reqSeq === estado.navReqSeq) {
        estado.navAbortController = null;
        definirCarregandoNavegador(false);
      }
    }
  }

  function confirmarSelecaoNavegador(valor) {
    if (estado.navModo === "ssh") sincronizarCredenciaisSshDoModal();
    if (estado.navTargetId) {
      const campo = document.getElementById(estado.navTargetId);
      if (campo) campo.value = valor;
      if (estado.navTargetId === "cmp-repo-git" && valor) {
        const cbCommits = document.getElementById("cmp-com-commits");
        if (cbCommits) cbCommits.checked = true;
      }
    }
    document.getElementById("modal-navegador").hidden = true;
    atualizarEstadoSshComparador();
    atualizarEstadoSshPublicar();
    atualizarCliPreview();
  }

  const cmpRepoGitEl = document.getElementById("cmp-repo-git");
  if (cmpRepoGitEl) {
    cmpRepoGitEl.addEventListener("input", () => {
      if (cmpRepoGitEl.value.trim()) {
        const cbCommits = document.getElementById("cmp-com-commits");
        if (cbCommits) cbCommits.checked = true;
      }
    });
  }

  document.querySelectorAll(".btn-browse").forEach((btn) => {
    btn.addEventListener("click", () => {
      estado.navTargetId = btn.getAttribute("data-target");
      estado.navLocalOnly = btn.getAttribute("data-local-only") === "true";
      estado.navOnlyDirs = btn.getAttribute("data-only-dirs") === "true";
      const modo = estado.navLocalOnly ? "local" : (btn.getAttribute("data-mode") || "local");
      document.getElementById("nav-alvo-label").textContent = estado.navTargetId;
      document.getElementById("modal-navegador").hidden = false;
      alternarModoNavegador(modo);
    });
  });

  document.getElementById("nav-fechar").addEventListener("click", () => {
    if (estado.navAbortController) {
      estado.navAbortController.abort();
      estado.navAbortController = null;
    }
    estado.navReqSeq++;
    definirCarregandoNavegador(false);
    document.getElementById("modal-navegador").hidden = true;
  });
  document.getElementById("nav-tab-local").addEventListener("click", () => alternarModoNavegador("local"));
  document.getElementById("nav-tab-ssh").addEventListener("click", () => alternarModoNavegador("ssh"));
  const navUnidadesEl = document.getElementById("nav-unidades");
  if (navUnidadesEl) {
    navUnidadesEl.addEventListener("change", () => carregarPastaLocal(navUnidadesEl.value));
  }
  document.getElementById("nav-local-ir").addEventListener("click", () => carregarPastaLocal(document.getElementById("nav-local-path").value));
  document.getElementById("nav-local-subir").addEventListener("click", () => {
    if (estado.navLocalPai) carregarPastaLocal(estado.navLocalPai);
  });
  document.getElementById("nav-local-atualizar").addEventListener("click", () => {
    carregarPastaLocal(estado.navLocalAtual || document.getElementById("nav-local-path").value, true);
  });
  document.getElementById("nav-local-escolher-pasta").addEventListener("click", () => {
    if (estado.navLocalAtual) confirmarSelecaoNavegador(estado.navLocalAtual);
  });
  const navSshPerfilEl = document.getElementById("nav-ssh-perfil");
  if (navSshPerfilEl) {
    navSshPerfilEl.addEventListener("change", () => {
      const perfil = _obterPerfilPorNome(navSshPerfilEl.value);
      const mPt = document.getElementById("nav-ssh-porta");
      const mCh = document.getElementById("nav-ssh-chave");
      const mEs = document.getElementById("nav-ssh-estrito");
      if (perfil) {
        if (mPt) mPt.value = String(perfil.porta || 22);
        if (mCh) mCh.value = perfil.chave_ssh || "";
        if (mEs) mEs.checked = Boolean(perfil.ssh_estrito);
      }
      atualizarHintNavegadorPerfil();
    });
  }
  document.getElementById("nav-ssh-conectar").addEventListener("click", () => carregarPastaSsh(null, true));
  document.getElementById("nav-ssh-subir").addEventListener("click", () => {
    const uri = (document.getElementById("nav-ssh-uri").value || "").trim().replace(/\/+$/, "");
    if (!uri) return;
    const esquemaIdx = uri.indexOf("://");
    const idx = uri.lastIndexOf("/");
    if (esquemaIdx < 0 && idx < 0) {
      const colonIdx = uri.indexOf(":");
      if (colonIdx > 0) {
        const prefixoScp = uri.slice(0, colonIdx + 1);
        const caminhoRel = uri.slice(colonIdx + 1);
        if (caminhoRel && caminhoRel !== ".") carregarPastaSsh(prefixoScp + ".");
      }
      return;
    }
    if (idx < 0) return;
    if (esquemaIdx >= 0 && idx <= esquemaIdx + 2) return;
    let pai = uri.slice(0, idx);
    if (esquemaIdx >= 0 && idx === uri.indexOf("/", esquemaIdx + 3)) pai += "/";
    else if (pai.endsWith(":")) pai += "/";
    else if (!pai) pai = "/";
    carregarPastaSsh(pai);
  });
  document.getElementById("nav-ssh-atualizar").addEventListener("click", () => carregarPastaSsh(null, true));

  // --- Publicar (SSH) ---
  document.getElementById("form-publicar").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const btnPrev = document.getElementById("btn-pub-preview");
    if (btnPrev && btnPrev.disabled) return;

    const origemLocal = document.getElementById("pub-local").value.trim();
    const pubPerfil = ((document.getElementById("pub-perfil") || {}).value || "").trim() || null;
    const pubRemotoEl = document.getElementById("pub-remoto");
    const pubSenhaEl = document.getElementById("pub-ssh-senha");
    const extrRemoto = _extrairSenhaUriSsh(pubRemotoEl.value);
    if (extrRemoto.senhaEmbutida) {
      pubRemotoEl.value = pubPerfil ? _extrairCaminhoSemUri(extrRemoto.uriLimpa) : extrRemoto.uriLimpa;
      if (pubSenhaEl && !pubSenhaEl.value) pubSenhaEl.value = extrRemoto.senhaEmbutida;
    } else if (pubPerfil && _ehUriSshTexto(pubRemotoEl.value)) {
      pubRemotoEl.value = _extrairCaminhoSemUri(pubRemotoEl.value);
    }
    const destinoRemoto = pubRemotoEl.value.trim();
    const chave = document.getElementById("pub-ssh-chave").value.trim() || null;
    const porta = document.getElementById("pub-ssh-porta").value.trim() || null;
    const senhaPub = (pubSenhaEl ? pubSenhaEl.value : "") || extrRemoto.senhaEmbutida || null;
    const criarBackup = document.getElementById("pub-backup").checked;
    const verificar = document.getElementById("pub-verify").checked;
    const sshEstrito = Boolean((document.getElementById("pub-ssh-estrito") || {}).checked);

    const txtOrig = btnPrev ? btnPrev.textContent : "";
    if (btnPrev) {
      btnPrev.disabled = true;
      btnPrev.textContent = "SHA-256...";
    }

    try {
      const prev = await apiPost("/api/publicar/preview", {
        caminho_origem_local: origemLocal,
        destino_remoto: destinoRemoto,
        perfil_ssh: pubPerfil,
        chave_ssh: chave,
        porta_ssh: porta,
        ssh_estrito: sshEstrito,
        criar_backup: criarBackup,
        verificar_integridade: verificar,
        session_id: estado.sessionId,
      });

      estado.previewDeployPendente = {
        caminho_origem_local: origemLocal,
        destino_remoto: destinoRemoto,
        perfil_ssh: pubPerfil,
        chave_ssh: chave,
        porta_ssh: porta,
        senha_ssh: senhaPub,
        ssh_estrito: Boolean(prev.ssh_estrito),
        criar_backup: criarBackup,
        verificar_integridade: verificar,
        sha256_esperado: prev.sha256,
      };

      const body = document.getElementById("deploy-preview-body");
      limpar(body);
      body.appendChild(el("div", null, [el("strong", { textContent: "Arquivo Local: " }), el("code", { textContent: prev.origem_local })]));
      body.appendChild(el("div", null, [el("strong", { textContent: "Tamanho: " }), prev.tamanho_formatado]));
      body.appendChild(el("div", null, [el("strong", { textContent: "SHA-256 Local: " }), el("code", { textContent: prev.sha256 })]));
      body.appendChild(el("div", null, [el("strong", { textContent: "Destino Remoto: " }), el("code", { textContent: prev.destino_remoto })]));
      body.appendChild(el("div", null, [el("strong", { textContent: "Backup (.bak): " }), prev.criar_backup ? "Ativado" : "Desativado"]));
      body.appendChild(el("div", null, [el("strong", { textContent: "Validação SHA-256 pós-envio: " }), prev.verificar_integridade ? "Ativada" : "Desativada"]));
      if (prev.risco_sessao) {
        const nivelPrev = nivelRiscoSeguro(prev.risco_sessao.nivel_geral);
        body.appendChild(el("div", { className: "tag risco-" + nivelPrev, textContent: "Risco Geral: " + nivelPrev.toUpperCase() }));
      }
      document.getElementById("modal-deploy").hidden = false;
    } catch (err) {
      mostrarToast("Erro: " + err.message);
    } finally {
      if (btnPrev) {
        btnPrev.textContent = txtOrig;
        btnPrev.disabled = false;
      }
    }
  });

  function fecharModalDeploy() {
    document.getElementById("modal-deploy").hidden = true;
    estado.previewDeployPendente = null;
  }
  document.getElementById("deploy-cancelar").addEventListener("click", fecharModalDeploy);
  document.getElementById("deploy-cancelar-2").addEventListener("click", fecharModalDeploy);

  document.getElementById("deploy-confirmar").addEventListener("click", async () => {
    const p = estado.previewDeployPendente;
    if (!p) return;
    fecharModalDeploy();

    const btnPrev = document.getElementById("btn-pub-preview");
    if (btnPrev) btnPrev.disabled = true;

    const progCard = document.getElementById("pub-progresso");
    const progMsg = document.getElementById("pub-progresso-msg");
    const progPct = document.getElementById("pub-progresso-pct");
    const progBar = document.getElementById("pub-progresso-bar");
    const resCard = document.getElementById("pub-resultado");

    progCard.hidden = false;
    resCard.hidden = true;
    progMsg.textContent = "Iniciando publicação...";
    progPct.textContent = "5%";
    progBar.style.width = "5%";

    try {
      const resp = await apiPost("/api/publicar/executar", { ...p, confirmado: true });
      const res = await consumirStreamTarefa(resp.job_id, (evt) => {
        const pct = Math.max(0, Math.min(100, Number(evt.percentual || 0)));
        progMsg.textContent = evt.mensagem || evt.etapa || "Publicando...";
        progPct.textContent = Math.round(pct) + "%";
        progBar.style.width = pct + "%";
      });

      limpar(resCard);
      resCard.hidden = false;
      resCard.appendChild(el("h3", { textContent: tr("msg_pub_ok") }));
      resCard.appendChild(el("p", null, [el("strong", { textContent: "Destino: " }), el("code", { textContent: res.destino_remoto || "" })]));
      if (res.backup_remoto) {
        resCard.appendChild(el("p", null, [el("strong", { textContent: "Backup: " }), el("code", { textContent: res.backup_remoto })]));
      }
      resCard.appendChild(el("p", null, [el("strong", { textContent: "SHA-256: " }), el("code", { textContent: res.sha256 || "" })]));
      mostrarToast(tr("msg_pub_ok"), true);
    } catch (err) {
      limpar(resCard);
      resCard.hidden = false;
      resCard.appendChild(el("h3", { textContent: "Falha na publicação" }));
      resCard.appendChild(el("p", { textContent: err.message }));
      mostrarToast("Erro na publicação: " + err.message);
    } finally {
      progCard.hidden = true;
      if (btnPrev) btnPrev.disabled = false;
    }
  });

  // --- Auditoria ---
  let audBuscaTimer = null;
  async function carregarAuditoria() {
    if (estado.audAbortController) estado.audAbortController.abort();
    const controller = new AbortController();
    estado.audAbortController = controller;
    const reqSeq = ++estado.audReqSeq;

    const btnAud = document.getElementById("btn-aud-refresh");
    const audOpEl = document.getElementById("aud-op");
    const audStEl = document.getElementById("aud-status");
    if (btnAud) {
      btnAud.disabled = true;
      btnAud.textContent = tr("carregando");
    }

    const op = audOpEl ? audOpEl.value : "";
    const statusRaw = audStEl ? audStEl.value : "";
    const busca = document.getElementById("aud-busca").value.trim();
    const limite = Number(document.getElementById("aud-limite").value || 100);
    try {
      const dados = await apiPost(
        "/api/auditoria",
        {
          operacao: op || null,
          sucesso: statusRaw === "" ? null : statusRaw === "true",
          busca: busca || null,
          limite,
        },
        controller.signal
      );
      if (reqSeq !== estado.audReqSeq) return;
      const tbody = document.getElementById("aud-tbody");
      limpar(tbody);
      for (const reg of dados.registros || []) {
        const d = reg.detalhes || {};
        let resumo = "-";
        if (d.pacote_base) resumo = d.pacote_base + " \u2192 " + (d.pacote_alvo || "");
        else if (d.destino_remoto) resumo = (d.origem_local || "") + " \u2192 " + d.destino_remoto;

        const detPre = el("pre", { textContent: JSON.stringify(d, null, 2), hidden: true });
        const btnVer = el("button", { type: "button", className: "btn btn-ghost btn-sm", textContent: "JSON" });
        btnVer.addEventListener("click", () => { detPre.hidden = !detPre.hidden; });

        tbody.appendChild(
          el("tr", null, [
            el("td", null, el("code", { textContent: (reg.timestamp || "").slice(0, 19).replace("T", " ") })),
            el("td", { textContent: (reg.operacao || "").toUpperCase() }),
            el("td", null, el("span", { className: "tag " + (reg.sucesso ? "risco-baixo" : "risco-critico"), textContent: reg.sucesso ? "OK" : "FALHA" })),
            el("td", { textContent: (reg.usuario || "") + "@" + (reg.maquina || "") }),
            el("td", null, el("code", { textContent: resumo })),
            el("td", null, [btnVer, detPre]),
          ])
        );
      }
    } catch (err) {
      if (err && err.name === "AbortError") return;
      mostrarToast("Erro ao carregar auditoria: " + err.message);
    } finally {
      if (reqSeq === estado.audReqSeq) {
        estado.audAbortController = null;
        if (btnAud) {
          btnAud.textContent = tr("btn_atualizar");
          btnAud.disabled = false;
        }
      }
    }
  }

  document.getElementById("btn-aud-refresh").addEventListener("click", carregarAuditoria);
  document.getElementById("aud-op").addEventListener("change", carregarAuditoria);
  document.getElementById("aud-status").addEventListener("change", carregarAuditoria);
  document.getElementById("aud-limite").addEventListener("change", carregarAuditoria);
  document.getElementById("aud-busca").addEventListener("input", () => {
    if (audBuscaTimer) clearTimeout(audBuscaTimer);
    audBuscaTimer = setTimeout(carregarAuditoria, 200);
  });

  inicializarAmbiente();
})();
