(function () {
  "use strict";

  const metaToken = document.querySelector('meta[name="safepatch-token"]');
  const TOKEN = metaToken ? metaToken.getAttribute("content") || "" : "";

  const estado = {
    relatorio: null,
    sessionId: null,
    categoriaFiltro: "todos",
    riscoFiltro: "todos",
    buscaArquivo: "",
    arquivoSelecionado: null,
    navTargetId: null,
    navModo: "local",
    navLocalOnly: false,
    navOnlyDirs: false,
    navLocalAtual: "",
    navLocalPai: null,
    navSshBaseUri: "",
    navCarregando: false,
    navReqSeq: 0,
    navAbortController: null,
    navCache: new Map(),
    diffAbortController: null,
    diffReqSeq: 0,
    audAbortController: null,
    audReqSeq: 0,
    previewDeployPendente: null,
  };
  const NAV_CACHE_TTL_MS = 60000;
  const NAV_CACHE_MAX = 50;

  function el(tag, props, children) {
    const node = document.createElement(tag);
    if (props) {
      for (const [k, v] of Object.entries(props)) {
        if (v === undefined || v === null) continue;
        if (k === "className") node.className = v;
        else if (k === "textContent") node.textContent = v;
        else if (k === "hidden") node.hidden = Boolean(v);
        else if (k.startsWith("data-")) node.setAttribute(k, String(v));
        else node.setAttribute(k, String(v));
      }
    }
    if (children) {
      for (const ch of Array.isArray(children) ? children : [children]) {
        if (ch === null || ch === undefined) continue;
        node.appendChild(typeof ch === "string" ? document.createTextNode(ch) : ch);
      }
    }
    return node;
  }

  function limpar(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function urlSegura(url) {
    if (!url || typeof url !== "string") return "";
    const txt = url.trim();
    if (!txt || /[\x00-\x1f\x7f]/.test(txt)) return "";
    try {
      const u = new URL(txt);
      if ((u.protocol === "http:" || u.protocol === "https:") && !u.username && !u.password) {
        return u.href;
      }
      return "";
    } catch (_) {
      return "";
    }
  }

  function nivelRiscoSeguro(nivel) {
    const k = String(nivel || "").toLowerCase();
    return ["critico", "alto", "medio", "baixo", "nenhum"].includes(k) ? k : "baixo";
  }

  function obterCommitSeguro(commitsMapa, chave) {
    if (!commitsMapa || !chave || typeof chave !== "string") return null;
    return Object.prototype.hasOwnProperty.call(commitsMapa, chave) ? commitsMapa[chave] : null;
  }

  function criarLinkSeguro(texto, url) {
    const safe = urlSegura(url);
    if (!safe) return el("span", { textContent: texto });
    return el("a", { href: safe, target: "_blank", rel: "noopener noreferrer", textContent: texto });
  }

  let toastTimer = null;
  function mostrarToast(mensagem, ok) {
    const box = document.getElementById("toast-box");
    box.textContent = mensagem;
    box.className = "toast" + (ok ? " ok" : "");
    box.hidden = false;
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(() => {
      box.hidden = true;
    }, 5500);
  }

  async function apiPost(url, payload, signal) {
    const resp = await fetch(url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-SafePatch-Token": TOKEN,
      },
      body: JSON.stringify(payload || {}),
      signal: signal,
    });
    if (!resp.ok) {
      let msg = "Erro HTTP " + resp.status;
      try {
        const errObj = await resp.json();
        if (errObj && errObj.mensagem) msg = errObj.mensagem;
      } catch (_) {}
      throw new Error(msg);
    }
    return resp.json();
  }

  async function apiPostBlob(url, payload, signal) {
    const resp = await fetch(url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-SafePatch-Token": TOKEN,
      },
      body: JSON.stringify(payload || {}),
      signal: signal,
    });
    if (!resp.ok) {
      let msg = "Erro HTTP " + resp.status;
      try {
        const errObj = await resp.json();
        if (errObj && errObj.mensagem) msg = errObj.mensagem;
      } catch (_) {}
      throw new Error(msg);
    }
    const disp = resp.headers.get("Content-Disposition") || "";
    const match = /filename="([^"]+)"/.exec(disp);
    return {
      blob: await resp.blob(),
      filename: match ? match[1] : "safepatch-relatorio.txt",
    };
  }

  async function consumirStreamTarefa(jobId, aoProgresso) {
    const resp = await fetch("/api/tarefas/stream", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-SafePatch-Token": TOKEN,
      },
      body: JSON.stringify({ job_id: jobId }),
    });
    if (!resp.ok || !resp.body) {
      throw new Error("Falha ao acompanhar eventos da tarefa.");
    }
    const reader = resp.body.getReader();
    const decoder = new TextDecoder("utf-8");
    let buffer = "";
    let resultadoFinal = null;

    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const linhas = buffer.split("\n");
      buffer = linhas.pop() || "";
      for (const linha of linhas) {
        const limpa = linha.trim();
        if (!limpa) continue;
        const evt = JSON.parse(limpa);
        if (evt.evento === "progresso") {
          aoProgresso(evt);
        } else if (evt.evento === "resultado") {
          resultadoFinal = evt.dados;
        } else if (evt.evento === "erro") {
          throw new Error(evt.mensagem || "Erro durante execução em segundo plano.");
        }
      }
    }
    if (resultadoFinal === null) {
      throw new Error("Conexão encerrada antes de receber o resultado da tarefa.");
    }
    return resultadoFinal;
  }

  // --- Inicialização de Estado e Badges ---
  function inicializarAmbiente() {
    const scriptInit = document.getElementById("safepatch-init");
    if (!scriptInit) return;
    try {
      const dados = JSON.parse(scriptInit.textContent || "{}");
      const amb = dados.ambiente || {};
      const verEl = document.getElementById("app-version");
      if (amb.versao && verEl) verEl.textContent = "v" + amb.versao;

      const badgesEl = document.getElementById("env-badges");
      if (badgesEl) {
        limpar(badgesEl);
        const items = [
          ["Java", amb.java_disponivel],
          ["CFR", amb.cfr_disponivel],
          ["Git", amb.git_disponivel],
          ["SSH", amb.openssh_disponivel || amb.paramiko_disponivel],
          ["Paramiko", amb.paramiko_disponivel],
        ];
        for (const [nome, ok] of items) {
          badgesEl.appendChild(
            el("span", {
              className: "badge" + (ok ? " ok" : ""),
              textContent: nome + (ok ? ": OK" : ": N/D"),
            })
          );
        }
      }

      const ini = dados.iniciais || {};
      if (ini.base) document.getElementById("cmp-base").value = ini.base;
      if (ini.alvo) document.getElementById("cmp-alvo").value = ini.alvo;
      if (ini.auto_comparar) {
        iniciarComparacao();
      }
    } catch (_) {}
  }

  // --- Navegação por Abas e Tema ---
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const alvo = btn.getAttribute("data-tab");
      document.querySelectorAll(".tab-btn").forEach((b) => b.classList.toggle("active", b === btn));
      document.querySelectorAll(".tab-panel").forEach((p) => {
        p.hidden = p.id !== "tab-" + alvo;
      });
      if (alvo === "auditoria") {
        carregarAuditoria();
      }
    });
  });

  document.getElementById("btn-theme").addEventListener("click", () => {
    const body = document.body;
    const escuro = body.getAttribute("data-theme") !== "light";
    body.setAttribute("data-theme", escuro ? "light" : "dark");
    document.getElementById("btn-theme").textContent = escuro ? "Tema Escuro" : "Tema Claro";
  });

  document.getElementById("btn-inverter").addEventListener("click", () => {
    const baseEl = document.getElementById("cmp-base");
    const alvoEl = document.getElementById("cmp-alvo");
    const tmp = baseEl.value;
    baseEl.value = alvoEl.value;
    alvoEl.value = tmp;
  });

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
    const extrBase = _extrairSenhaUriSsh(baseEl.value);
    const extrAlvo = _extrairSenhaUriSsh(alvoEl.value);
    if (extrBase.senhaEmbutida) {
      baseEl.value = extrBase.uriLimpa;
      if (senhaCmpEl && !senhaCmpEl.value) senhaCmpEl.value = extrBase.senhaEmbutida;
    }
    if (extrAlvo.senhaEmbutida) {
      alvoEl.value = extrAlvo.uriLimpa;
      if (senhaCmpEl && !senhaCmpEl.value) senhaCmpEl.value = extrAlvo.senhaEmbutida;
    }

    const caminhoBase = baseEl.value.trim();
    const caminhoAlvo = alvoEl.value.trim();
    if (!caminhoBase || !caminhoAlvo) {
      mostrarToast("Informe os caminhos Base e Alvo antes de comparar.");
      return;
    }

    const senhaEnviar = (senhaCmpEl ? senhaCmpEl.value : "") || extrBase.senhaEmbutida || extrAlvo.senhaEmbutida || null;
    if (senhaCmpEl) senhaCmpEl.value = "";

    const btn = document.getElementById("btn-comparar");
    const progCard = document.getElementById("comp-progresso");
    const progMsg = document.getElementById("comp-progresso-msg");
    const progPct = document.getElementById("comp-progresso-pct");
    const progBar = document.getElementById("comp-progresso-bar");

    btn.disabled = true;
    progCard.hidden = false;
    progMsg.textContent = "Iniciando comparação...";
    progPct.textContent = "0%";
    progBar.style.width = "4%";

    try {
      const analisarRiscoEl = document.getElementById("cmp-analise-risco");
      const semRiscoEl = document.getElementById("cmp-sem-risco");
      const semRisco = (semRiscoEl ? semRiscoEl.checked : false) || (analisarRiscoEl ? !analisarRiscoEl.checked : false);
      const resp = await apiPost("/api/comparar", {
        caminho_base: caminhoBase,
        caminho_alvo: caminhoAlvo,
        filtros: listaPorVirgula(document.getElementById("cmp-filtros").value),
        ignorar: listaPorVirgula(document.getElementById("cmp-ignorar").value),
        analisar_risco: !semRisco,
        desativar_risco: semRisco,
        incluir_commits: document.getElementById("cmp-com-commits").checked,
        desativar_commits_por_linha: document.getElementById("cmp-sem-linhas").checked,
        limite_commits: Number(document.getElementById("cmp-limite-commits").value || 5),
        caminho_repo_git: document.getElementById("cmp-repo-git").value.trim() || null,
        url_repo_git: document.getElementById("cmp-url-git").value.trim() || null,
        chave_ssh: document.getElementById("cmp-ssh-chave").value.trim() || null,
        porta_ssh: document.getElementById("cmp-ssh-porta").value.trim() || null,
        senha_ssh: senhaEnviar,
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
      renderizarRelatorio(relatorio);
      mostrarToast("Comparação concluída com sucesso.", true);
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

  function renderizarRelatorio(rel) {
    if (!rel) return;
    document.getElementById("comp-resultados").hidden = false;
    document.getElementById("res-base").textContent = rel.metadados.pacote_base || "-";
    document.getElementById("res-alvo").textContent = rel.metadados.pacote_alvo || "-";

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
          const tr = el("tr", null, [
            el("td", null, el("code", { textContent: d.nome_artefato || "" })),
            el("td", { textContent: d.status || "" }),
            el("td", null, el("code", { textContent: d.versao_base || "-" })),
            el("td", null, el("code", { textContent: d.versao_alvo || "-" })),
            el("td", { textContent: d.tipo_bump || "-" }),
            el("td", null, el("span", { className: "tag risco-" + nivelRiscoSeguro(d.nivel_risco), textContent: (d.nivel_risco || "").toUpperCase() })),
            el("td", null, el("code", { textContent: d.caminho_alvo || d.caminho_base || "" })),
          ]);
          depsBody.appendChild(tr);
        }
      } else {
        depsBox.hidden = true;
      }
    } else {
      riscoPainel.hidden = true;
      stRisco.textContent = "DESATIVADO";
    }

    document.getElementById("inspector-empty").hidden = false;
    document.getElementById("inspector-content").hidden = true;
    renderizarListaArquivos();
  }

  function coletarArquivosFiltrados() {
    const rel = estado.relatorio;
    if (!rel) return [];
    let itens = [];
    if (estado.categoriaFiltro === "todos" || estado.categoriaFiltro === "modificado") {
      itens = itens.concat(rel.modificados || []);
    }
    if (estado.categoriaFiltro === "todos" || estado.categoriaFiltro === "adicionado") {
      itens = itens.concat(rel.adicionados || []);
    }
    if (estado.categoriaFiltro === "todos" || estado.categoriaFiltro === "removido") {
      itens = itens.concat(rel.removidos || []);
    }
    if (estado.categoriaFiltro === "inalterado") {
      itens = itens.concat((rel.inalterados || []).map((c) => ({ caminho: c, status: "inalterado" })));
    }

    const q = estado.buscaArquivo.toLowerCase();
    return itens.filter((item) => {
      if (q && !(item.caminho || "").toLowerCase().includes(q)) return false;
      if (estado.riscoFiltro !== "todos") {
        const nivel = item.risco ? item.risco.nivel : "nenhum";
        if (nivel !== estado.riscoFiltro) return false;
      }
      return true;
    });
  }

  function renderizarListaArquivos() {
    const listaEl = document.getElementById("file-list");
    limpar(listaEl);
    const itens = coletarArquivosFiltrados();
    document.getElementById("file-count-label").textContent = itens.length + " arquivo(s)";

    for (const item of itens) {
      const btn = el("button", {
        type: "button",
        className: "file-item" + (estado.arquivoSelecionado === item.caminho ? " active" : ""),
      });

      const badgeStatus = el("span", { className: "tag", textContent: (item.status || "").toUpperCase() });
      const top = el("div", { className: "file-item-top" }, [
        el("span", { className: "file-path", textContent: item.caminho }),
        badgeStatus,
      ]);
      btn.appendChild(top);

      const subParts = [];
      if (item.delta_formatado) subParts.push(el("span", { textContent: item.delta_formatado }));
      else if (item.tamanho_formatado) subParts.push(el("span", { textContent: item.tamanho_formatado }));
      if (item.risco && item.risco.nivel) {
        subParts.push(el("span", { className: "tag risco-" + nivelRiscoSeguro(item.risco.nivel), textContent: "Risco: " + item.risco.nivel.toUpperCase() }));
      }
      if (item.commits && item.commits.length) {
        subParts.push(el("span", { textContent: item.commits.length + " commit(s)" }));
      }
      if (subParts.length) btn.appendChild(el("div", { className: "file-item-sub" }, subParts));

      btn.addEventListener("click", () => selecionarArquivo(item));
      listaEl.appendChild(btn);
    }
  }

  document.querySelectorAll(".stats-grid .stat-card[data-cat]").forEach((btn) => {
    btn.addEventListener("click", () => {
      estado.categoriaFiltro = btn.getAttribute("data-cat");
      document.querySelectorAll(".stats-grid .stat-card[data-cat]").forEach((b) => b.classList.toggle("active", b === btn));
      renderizarListaArquivos();
    });
  });

  document.querySelectorAll("#risco-filtros .chip").forEach((btn) => {
    btn.addEventListener("click", () => {
      estado.riscoFiltro = btn.getAttribute("data-risco");
      document.querySelectorAll("#risco-filtros .chip").forEach((b) => b.classList.toggle("active", b === btn));
      renderizarListaArquivos();
    });
  });

  document.getElementById("file-search").addEventListener("input", (ev) => {
    estado.buscaArquivo = ev.target.value || "";
    renderizarListaArquivos();
  });

  // --- Inspetor Lazy de Arquivo + Git Blame Popover ---
  async function selecionarArquivo(item) {
    if (estado.diffAbortController) {
      estado.diffAbortController.abort();
    }
    const controller = new AbortController();
    estado.diffAbortController = controller;
    const reqSeq = ++estado.diffReqSeq;

    estado.arquivoSelecionado = item.caminho;
    renderizarListaArquivos();

    document.getElementById("inspector-empty").hidden = true;
    document.getElementById("inspector-content").hidden = false;
    document.getElementById("insp-caminho").textContent = item.caminho;
    const diffBox = document.getElementById("insp-diff-box");
    limpar(diffBox);
    diffBox.appendChild(
      el("div", { className: "loading-box" }, [
        el("span", { className: "spinner", "aria-hidden": "true" }),
        el("span", { textContent: "Descompilando e carregando diff sob demanda..." }),
      ])
    );

    try {
      const dados = await apiPost(
        "/api/diff",
        {
          session_id: estado.sessionId,
          caminho: item.caminho,
        },
        controller.signal
      );
      if (reqSeq !== estado.diffReqSeq) return;
      renderizarInspetor(dados, item);
    } catch (err) {
      if (err && err.name === "AbortError") return;
      if (reqSeq !== estado.diffReqSeq) return;
      limpar(diffBox);
      diffBox.appendChild(el("div", { className: "empty-state", textContent: "Erro: " + err.message }));
    }
  }

  function renderizarInspetor(dados, itemResumo) {
    const metaEl = document.getElementById("insp-meta");
    limpar(metaEl);
    metaEl.appendChild(el("span", { className: "tag", textContent: (dados.status || "").toUpperCase() }));
    if (itemResumo.delta_formatado) metaEl.appendChild(el("span", { textContent: "Variação: " + itemResumo.delta_formatado }));
    if (itemResumo.risco && itemResumo.risco.nivel) {
      metaEl.appendChild(el("span", { className: "tag risco-" + nivelRiscoSeguro(itemResumo.risco.nivel), textContent: "RISCO " + itemResumo.risco.nivel.toUpperCase() }));
    }

    const achBox = document.getElementById("insp-achados");
    limpar(achBox);
    if (dados.risco && dados.risco.achados && dados.risco.achados.length) {
      achBox.hidden = false;
      achBox.appendChild(el("h4", { textContent: "Achados de Risco (" + dados.risco.achados.length + ")" }));
      const ul = el("ul", { className: "finding-list" });
      for (const a of dados.risco.achados) {
        const li = el("li", null, [
          el("span", { className: "tag risco-" + nivelRiscoSeguro(a.nivel), textContent: (a.nivel || "").toUpperCase() }),
          " ",
          el("strong", { textContent: a.titulo || "" }),
          a.detalhe ? " — " + a.detalhe : "",
        ]);
        ul.appendChild(li);
      }
      achBox.appendChild(ul);
    } else {
      achBox.hidden = true;
    }

    const comBox = document.getElementById("insp-commits");
    limpar(comBox);
    if (dados.commits && dados.commits.length) {
      comBox.hidden = false;
      comBox.appendChild(el("h4", { textContent: "Commits Git Relacionados" }));
      const ul = el("ul", { className: "commit-list" });
      for (const c of dados.commits) {
        const dataCurta = (c.data || "").slice(0, 10);
        const li = el("li", null, [
          criarLinkSeguro(c.hash || "commit", c.url_commit),
          " · " + dataCurta + " · " + (c.autor || "") + " — " + (c.mensagem || ""),
        ]);
        if (c.mr_id) {
          li.appendChild(document.createTextNode(" "));
          li.appendChild(criarLinkSeguro("[" + c.mr_id + "]", c.url_mr));
        }
        ul.appendChild(li);
      }
      comBox.appendChild(ul);
    } else {
      comBox.hidden = true;
    }

    const diffBox = document.getElementById("insp-diff-box");
    limpar(diffBox);
    const linhasBrutas = dados.linhas || [];
    const linhasRast = (dados.rastreabilidade && Array.isArray(dados.rastreabilidade.linhas)) ? dados.rastreabilidade.linhas : [];
    const linhas = linhasBrutas.length ? linhasBrutas : linhasRast.map((rl) => rl.conteudo || "");
    if (!linhas.length) {
      diffBox.appendChild(el("div", { className: "empty-state", textContent: "Sem diferenças textuais neste arquivo." }));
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
          const contSpan = el("span", {
            className: "blame-cont" + (opCls ? " " + opCls : ""),
            title: "Continuação do bloco de alteração",
          });
          blameCell.appendChild(contSpan);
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
          if (mrBadge) {
            childrenPill.push(el("span", { className: "pill-mr", textContent: String(mrBadge) }));
          }
          const btnBlame = el("button", {
            type: "button",
            className: "blame-pill" + (opCls ? " " + opCls : ""),
          }, childrenPill);
          btnBlame.addEventListener("click", (ev) => {
            ev.stopPropagation();
            abrirBlamePopover(btnBlame, infoBlame, commitsMapa);
          });
          blameCell.appendChild(btnBlame);
        }
      } else {
        ultimoGrupoSig = "";
      }

      const row = el("div", { className: "diff-grid-row" }, [
        blameCell,
        el("span", { className: "diff-lnum", textContent: numBaseTxt }),
        el("span", { className: "diff-lnum", textContent: numAlvoTxt }),
        el("div", { className: cls, textContent: linha }),
      ]);
      frag.appendChild(row);
    }

    grid.appendChild(frag);
    diffBox.appendChild(grid);

    if (linhas.length > MAX_DIFF_LINHAS) {
      diffBox.appendChild(el("div", {
        className: "diff-truncated-banner",
        textContent: "Exibindo " + MAX_DIFF_LINHAS + " de " + linhas.length + " linhas. Exporte o relatório HTML para visualizar o arquivo completo.",
      }));
    }
  }

  document.getElementById("btn-toggle-blame").addEventListener("click", () => {
    const diffBox = document.getElementById("insp-diff-box");
    const btn = document.getElementById("btn-toggle-blame");
    const oculto = diffBox.classList.toggle("hide-blame");
    btn.textContent = oculto ? "Exibir autoria" : "Ocultar autoria";
    btn.setAttribute("aria-pressed", oculto ? "false" : "true");
  });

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
      className: "legend-item " + (op === "adicionado" ? "legend-add" : op === "modificado" ? "legend-mod" : "legend-del"),
      textContent: op === "adicionado" ? "+ Código Adicionado" : op === "modificado" ? "~ Código Modificado" : "- Código Removido",
    });
    const closeBtn = el("button", {
      type: "button",
      className: "blame-popover-close",
      textContent: "\u00d7",
      "aria-label": "Fechar detalhes",
    });
    closeBtn.addEventListener("click", () => { pop.hidden = true; });
    header.appendChild(badge);
    header.appendChild(closeBtn);
    pop.appendChild(header);

    if (c) {
      const rotuloP = op === "removido"
        ? "Commit que removeu"
        : (op === "modificado" ? "Commit da alteração" : "Commit que introduziu");
      pop.appendChild(construirSecaoCommitPopover(rotuloP, c));
    }
    if (o) {
      pop.appendChild(construirSecaoCommitPopover("Origem histórica (introduzido originalmente por)", o));
    }

    pop.hidden = false;
    const rect = ancora.getBoundingClientRect();
    const popRect = pop.getBoundingClientRect();
    pop.style.top = Math.min(window.innerHeight - popRect.height - 12, Math.max(12, rect.bottom + 6)) + "px";
    pop.style.left = Math.min(window.innerWidth - popRect.width - 12, Math.max(12, rect.left)) + "px";
  }

  document.addEventListener("click", (ev) => {
    const pop = document.getElementById("blame-popover");
    if (!pop.hidden && !pop.contains(ev.target)) pop.hidden = true;
  });

  document.addEventListener("keydown", (ev) => {
    const pop = document.getElementById("blame-popover");
    if (ev.key === "Escape" && pop && !pop.hidden) pop.hidden = true;
  });

  // --- Exportação / Download ---
  document.querySelectorAll(".btn-export").forEach((btn) => {
    btn.addEventListener("click", async () => {
      if (!estado.sessionId || btn.disabled) return;
      const fmt = btn.getAttribute("data-fmt");
      const textoOrig = btn.textContent;
      try {
        btn.disabled = true;
        btn.textContent = "Gerando...";
        const { blob, filename } = await apiPostBlob("/api/exportar", {
          session_id: estado.sessionId,
          formato: fmt,
        });
        const urlObj = URL.createObjectURL(blob);
        const link = el("a", { href: urlObj, download: filename });
        document.body.appendChild(link);
        link.click();
        document.body.removeChild(link);
        URL.revokeObjectURL(urlObj);
      } catch (err) {
        mostrarToast("Erro ao exportar: " + err.message);
      } finally {
        btn.textContent = textoOrig;
        btn.disabled = false;
      }
    });
  });

  // --- Navegador Visual Dual (Local / SSH) ---
  function definirCarregandoNavegador(ativo, mensagem) {
    estado.navCarregando = Boolean(ativo);
    const statusBox = document.getElementById("nav-status");
    const statusTxt = document.getElementById("nav-status-texto");
    if (statusBox && statusTxt) {
      statusBox.hidden = !ativo;
      statusTxt.textContent = mensagem || "Carregando...";
    }

    const idsControle = [
      "nav-tab-local",
      "nav-tab-ssh",
      "nav-local-ir",
      "nav-local-subir",
      "nav-local-atualizar",
      "nav-local-escolher-pasta",
      "nav-ssh-conectar",
      "nav-ssh-subir",
      "nav-ssh-atualizar",
    ];
    for (const id of idsControle) {
      const node = document.getElementById(id);
      if (node) node.disabled = ativo;
    }

    const btnSsh = document.getElementById("nav-ssh-conectar");
    if (btnSsh) btnSsh.textContent = ativo && estado.navModo === "ssh" ? "Conectando..." : "Listar";
    const btnIr = document.getElementById("nav-local-ir");
    if (btnIr) btnIr.textContent = ativo && estado.navModo === "local" ? "Lendo..." : "Ir";

    document.querySelectorAll("#nav-unidades button, #nav-tbody button").forEach((b) => {
      b.disabled = ativo;
    });
  }

  function _obterCacheNav(chave) {
    const entrada = estado.navCache.get(chave);
    if (!entrada) return null;
    if (Date.now() - entrada.ts > NAV_CACHE_TTL_MS) {
      estado.navCache.delete(chave);
      return null;
    }
    return entrada.dados;
  }

  function _salvarCacheNav(chave, dados) {
    if (estado.navCache.has(chave)) {
      estado.navCache.delete(chave);
    }
    estado.navCache.set(chave, { ts: Date.now(), dados: dados });
    while (estado.navCache.size > NAV_CACHE_MAX) {
      const maisAntiga = estado.navCache.keys().next().value;
      estado.navCache.delete(maisAntiga);
    }
  }
  function _prefixoSshPorTarget(targetId) {
    return targetId === "pub-remoto" ? "pub-ssh-" : "cmp-ssh-";
  }

  function _ehUriSshTexto(val) {
    const t = (val || "").trim();
    if (!t || /^[a-zA-Z]:[\\/]/.test(t)) return false;
    if (/^(?:ssh|sftp):\/\//i.test(t)) return true;
    return /^(?:[a-zA-Z0-9_.-]+@)?[a-zA-Z0-9_.-]{2,}:[^:]/.test(t);
  }

  function carregarCredenciaisSshParaModal() {
    const pref = _prefixoSshPorTarget(estado.navTargetId);
    for (const campo of ["porta", "chave", "senha"]) {
      const origemEl = document.getElementById(pref + campo);
      const navEl = document.getElementById("nav-ssh-" + campo);
      if (origemEl && navEl) {
        navEl.value = origemEl.value || "";
      }
    }
    const navUriEl = document.getElementById("nav-ssh-uri");
    if (estado.navTargetId) {
      const alvoEl = document.getElementById(estado.navTargetId);
      if (alvoEl && _ehUriSshTexto(alvoEl.value)) {
        navUriEl.value = alvoEl.value.trim();
      } else if (navUriEl && !alvoEl.value.trim()) {
        navUriEl.value = "";
      }
    }
  }

  function sincronizarCredenciaisSshDoModal() {
    const pref = _prefixoSshPorTarget(estado.navTargetId);
    for (const campo of ["porta", "chave", "senha"]) {
      const origemEl = document.getElementById(pref + campo);
      const navEl = document.getElementById("nav-ssh-" + campo);
      if (origemEl && navEl && navEl.value) {
        origemEl.value = navEl.value;
      }
    }
  }

  function alternarModoNavegador(modo) {
    const modoEfetivo = estado.navLocalOnly ? "local" : modo;
    estado.navModo = modoEfetivo;
    const tabLocal = document.getElementById("nav-tab-local");
    const tabSsh = document.getElementById("nav-tab-ssh");
    if (tabLocal) tabLocal.classList.toggle("active", modoEfetivo === "local");
    if (tabSsh) {
      tabSsh.hidden = Boolean(estado.navLocalOnly);
      tabSsh.classList.toggle("active", modoEfetivo === "ssh");
    }
    document.getElementById("nav-local-controls").hidden = modoEfetivo !== "local";
    document.getElementById("nav-ssh-controls").hidden = modoEfetivo !== "ssh";
    if (modoEfetivo === "local") {
      carregarPastaLocal(estado.navLocalAtual || "");
    } else {
      carregarCredenciaisSshParaModal();
      limpar(document.getElementById("nav-tbody"));
    }
  }

  function renderizarPastaLocal(dados) {
    estado.navLocalAtual = dados.caminho_atual;
    estado.navLocalPai = dados.caminho_pai;
    document.getElementById("nav-local-path").value = dados.caminho_atual;

    const uniEl = document.getElementById("nav-unidades");
    limpar(uniEl);
    for (const u of dados.unidades || []) {
      const b = el("button", { type: "button", className: "chip", textContent: u });
      b.addEventListener("click", () => carregarPastaLocal(u));
      uniEl.appendChild(b);
    }

    const tbody = document.getElementById("nav-tbody");
    limpar(tbody);
    let renderizados = 0;
    for (const item of dados.itens || []) {
      if (estado.navOnlyDirs && !item.eh_diretorio) continue;
      renderizados += 1;
      const btnAcao = el("button", {
        type: "button",
        className: "btn " + (item.eh_diretorio ? "btn-secondary" : "btn-primary"),
        textContent: item.eh_diretorio ? "Abrir" : "Selecionar",
      });
      btnAcao.addEventListener("click", () => {
        if (estado.navCarregando) return;
        if (item.eh_diretorio) carregarPastaLocal(item.caminho);
        else confirmarSelecaoNavegador(item.caminho);
      });
      const tr = el("tr", null, [
        el("td", null, el("code", { textContent: (item.eh_diretorio ? "[DIR] " : "") + item.nome })),
        el("td", { textContent: item.tamanho_formatado || "-" }),
        el("td", { textContent: item.eh_diretorio ? "Diretório" : item.eh_pacote ? "Pacote / Fonte" : "Arquivo" }),
        el("td", null, btnAcao),
      ]);
      tr.addEventListener("dblclick", () => {
        if (estado.navCarregando) return;
        if (item.eh_diretorio) carregarPastaLocal(item.caminho);
        else confirmarSelecaoNavegador(item.caminho);
      });
      tbody.appendChild(tr);
    }
    if (estado.navOnlyDirs && renderizados === 0) {
      tbody.appendChild(el("tr", null, el("td", {
        colspan: "4",
        className: "muted",
        textContent: "Nenhuma subpasta neste diretório. Clique em \"Usar Pasta Atual\" para selecionar este diretório.",
      })));
    }
  }

  async function carregarPastaLocal(caminho, forcar) {
    if (estado.navCarregando) {
      if (forcar && estado.navAbortController) {
        estado.navAbortController.abort();
      } else {
        return;
      }
    }
    const chave = "local::" + (caminho || "__CWD__");
    if (!forcar) {
      const cached = _obterCacheNav(chave);
      if (cached) {
        renderizarPastaLocal(cached);
        return;
      }
    }

    const controller = new AbortController();
    estado.navAbortController = controller;
    const reqSeq = ++estado.navReqSeq;
    definirCarregandoNavegador(true, "Listando pasta local...");

    try {
      const dados = await apiPost("/api/local/listar", { caminho: caminho || null }, controller.signal);
      if (reqSeq !== estado.navReqSeq) return;
      _salvarCacheNav(chave, dados);
      if (dados.caminho_atual) _salvarCacheNav("local::" + dados.caminho_atual, dados);
      renderizarPastaLocal(dados);
    } catch (err) {
      if (err && err.name === "AbortError") return;
      mostrarToast("Erro ao listar diretório: " + err.message);
    } finally {
      if (reqSeq === estado.navReqSeq) {
        estado.navAbortController = null;
        definirCarregandoNavegador(false);
      }
    }
  }

  function renderizarPastaSsh(uri, dados) {
    const uriLimpa = _uriSemSenhaParaCache(uri);
    estado.navSshBaseUri = uriLimpa;
    document.getElementById("nav-ssh-uri").value = uriLimpa;
    const tbody = document.getElementById("nav-tbody");
    limpar(tbody);
    for (const item of dados.itens || []) {
      const uriItem = uriLimpa.replace(/\/+$/, "") + "/" + item.nome;
      const btnAcao = el("button", {
        type: "button",
        className: "btn " + (item.eh_diretorio ? "btn-secondary" : "btn-primary"),
        textContent: item.eh_diretorio ? "Abrir" : "Selecionar",
      });
      btnAcao.addEventListener("click", () => {
        if (estado.navCarregando) return;
        if (item.eh_diretorio) carregarPastaSsh(uriItem);
        else confirmarSelecaoNavegador(uriItem);
      });
      const modTexto = (item.modificado_em || "").slice(0, 19).replace("T", " ");
      const tr = el("tr", null, [
        el("td", null, el("code", { textContent: (item.eh_diretorio ? "[DIR] " : "") + item.nome })),
        el("td", { textContent: item.tamanho_formatado || "-" }),
        el("td", { textContent: ((item.permissoes || "") + " " + modTexto).trim() || "-" }),
        el("td", null, btnAcao),
      ]);
      tr.addEventListener("dblclick", () => {
        if (estado.navCarregando) return;
        if (item.eh_diretorio) carregarPastaSsh(uriItem);
        else confirmarSelecaoNavegador(uriItem);
      });
      tbody.appendChild(tr);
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
    } catch (_) {}
    return { uriLimpa: t, senhaEmbutida: null };
  }

  function _uriSemSenhaParaCache(uri) {
    return _extrairSenhaUriSsh(uri).uriLimpa;
  }

  async function carregarPastaSsh(uriForcada, forcar) {
    if (estado.navCarregando) {
      if (forcar && estado.navAbortController) {
        estado.navAbortController.abort();
      } else {
        return;
      }
    }
    const uriBruta = (uriForcada || document.getElementById("nav-ssh-uri").value).trim();
    if (!uriBruta) {
      mostrarToast("Informe a URI SSH para listar (ex: usuario@host:/opt/app).");
      return;
    }
    const { uriLimpa: uri, senhaEmbutida } = _extrairSenhaUriSsh(uriBruta);
    const inputNavUri = document.getElementById("nav-ssh-uri");
    const inputNavSenha = document.getElementById("nav-ssh-senha");
    if (senhaEmbutida) {
      if (inputNavUri) inputNavUri.value = uri;
      if (inputNavSenha) inputNavSenha.value = senhaEmbutida;
    }
    sincronizarCredenciaisSshDoModal();

    const porta = document.getElementById("nav-ssh-porta").value.trim() || "";
    const chaveSsh = document.getElementById("nav-ssh-chave").value.trim() || "";
    const senhaSsh = senhaEmbutida || (inputNavSenha ? inputNavSenha.value : "") || null;
    const chaveCache = "ssh::" + uri + "::" + porta + "::" + chaveSsh;

    if (!forcar) {
      const cached = _obterCacheNav(chaveCache);
      if (cached) {
        renderizarPastaSsh(uri, cached);
        return;
      }
    }

    const controller = new AbortController();
    estado.navAbortController = controller;
    const reqSeq = ++estado.navReqSeq;
    definirCarregandoNavegador(true, "Conectando ao servidor SSH e listando diretório...");

    try {
      const dados = await apiPost(
        "/api/remoto/listar",
        {
          destino_uri: uri,
          porta_ssh: porta || null,
          chave_ssh: chaveSsh || null,
          senha_ssh: senhaSsh,
        },
        controller.signal
      );
      if (reqSeq !== estado.navReqSeq) return;
      _salvarCacheNav(chaveCache, dados);
      renderizarPastaSsh(uri, dados);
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
    if (estado.navModo === "ssh") {
      sincronizarCredenciaisSshDoModal();
    }
    if (estado.navTargetId) {
      const campo = document.getElementById(estado.navTargetId);
      if (campo) campo.value = valor;
      if (estado.navTargetId === "cmp-repo-git" && valor) {
        const cbCommits = document.getElementById("cmp-com-commits");
        if (cbCommits) cbCommits.checked = true;
      }
    }
    document.getElementById("modal-navegador").hidden = true;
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
        if (caminhoRel && caminhoRel !== ".") {
          carregarPastaSsh(prefixoScp + ".");
        }
      }
      return;
    }
    if (idx < 0) return;
    if (esquemaIdx >= 0 && idx <= esquemaIdx + 2) return;
    let pai = uri.slice(0, idx);
    if (esquemaIdx >= 0 && idx === uri.indexOf("/", esquemaIdx + 3)) {
      pai += "/";
    } else if (pai.endsWith(":")) {
      pai += "/";
    } else if (!pai) {
      pai = "/";
    }
    carregarPastaSsh(pai);
  });
  document.getElementById("nav-ssh-atualizar").addEventListener("click", () => carregarPastaSsh(null, true));

  // --- Publicar (SSH) com Modal de Preview e Confirmação ---
  document.getElementById("form-publicar").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const btnPrev = document.getElementById("btn-pub-preview");
    if (btnPrev && btnPrev.disabled) return;

    const origemLocal = document.getElementById("pub-local").value.trim();
    const pubRemotoEl = document.getElementById("pub-remoto");
    const pubSenhaEl = document.getElementById("pub-ssh-senha");
    const extrRemoto = _extrairSenhaUriSsh(pubRemotoEl.value);
    if (extrRemoto.senhaEmbutida) {
      pubRemotoEl.value = extrRemoto.uriLimpa;
      if (pubSenhaEl && !pubSenhaEl.value) pubSenhaEl.value = extrRemoto.senhaEmbutida;
    }
    const destinoRemoto = pubRemotoEl.value.trim();
    const chave = document.getElementById("pub-ssh-chave").value.trim() || null;
    const porta = document.getElementById("pub-ssh-porta").value.trim() || null;
    const senhaPub = (pubSenhaEl ? pubSenhaEl.value : "") || extrRemoto.senhaEmbutida || null;
    const criarBackup = document.getElementById("pub-backup").checked;
    const verificar = document.getElementById("pub-verify").checked;

    const txtOrig = btnPrev ? btnPrev.textContent : "";
    if (btnPrev) {
      btnPrev.disabled = true;
      btnPrev.textContent = "Calculando SHA-256...";
    }

    try {
      const prev = await apiPost("/api/publicar/preview", {
        caminho_origem_local: origemLocal,
        destino_remoto: destinoRemoto,
        chave_ssh: chave,
        porta_ssh: porta,
        criar_backup: criarBackup,
        verificar_integridade: verificar,
        session_id: estado.sessionId,
      });

      estado.previewDeployPendente = {
        caminho_origem_local: origemLocal,
        destino_remoto: destinoRemoto,
        chave_ssh: chave,
        porta_ssh: porta,
        senha_ssh: senhaPub,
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
        body.appendChild(el("div", { className: "tag risco-" + nivelPrev, textContent: "Sessão atual — Risco Geral: " + nivelPrev.toUpperCase() }));
      }
      document.getElementById("modal-deploy").hidden = false;
    } catch (err) {
      mostrarToast("Erro ao preparar publicação: " + err.message);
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
    const pubSenhaEl = document.getElementById("pub-ssh-senha");
    if (pubSenhaEl) pubSenhaEl.value = "";
    const navSenhaEl = document.getElementById("nav-ssh-senha");
    if (navSenhaEl) navSenhaEl.value = "";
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
      resCard.appendChild(el("h3", { textContent: "Publicação concluída com sucesso" }));
      resCard.appendChild(el("p", null, [el("strong", { textContent: "Destino: " }), el("code", { textContent: res.destino_remoto || "" })]));
      if (res.backup_remoto) {
        resCard.appendChild(el("p", null, [el("strong", { textContent: "Backup remoto: " }), el("code", { textContent: res.backup_remoto })]));
      }
      resCard.appendChild(el("p", null, [el("strong", { textContent: "SHA-256 validado: " }), el("code", { textContent: res.sha256 || "" })]));
      mostrarToast("Pacote publicado com sucesso.", true);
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
    if (estado.audAbortController) {
      estado.audAbortController.abort();
    }
    const controller = new AbortController();
    estado.audAbortController = controller;
    const reqSeq = ++estado.audReqSeq;

    const btnAud = document.getElementById("btn-aud-refresh");
    const audOpEl = document.getElementById("aud-op");
    const audStEl = document.getElementById("aud-status");
    if (btnAud) {
      btnAud.disabled = true;
      btnAud.textContent = "Carregando...";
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
          limite: limite,
        },
        controller.signal
      );
      if (reqSeq !== estado.audReqSeq) return;
      const tbody = document.getElementById("aud-tbody");
      limpar(tbody);
      for (const reg of dados.registros || []) {
        const d = reg.detalhes || {};
        let resumo = "-";
        if (d.pacote_base) resumo = d.pacote_base + " → " + (d.pacote_alvo || "");
        else if (d.destino_remoto) resumo = (d.origem_local || "") + " → " + d.destino_remoto;

        const detPre = el("pre", { textContent: JSON.stringify(d, null, 2), hidden: true });
        const btnVer = el("button", { type: "button", className: "btn btn-ghost", textContent: "Ver JSON" });
        btnVer.addEventListener("click", () => {
          detPre.hidden = !detPre.hidden;
        });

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
          btnAud.textContent = "Atualizar";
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
