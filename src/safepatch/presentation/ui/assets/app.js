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
    navLocalAtual: "",
    navLocalPai: null,
    navSshBaseUri: "",
    previewDeployPendente: null,
  };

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
    try {
      const u = new URL(url);
      return u.protocol === "http:" || u.protocol === "https:" ? u.href : "";
    } catch (_) {
      return "";
    }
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

  async function apiPost(url, payload) {
    const resp = await fetch(url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-SafePatch-Token": TOKEN,
      },
      body: JSON.stringify(payload || {}),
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

  async function apiPostBlob(url, payload) {
    const resp = await fetch(url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-SafePatch-Token": TOKEN,
      },
      body: JSON.stringify(payload || {}),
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
    const caminhoBase = document.getElementById("cmp-base").value.trim();
    const caminhoAlvo = document.getElementById("cmp-alvo").value.trim();
    if (!caminhoBase || !caminhoAlvo) {
      mostrarToast("Informe os caminhos Base e Alvo antes de comparar.");
      return;
    }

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
      const semRisco = document.getElementById("cmp-sem-risco").checked;
      const resp = await apiPost("/api/comparar", {
        caminho_base: caminhoBase,
        caminho_alvo: caminhoAlvo,
        filtros: listaPorVirgula(document.getElementById("cmp-filtros").value),
        ignorar: listaPorVirgula(document.getElementById("cmp-ignorar").value),
        analisar_risco: !semRisco && document.getElementById("cmp-analise-risco").checked,
        desativar_risco: semRisco,
        incluir_commits: document.getElementById("cmp-com-commits").checked,
        desativar_commits_por_linha: document.getElementById("cmp-sem-linhas").checked,
        limite_commits: Number(document.getElementById("cmp-limite-commits").value || 5),
        caminho_repo_git: document.getElementById("cmp-repo-git").value.trim() || null,
        url_repo_git: document.getElementById("cmp-url-git").value.trim() || null,
        chave_ssh: document.getElementById("cmp-ssh-chave").value.trim() || null,
        porta_ssh: document.getElementById("cmp-ssh-porta").value.trim() || null,
        senha_ssh: document.getElementById("cmp-ssh-senha").value || null,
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
      const nivel = rel.risco.nivel_geral || "nenhum";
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
            el("td", null, el("span", { className: "tag risco-" + (d.nivel_risco || "baixo"), textContent: (d.nivel_risco || "").toUpperCase() })),
            el("td", null, el("code", { textContent: d.caminho || "" })),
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
        subParts.push(el("span", { className: "tag risco-" + item.risco.nivel, textContent: "Risco: " + item.risco.nivel.toUpperCase() }));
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
    estado.arquivoSelecionado = item.caminho;
    renderizarListaArquivos();

    document.getElementById("inspector-empty").hidden = true;
    document.getElementById("inspector-content").hidden = false;
    document.getElementById("insp-caminho").textContent = item.caminho;
    const diffBox = document.getElementById("insp-diff-box");
    limpar(diffBox);
    diffBox.appendChild(el("div", { className: "empty-state", textContent: "Carregando diff sob demanda..." }));

    try {
      const dados = await apiPost("/api/diff", {
        session_id: estado.sessionId,
        caminho: item.caminho,
      });
      renderizarInspetor(dados, item);
    } catch (err) {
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
      metaEl.appendChild(el("span", { className: "tag risco-" + itemResumo.risco.nivel, textContent: "RISCO " + itemResumo.risco.nivel.toUpperCase() }));
    }

    const achBox = document.getElementById("insp-achados");
    limpar(achBox);
    if (dados.risco && dados.risco.achados && dados.risco.achados.length) {
      achBox.hidden = false;
      achBox.appendChild(el("h4", { textContent: "Achados de Risco (" + dados.risco.achados.length + ")" }));
      const ul = el("ul", { className: "finding-list" });
      for (const a of dados.risco.achados) {
        const li = el("li", null, [
          el("span", { className: "tag risco-" + (a.nivel || "baixo"), textContent: (a.nivel || "").toUpperCase() }),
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
        const dataCurta = (c.data_iso || "").slice(0, 10);
        const li = el("li", null, [
          criarLinkSeguro(c.hash_curto || "commit", c.url_commit),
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
    const linhas = dados.linhas || [];
    if (!linhas.length) {
      diffBox.appendChild(el("div", { className: "empty-state", textContent: "Sem diferenças textuais neste arquivo." }));
      return;
    }

    const mapaRast = new Map();
    if (dados.rastreabilidade && dados.rastreabilidade.linhas) {
      for (const rl of dados.rastreabilidade.linhas) {
        mapaRast.set(rl.indice_linha_diff, rl);
      }
    }

    linhas.forEach((linhaRaw, idx) => {
      const linha = linhaRaw.replace(/\r?\n$/, "");
      let cls = "diff-code";
      if (linha.startsWith("+++") || linha.startsWith("---") || linha.startsWith("diff ")) cls += " diff-meta";
      else if (linha.startsWith("@@")) cls += " diff-hunk";
      else if (linha.startsWith("+")) cls += " diff-add";
      else if (linha.startsWith("-")) cls += " diff-del";

      const row = el("div", { className: "diff-row" });
      const blameCell = el("div", { className: "blame-cell" });
      const infoBlame = mapaRast.get(idx);
      if (infoBlame && infoBlame.commit) {
        const c = infoBlame.commit;
        const btnBlame = el("button", {
          type: "button",
          className: "blame-pill",
          textContent: (c.hash_curto || "") + " " + (c.autor || "").split(" ")[0],
        });
        btnBlame.addEventListener("click", (ev) => {
          ev.stopPropagation();
          abrirBlamePopover(btnBlame, infoBlame);
        });
        blameCell.appendChild(btnBlame);
      }
      row.appendChild(blameCell);
      row.appendChild(el("div", { className: cls, textContent: linha }));
      diffBox.appendChild(row);
    });
  }

  document.getElementById("btn-toggle-blame").addEventListener("click", () => {
    const diffBox = document.getElementById("insp-diff-box");
    const oculto = diffBox.classList.toggle("hide-blame");
    document.getElementById("btn-toggle-blame").textContent = oculto ? "Exibir autoria" : "Ocultar autoria";
  });

  function abrirBlamePopover(ancora, info) {
    const pop = document.getElementById("blame-popover");
    limpar(pop);
    const c = info.commit;
    pop.appendChild(el("h4", { textContent: "Operação: " + (info.operacao || "").toUpperCase() }));
    pop.appendChild(el("p", null, [criarLinkSeguro(c.hash_curto || "", c.url_commit), " — ", el("strong", { textContent: c.autor || "" })]));
    pop.appendChild(el("p", { className: "muted", textContent: (c.data_iso || "") + " · " + (c.mensagem || "") }));
    if (c.mr_id) {
      pop.appendChild(el("p", null, ["MR/PR: ", criarLinkSeguro(c.mr_id + (c.mr_titulo ? " — " + c.mr_titulo : ""), c.url_mr)]));
    }
    if (info.commit_origem) {
      const o = info.commit_origem;
      pop.appendChild(el("h4", { textContent: "Introduzido originalmente por" }));
      pop.appendChild(el("p", null, [criarLinkSeguro(o.hash_curto || "", o.url_commit), " — ", (o.autor || ""), " (", (o.data_iso || "").slice(0, 10), ")"]));
    }
    pop.hidden = false;
    const rect = ancora.getBoundingClientRect();
    pop.style.top = Math.min(window.innerHeight - 200, Math.max(12, rect.bottom + 6)) + "px";
    pop.style.left = Math.min(window.innerWidth - 350, Math.max(12, rect.left)) + "px";
  }

  document.addEventListener("click", (ev) => {
    const pop = document.getElementById("blame-popover");
    if (!pop.hidden && !pop.contains(ev.target)) pop.hidden = true;
  });

  // --- Exportação / Download ---
  document.querySelectorAll(".btn-export").forEach((btn) => {
    btn.addEventListener("click", async () => {
      if (!estado.sessionId) return;
      const fmt = btn.getAttribute("data-fmt");
      try {
        btn.disabled = true;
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
        btn.disabled = false;
      }
    });
  });

  // --- Navegador Visual Dual (Local / SSH) ---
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
    estado.navModo = modo;
    document.getElementById("nav-tab-local").classList.toggle("active", modo === "local");
    document.getElementById("nav-tab-ssh").classList.toggle("active", modo === "ssh");
    document.getElementById("nav-local-controls").hidden = modo !== "local";
    document.getElementById("nav-ssh-controls").hidden = modo !== "ssh";
    if (modo === "local") {
      carregarPastaLocal(estado.navLocalAtual || "");
    } else {
      carregarCredenciaisSshParaModal();
      limpar(document.getElementById("nav-tbody"));
    }
  }

  async function carregarPastaLocal(caminho) {
    try {
      const dados = await apiPost("/api/local/listar", { caminho: caminho || null });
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
      for (const item of dados.itens || []) {
        const btnAcao = el("button", {
          type: "button",
          className: "btn " + (item.eh_diretorio ? "btn-secondary" : "btn-primary"),
          textContent: item.eh_diretorio ? "Abrir" : "Selecionar",
        });
        btnAcao.addEventListener("click", () => {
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
          if (item.eh_diretorio) carregarPastaLocal(item.caminho);
          else confirmarSelecaoNavegador(item.caminho);
        });
        tbody.appendChild(tr);
      }
    } catch (err) {
      mostrarToast("Erro ao listar diretório: " + err.message);
    }
  }

  async function carregarPastaSsh(uriForcada) {
    const uri = (uriForcada || document.getElementById("nav-ssh-uri").value).trim();
    if (!uri) {
      mostrarToast("Informe a URI SSH para listar (ex: usuario@host:/opt/app).");
      return;
    }
    sincronizarCredenciaisSshDoModal();
    try {
      const dados = await apiPost("/api/remoto/listar", {
        destino_uri: uri,
        porta_ssh: document.getElementById("nav-ssh-porta").value.trim() || null,
        chave_ssh: document.getElementById("nav-ssh-chave").value.trim() || null,
        senha_ssh: document.getElementById("nav-ssh-senha").value || null,
      });
      estado.navSshBaseUri = uri;
      document.getElementById("nav-ssh-uri").value = uri;
      const tbody = document.getElementById("nav-tbody");
      limpar(tbody);
      for (const item of dados.itens || []) {
        const uriItem = uri.replace(/\/+$/, "") + "/" + item.nome;
        const btnAcao = el("button", {
          type: "button",
          className: "btn " + (item.eh_diretorio ? "btn-secondary" : "btn-primary"),
          textContent: item.eh_diretorio ? "Abrir" : "Selecionar",
        });
        btnAcao.addEventListener("click", () => {
          if (item.eh_diretorio) carregarPastaSsh(uriItem);
          else confirmarSelecaoNavegador(uriItem);
        });
        const tr = el("tr", null, [
          el("td", null, el("code", { textContent: (item.eh_diretorio ? "[DIR] " : "") + item.nome })),
          el("td", { textContent: item.tamanho_formatado || "-" }),
          el("td", { textContent: (item.permissoes || "") + " " + (item.data_modificacao || "") }),
          el("td", null, btnAcao),
        ]);
        tbody.appendChild(tr);
      }
    } catch (err) {
      mostrarToast("Erro SSH: " + err.message);
    }
  }

  function confirmarSelecaoNavegador(valor) {
    if (estado.navModo === "ssh") {
      sincronizarCredenciaisSshDoModal();
    }
    if (estado.navTargetId) {
      const campo = document.getElementById(estado.navTargetId);
      if (campo) campo.value = valor;
    }
    document.getElementById("modal-navegador").hidden = true;
  }

  document.querySelectorAll(".btn-browse").forEach((btn) => {
    btn.addEventListener("click", () => {
      estado.navTargetId = btn.getAttribute("data-target");
      const modo = btn.getAttribute("data-mode") || "local";
      document.getElementById("nav-alvo-label").textContent = estado.navTargetId;
      document.getElementById("modal-navegador").hidden = false;
      alternarModoNavegador(modo);
    });
  });

  document.getElementById("nav-fechar").addEventListener("click", () => {
    document.getElementById("modal-navegador").hidden = true;
  });
  document.getElementById("nav-tab-local").addEventListener("click", () => alternarModoNavegador("local"));
  document.getElementById("nav-tab-ssh").addEventListener("click", () => alternarModoNavegador("ssh"));
  document.getElementById("nav-local-ir").addEventListener("click", () => carregarPastaLocal(document.getElementById("nav-local-path").value));
  document.getElementById("nav-local-subir").addEventListener("click", () => {
    if (estado.navLocalPai) carregarPastaLocal(estado.navLocalPai);
  });
  document.getElementById("nav-local-escolher-pasta").addEventListener("click", () => {
    if (estado.navLocalAtual) confirmarSelecaoNavegador(estado.navLocalAtual);
  });
  document.getElementById("nav-ssh-conectar").addEventListener("click", () => carregarPastaSsh());
  document.getElementById("nav-ssh-subir").addEventListener("click", () => {
    const uri = (document.getElementById("nav-ssh-uri").value || "").trim().replace(/\/+$/, "");
    const idx = uri.lastIndexOf("/");
    if (idx > 0) carregarPastaSsh(uri.slice(0, idx) || "/");
  });

  // --- Publicar (SSH) com Modal de Preview e Confirmação ---
  document.getElementById("form-publicar").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const origemLocal = document.getElementById("pub-local").value.trim();
    const destinoRemoto = document.getElementById("pub-remoto").value.trim();
    const chave = document.getElementById("pub-ssh-chave").value.trim() || null;
    const porta = document.getElementById("pub-ssh-porta").value.trim() || null;
    const criarBackup = document.getElementById("pub-backup").checked;
    const verificar = document.getElementById("pub-verify").checked;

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
        senha_ssh: document.getElementById("pub-ssh-senha").value || null,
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
        body.appendChild(el("div", { className: "tag risco-" + prev.risco_sessao.nivel_geral, textContent: "Sessão atual — Risco Geral: " + prev.risco_sessao.nivel_geral.toUpperCase() }));
      }
      document.getElementById("modal-deploy").hidden = false;
    } catch (err) {
      mostrarToast("Erro ao preparar publicação: " + err.message);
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
    }
  });

  // --- Auditoria ---
  async function carregarAuditoria() {
    const op = document.getElementById("aud-op").value;
    const statusRaw = document.getElementById("aud-status").value;
    const busca = document.getElementById("aud-busca").value.trim();
    const limite = Number(document.getElementById("aud-limite").value || 100);
    try {
      const dados = await apiPost("/api/auditoria", {
        operacao: op || null,
        sucesso: statusRaw === "" ? null : statusRaw === "true",
        busca: busca || null,
        limite: limite,
      });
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
      mostrarToast("Erro ao carregar auditoria: " + err.message);
    }
  }

  document.getElementById("btn-aud-refresh").addEventListener("click", carregarAuditoria);
  document.getElementById("aud-op").addEventListener("change", carregarAuditoria);
  document.getElementById("aud-status").addEventListener("change", carregarAuditoria);
  document.getElementById("aud-busca").addEventListener("input", carregarAuditoria);

  inicializarAmbiente();
})();
