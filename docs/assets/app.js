(() => {
  const normalizeText = (value) =>
    String(value || "")
      .normalize("NFD")
      .replace(/[\u0300-\u036f]/g, "")
      .toLowerCase();

  const basePrefix = document.body.getAttribute("data-base") || "./";

  // 1. Theme switcher (Graphite Dark default / Editorial Paper Light)
  const themeBtn = document.getElementById("theme-toggle");
  const savedTheme = localStorage.getItem("safepatch_pages_theme");
  if (savedTheme === "light" || savedTheme === "dark") {
    document.documentElement.setAttribute("data-theme", savedTheme);
  }

  // 2. Bilingual PT-BR / EN switcher (DOM-safe rich text preserving <code> and <strong>)
  const langBtn = document.getElementById("lang-toggle");
  let currentLang = localStorage.getItem("safepatch_pages_lang") === "en" ? "en" : "pt";
  let onLangUpdated = null;
  let activeHeroTab = "comparar";
  let activeDiffKey = "preco";
  let activeCliCat = "todas";
  let activeClFilter = "todos";
  let renderHeroTabFn = null;
  let renderDiffFileFn = null;
  let applyDocsFilterFn = null;
  let refreshDocsSearchIndexFn = null;
  let updateChangelogCountFn = null;
  const ptDomCache = new WeakMap();
  const ptTitleDefault = document.title;

  const appendInlineCode = (parent, str) => {
    String(str || "").split(/(`[^`]+`)/g).forEach((part) => {
      if (!part) return;
      if (part.startsWith("`") && part.endsWith("`") && part.length > 2) {
        const code = document.createElement("code");
        code.textContent = part.slice(1, -1);
        parent.appendChild(code);
      } else {
        parent.appendChild(document.createTextNode(part));
      }
    });
  };

  const renderRichText = (el, text) => {
    const tokens = String(text || "").split(/(\*\*[\s\S]+?\*\*)/g);
    const frag = document.createDocumentFragment();
    tokens.forEach((part) => {
      if (!part) return;
      if (part.startsWith("**") && part.endsWith("**") && part.length > 4) {
        const strong = document.createElement("strong");
        appendInlineCode(strong, part.slice(2, -2));
        frag.appendChild(strong);
      } else {
        appendInlineCode(frag, part);
      }
    });
    el.replaceChildren(frag);
  };

  const updateControlLabels = () => {
    const theme = document.documentElement.getAttribute("data-theme") || "dark";
    const i18nEn = (window.SAFEPATCH_I18N && window.SAFEPATCH_I18N.en) || {};
    if (themeBtn) {
      themeBtn.textContent =
        currentLang === "en"
          ? theme === "light"
            ? i18nEn["nav.theme.dark"] || "Dark"
            : i18nEn["nav.theme.light"] || "Light"
          : theme === "light"
            ? "Escuro"
            : "Claro";
    }
    if (langBtn) {
      langBtn.textContent = currentLang === "en" ? "PT" : "EN";
      langBtn.setAttribute(
        "aria-label",
        currentLang === "en" ? "Switch to Portuguese" : "Alternar para Inglês"
      );
    }
  };

  const applyLanguage = (lang) => {
    currentLang = lang === "en" ? "en" : "pt";
    document.documentElement.lang = currentLang === "en" ? "en" : "pt-BR";
    localStorage.setItem("safepatch_pages_lang", currentLang);

    const enMap = (window.SAFEPATCH_I18N && window.SAFEPATCH_I18N.en) || {};
    const titleKey = document.body.getAttribute("data-title-i18n");
    if (titleKey) {
      document.title = currentLang === "en" && enMap[titleKey] ? enMap[titleKey] : ptTitleDefault;
    }

    document.querySelectorAll("[data-i18n]").forEach((el) => {
      const key = el.getAttribute("data-i18n");
      if (!key) return;
      if (el.namespaceURI === "http://www.w3.org/2000/svg") {
        if (!el.dataset.i18nPt) el.dataset.i18nPt = el.textContent || "";
        el.textContent = currentLang === "en" && enMap[key] ? enMap[key] : el.dataset.i18nPt;
        return;
      }
      if (!ptDomCache.has(el)) {
        ptDomCache.set(
          el,
          Array.from(el.childNodes).map((n) => n.cloneNode(true))
        );
      }
      if (currentLang === "en" && Object.prototype.hasOwnProperty.call(enMap, key)) {
        renderRichText(el, enMap[key]);
      } else {
        const cached = ptDomCache.get(el) || [];
        el.replaceChildren(...cached.map((n) => n.cloneNode(true)));
      }
    });

    document.querySelectorAll("[data-i18n-placeholder]").forEach((el) => {
      const key = el.getAttribute("data-i18n-placeholder");
      if (!key) return;
      if (!el.dataset.i18nPlaceholderPt) {
        el.dataset.i18nPlaceholderPt = el.getAttribute("placeholder") || "";
      }
      if (currentLang === "en" && enMap[key]) {
        el.setAttribute("placeholder", enMap[key]);
      } else {
        el.setAttribute("placeholder", el.dataset.i18nPlaceholderPt);
      }
    });

    document.querySelectorAll(".copy-btn").forEach((btn) => {
      if (!btn.classList.contains("copied")) {
        btn.textContent = currentLang === "en" ? "copy" : "copiar";
      }
    });

    updateControlLabels();
    if (typeof renderHeroTabFn === "function") renderHeroTabFn(activeHeroTab);
    if (typeof renderDiffFileFn === "function") renderDiffFileFn(activeDiffKey);
    if (typeof refreshDocsSearchIndexFn === "function") refreshDocsSearchIndexFn();
    if (typeof applyDocsFilterFn === "function") applyDocsFilterFn();
    if (typeof updateChangelogCountFn === "function") updateChangelogCountFn();
    if (typeof renderCommandPalette === "function") renderCommandPalette();
    if (typeof onLangUpdated === "function") onLangUpdated();
  };

  if (themeBtn) {
    themeBtn.addEventListener("click", () => {
      const current = document.documentElement.getAttribute("data-theme") || "dark";
      const next = current === "light" ? "dark" : "light";
      document.documentElement.setAttribute("data-theme", next);
      localStorage.setItem("safepatch_pages_theme", next);
      updateControlLabels();
    });
  }

  if (langBtn) {
    langBtn.addEventListener("click", () => {
      applyLanguage(currentLang === "pt" ? "en" : "pt");
    });
  }

  // 3. Mobile navigation drawer
  const navToggle = document.getElementById("nav-toggle");
  const navLinks = document.getElementById("nav-links");
  if (navToggle && navLinks) {
    navToggle.addEventListener("click", () => {
      const isOpen = navLinks.classList.toggle("open");
      navToggle.setAttribute("aria-expanded", String(isOpen));
    });
    navLinks.querySelectorAll("a").forEach((link) => {
      link.addEventListener("click", () => {
        navLinks.classList.remove("open");
        navToggle.setAttribute("aria-expanded", "false");
      });
    });
  }

  // 4. Copy helper (strips line-number gutters automatically)
  const extractTargetCode = (targetEl) => {
    if (!targetEl) return "";
    const contentNodes = targetEl.querySelectorAll(".code-content");
    if (contentNodes.length > 0) {
      return Array.from(contentNodes)
        .map((node) => node.textContent || "")
        .join("\n")
        .trim();
    }
    return (targetEl.textContent || "").trim();
  };

  const bindCopyButton = (btn) => {
    btn.addEventListener("click", async () => {
      const targetId = btn.getAttribute("data-copy-target");
      const text = targetId
        ? extractTargetCode(document.getElementById(targetId))
        : (btn.getAttribute("data-copy") || "").trim();
      if (!text) return;

      try {
        await navigator.clipboard.writeText(text);
        btn.textContent = currentLang === "en" ? "copied" : "copiado";
        btn.classList.add("copied");
        setTimeout(() => {
          btn.textContent = currentLang === "en" ? "copy" : "copiar";
          btn.classList.remove("copied");
        }, 1600);
      } catch {
        btn.textContent = currentLang === "en" ? "error" : "erro";
        setTimeout(() => {
          btn.textContent = currentLang === "en" ? "copy" : "copiar";
        }, 1600);
      }
    });
  };

  document.querySelectorAll(".copy-btn").forEach(bindCopyButton);

  // 5. Install command switcher (Home)
  const installCommands = {
    core: "pip install safepatch",
    ssh: 'pip install "safepatch[ssh]"',
    mcp: 'pip install "safepatch[mcp]"',
    dev: "git clone https://github.com/matheusbraga-dev/safepatch.git && cd safepatch && pip install -e ."
  };

  const installCmdText = document.getElementById("install-cmd-text");
  const installCopyBtn = document.getElementById("install-copy-btn");

  document.querySelectorAll(".install-tab").forEach((tab) => {
    tab.addEventListener("click", () => {
      document.querySelectorAll(".install-tab").forEach((item) => item.classList.remove("active"));
      tab.classList.add("active");
      const key = tab.getAttribute("data-install") || "core";
      const cmd = installCommands[key] || installCommands.core;
      if (installCmdText) installCmdText.textContent = cmd;
      if (installCopyBtn) installCopyBtn.setAttribute("data-copy", cmd);
    });
  });

  // 6. Hero code frame tabs (safe DOM construction)
  const renderTokenizedLines = (container, lines) => {
    if (!container) return;
    const fragment = document.createDocumentFragment();
    lines.forEach((tokens, idx) => {
      const lineEl = document.createElement("span");
      lineEl.className = "code-line";

      const lnEl = document.createElement("span");
      lnEl.className = "code-ln";
      lnEl.textContent = String(idx + 1);

      const contentEl = document.createElement("span");
      contentEl.className = "code-content";

      tokens.forEach((tok) => {
        if (tok.cls) {
          const span = document.createElement("span");
          span.className = tok.cls;
          span.textContent = tok.text;
          contentEl.appendChild(span);
        } else {
          contentEl.appendChild(document.createTextNode(tok.text));
        }
      });

      lineEl.append(lnEl, contentEl);
      fragment.appendChild(lineEl);
    });
    container.replaceChildren(fragment);
  };

  const getHeroSnippets = (isEn) => ({
    comparar: {
      copyText: isEn
        ? 'safepatch compare "deploy@prod:/opt/app.jar" "src/main/java" --diff --with-commits --html report.html'
        : 'safepatch comparar "deploy@prod:/opt/app.jar" "src/main/java" --diff --com-commits --html relatorio.html',
      lines: [
        [{ cls: "tok-com", text: isEn ? "# Compare live SSH JAR directly against .java sources (zero build)" : "# Compara JAR remoto em produção direto contra fontes .java (sem build)" }],
        [
          { cls: "tok-fn", text: isEn ? "safepatch compare " : "safepatch comparar " },
          { cls: "tok-str", text: '"deploy@prod:/opt/app.jar"' },
          { cls: "", text: " " },
          { cls: "tok-str", text: '"src/main/java"' },
          { cls: "", text: " \\" }
        ],
        [
          { cls: "", text: "  " },
          { cls: "tok-kw", text: isEn ? "--diff --with-commits --html" : "--diff --com-commits --html" },
          { cls: "", text: " " },
          { cls: "tok-str", text: isEn ? "report.html" : "relatorio.html" }
        ],
        [{ cls: "", text: "" }],
        [{ cls: "tok-com", text: isEn ? "# BOOT-INF/classes <-> src/main/java pairing · batch CFR" : "# Pareamento BOOT-INF/classes ↔ src/main/java · CFR em lote" }],
        [{ cls: "tok-type", text: isEn ? "[~] com/empresa/PrecoService.class (local source: PrecoService.java)" : "[~] com/empresa/PrecoService.class (fonte local: PrecoService.java)" }],
        [{ cls: "tok-rem", text: "-   return aplicarDescontoLegado(pedido.getSubtotal());" }],
        [{ cls: "tok-add", text: "+   validarLimiteCredito(pedido);" }],
        [{ cls: "tok-add", text: "+   return tabelaDinamica.calcular(pedido.getSubtotal(), cupom);" }],
        [{ cls: "tok-kw", text: isEn ? "    • b5cf612 [MODIFIED DIFF · 2 line(s)] | Matheus | MR !482" : "    • b5cf612 [MODIFICOU O DIFF · 2 linha(s)] | Matheus | MR !482" }]
      ]
    },
    risco: {
      copyText: isEn
        ? 'safepatch compare "release-v1.jar" "target/app.jar" --fail-on-risk high'
        : 'safepatch comparar "release-v1.jar" "target/app.jar" --falhar-em-risco alto',
      lines: [
        [{ cls: "tok-com", text: isEn ? "# CI/CD Gate: deep risk active by default (Java, imports, deps, key-only)" : "# Gate CI/CD: risco profundo ativo por padrão (Java, imports, deps, key-only)" }],
        [
          { cls: "tok-fn", text: isEn ? "safepatch compare " : "safepatch comparar " },
          { cls: "tok-str", text: '"release-v1.jar"' },
          { cls: "", text: " " },
          { cls: "tok-str", text: '"target/app.jar"' },
          { cls: "", text: " \\" }
        ],
        [
          { cls: "", text: "  " },
          { cls: "tok-kw", text: isEn ? "--fail-on-risk" : "--falhar-em-risco" },
          { cls: "", text: " " },
          { cls: "tok-str", text: isEn ? "high" : "alto" }
        ],
        [{ cls: "", text: "" }],
        [{ cls: "tok-rem", text: isEn ? "[CRITICAL] Public method removed: calcularDesconto(BigDecimal)" : "[CRÍTICO] Método público removido: calcularDesconto(BigDecimal)" }],
        [{ cls: "tok-kw", text: isEn ? "[HIGH]     BOOT-INF/lib/jackson-databind.jar: 2.15.2 -> 3.0.0 (major)" : "[ALTO]    BOOT-INF/lib/jackson-databind.jar: 2.15.2 → 3.0.0 (major)" }],
        [{ cls: "tok-kw", text: isEn ? "[HIGH]     SQL migration added: V42__alter_pagamentos.sql" : "[ALTO]    Migration SQL adicionada: V42__alter_pagamentos.sql" }],
        [{ cls: "tok-type", text: isEn ? "[MEDIUM]   application-prod.yml · changed key: app.checkout.timeout-ms" : "[MÉDIO]   application-prod.yml · chave alterada: app.checkout.timeout-ms" }],
        [{ cls: "tok-rem", text: isEn ? "[CI/CD FAIL] Overall risk 'CRITICAL' reached threshold 'HIGH' (exit 2)." : "[FALHA CI/CD] Risco geral 'CRÍTICO' atingiu o limite 'ALTO' (exit 2)." }]
      ]
    },
    publicar: {
      copyText: isEn
        ? 'safepatch deploy "./dist/app-corrigido.jar" "deploy@servidor.empresa.com:/opt/app/app.jar"'
        : 'safepatch publicar "./dist/app-corrigido.jar" "deploy@servidor.empresa.com:/opt/app/app.jar"',
      lines: [
        [{ cls: "tok-com", text: isEn ? "# Remote deploy with .bak backup, SHA-256 verification & automatic rollback" : "# Publicação remota com backup .bak, validação SHA-256 e rollback automático" }],
        [
          { cls: "tok-fn", text: isEn ? "safepatch deploy " : "safepatch publicar " },
          { cls: "tok-str", text: '"./dist/app-corrigido.jar"' },
          { cls: "", text: " \\" }
        ],
        [
          { cls: "", text: "  " },
          { cls: "tok-str", text: '"deploy@servidor.empresa.com:/opt/app/app.jar"' }
        ],
        [{ cls: "", text: "" }],
        [{ cls: "tok-type", text: isEn ? "[1/4] Remote backup: /opt/app/app.jar.bak_20261227_220000" : "[1/4] Backup remoto: /opt/app/app.jar.bak_20261227_220000" }],
        [{ cls: "tok-type", text: isEn ? "[2/4] SCP transfer completed via native OpenSSH" : "[2/4] Transferência SCP concluída via OpenSSH nativo" }],
        [{ cls: "tok-add", text: isEn ? "[3/4] Local == remote SHA-256 (9f86d081884c7d65...)" : "[3/4] SHA-256 local == remoto (9f86d081884c7d65...)" }],
        [{ cls: "tok-add", text: isEn ? "[OK]  Deploy finished · Audit log written to .auditoria.jsonl" : "[OK]  Publicação concluída · Auditoria gravada em .auditoria.jsonl" }]
      ]
    }
  });

  const heroCodeLines = document.getElementById("hero-code-lines");
  const heroCopyBtn = document.getElementById("hero-copy-btn");

  const renderHeroTab = (tabKey) => {
    activeHeroTab = tabKey || "comparar";
    const snippets = getHeroSnippets(currentLang === "en");
    const snippet = snippets[activeHeroTab] || snippets.comparar;
    if (heroCopyBtn) heroCopyBtn.setAttribute("data-copy", snippet.copyText);
    renderTokenizedLines(heroCodeLines, snippet.lines);
  };

  document.querySelectorAll(".code-tab[data-hero-tab]").forEach((tab) => {
    tab.addEventListener("click", () => {
      document.querySelectorAll(".code-tab[data-hero-tab]").forEach((t) => t.classList.remove("active"));
      tab.classList.add("active");
      renderHeroTab(tab.getAttribute("data-hero-tab") || "comparar");
    });
  });
  if (heroCodeLines) {
    renderHeroTabFn = renderHeroTab;
    renderHeroTab("comparar");
  }

  // 7. Workbench tabs + Diff/Blame/Risk/Deploy simulators (Home)
  document.querySelectorAll(".wb-tab").forEach((tab) => {
    tab.addEventListener("click", () => {
      const target = tab.getAttribute("data-wb");
      document.querySelectorAll(".wb-tab").forEach((btn) => {
        btn.classList.remove("active");
        btn.setAttribute("aria-selected", "false");
      });
      document.querySelectorAll(".wb-panel").forEach((panel) => panel.classList.remove("active"));
      tab.classList.add("active");
      tab.setAttribute("aria-selected", "true");
      const activePanel = document.getElementById(`wb-${target}`);
      if (activePanel) activePanel.classList.add("active");
    });
  });

  const getDiffFiles = (isEn) => ({
    preco: {
      header: "BOOT-INF/classes/com/empresa/PrecoService.class ↔ src/main/java/.../PrecoService.java",
      badge: isEn ? "Modified · +420 B · CRITICAL" : "Modificado · +420 B · CRÍTICO",
      rows: [
        { type: "ctx", op: "CTX", hash: "7d91a04", author: "Matheus", date: "2026-11-04", mr: "MR !410", code: "    public BigDecimal calcularTotal(Pedido pedido) {" },
        { type: "rem", op: "REM", hash: "3c18e92", author: "Ana Paula", date: "2026-09-18", mr: isEn ? "MR !355 (origin)" : "MR !355 (origem)", code: "-       return aplicarDescontoLegado(pedido.getSubtotal());" },
        { type: "add", op: "ADD", hash: "b5cf612", author: "Matheus", date: "2026-12-19", mr: "MR !482", code: "+       validarLimiteCredito(pedido);" },
        { type: "add", op: "ADD", hash: "WORKING", author: isEn ? "Local" : "Local", date: isEn ? "Uncommitted" : "Não commitado", mr: "Working tree", code: "+       return tabelaDinamica.calcular(pedido.getSubtotal(), cupom);" },
        { type: "ctx", op: "CTX", hash: "7d91a04", author: "Matheus", date: "2026-11-04", mr: "MR !410", code: "    }" }
      ]
    },
    user: {
      header: "BOOT-INF/classes/com/empresa/dto/UserDTO.class ↔ src/main/java/.../UserDTO.java",
      badge: isEn ? "Modified · +227 B · LOW" : "Modificado · +227 B · BAIXO",
      rows: [
        { type: "ctx", op: "CTX", hash: "a19d04e", author: "Matheus", date: "2026-10-12", mr: "MR !388", code: "    public void setEmail(String email) { this.email = email; }" },
        { type: "add", op: "ADD", hash: "e842c19", author: "Lucas", date: "2026-12-22", mr: "MR !491", code: "+   public String getDisplayName() {" },
        { type: "add", op: "ADD", hash: "e842c19", author: "Lucas", date: "2026-12-22", mr: "MR !491", code: '+       return this.name + " (" + this.email + ")";' },
        { type: "add", op: "ADD", hash: "e842c19", author: "Lucas", date: "2026-12-22", mr: "MR !491", code: "+   }" }
      ]
    },
    migration: {
      header: "BOOT-INF/classes/db/migration/V42__alter_pagamentos.sql",
      badge: isEn ? "Added · +640 B · HIGH" : "Adicionado · +640 B · ALTO",
      rows: [
        { type: "add", op: "ADD", hash: "f09c31a", author: "Marina", date: "2026-12-24", mr: "MR !497", code: "+ ALTER TABLE pagamentos ADD COLUMN idempotency_key VARCHAR(64);" },
        { type: "add", op: "ADD", hash: "f09c31a", author: "Marina", date: "2026-12-24", mr: "MR !497", code: "+ CREATE UNIQUE INDEX idx_pagamentos_idemp ON pagamentos (idempotency_key);" }
      ]
    }
  });

  const diffPaneHead = document.getElementById("diff-pane-head");
  const diffTable = document.getElementById("diff-table");

  const renderDiffFile = (key) => {
    activeDiffKey = key || "preco";
    const files = getDiffFiles(currentLang === "en");
    const data = files[activeDiffKey] || files.preco;
    if (diffPaneHead) {
      const left = document.createElement("span");
      left.textContent = data.header;
      const right = document.createElement("span");
      right.className = "signal-text";
      right.textContent = data.badge;
      diffPaneHead.replaceChildren(left, right);
    }

    if (!diffTable) return;
    const frag = document.createDocumentFragment();
    data.rows.forEach((row) => {
      const rowEl = document.createElement("div");
      rowEl.className = `diff-row is-${row.type}`;

      const blame = document.createElement("div");
      blame.className = "blame-gutter";

      const op = document.createElement("span");
      op.className = `blame-op ${row.type}`;
      op.textContent = row.op;

      const hash = document.createElement("strong");
      hash.textContent = row.hash;

      const meta = document.createElement("span");
      meta.textContent = `${row.author} · ${row.date}`;

      const mr = document.createElement("span");
      mr.className = "blame-mr";
      mr.textContent = row.mr;

      blame.append(op, hash, meta, mr);

      const code = document.createElement("div");
      code.className = "diff-code";
      code.textContent = row.code;

      rowEl.append(blame, code);
      frag.appendChild(rowEl);
    });
    diffTable.replaceChildren(frag);
  };

  document.querySelectorAll(".file-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".file-btn").forEach((item) => item.classList.remove("active"));
      btn.classList.add("active");
      renderDiffFile(btn.getAttribute("data-file") || "preco");
    });
  });
  if (diffTable) {
    renderDiffFileFn = renderDiffFile;
    renderDiffFile("preco");
  }

  document.querySelectorAll(".sev-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const filter = btn.getAttribute("data-sev") || "todos";
      document.querySelectorAll(".sev-btn").forEach((item) => item.classList.remove("active"));
      btn.classList.add("active");
      document.querySelectorAll(".risk-row").forEach((card) => {
        const cardSev = card.getAttribute("data-sev");
        card.style.display = filter === "todos" || cardSev === filter ? "grid" : "none";
      });
    });
  });

  const btnDeployOk = document.getElementById("sim-deploy-ok");
  const btnDeployRollback = document.getElementById("sim-deploy-rollback");
  const deployTerminal = document.getElementById("deploy-terminal");
  const deploySteps = Array.from(document.querySelectorAll(".deploy-step"));
  let deployTimers = [];

  const runDeploySim = (shouldFail) => {
    deployTimers.forEach((id) => clearTimeout(id));
    deployTimers = [];
    deploySteps.forEach((step) => step.classList.remove("done", "fail"));
    if (!deployTerminal) return;

    const isEn = currentLang === "en";
    const linesOk = isEn
      ? [
          "[1/4] Remote backup created: /opt/app/app.jar.bak_20261227_220000",
          "[2/4] SCP transfer finished: ./dist/app-corrigido.jar (18.4 MB)",
          "[3/4] Local == remote SHA-256 (9f86d081884c7d65...)",
          "[4/4] Deploy completed with verified integrity. Audit written to ~/.safepatch/.auditoria.jsonl"
        ]
      : [
          "[1/4] Backup remoto criado: /opt/app/app.jar.bak_20261227_220000",
          "[2/4] Transferência SCP concluída: ./dist/app-corrigido.jar (18.4 MB)",
          "[3/4] SHA-256 local == remoto (9f86d081884c7d65...)",
          "[4/4] Publicação concluída com integridade verificada. Auditoria gravada em ~/.safepatch/.auditoria.jsonl"
        ];
    const linesFail = isEn
      ? [
          "[1/4] Remote backup created: /opt/app/app.jar.bak_20261227_220000",
          "[2/4] SCP transfer finished: ./dist/app-corrigido.jar (18.4 MB)",
          "[3/4] ALERT: SHA-256 mismatch! Local=9f86d081... Remote=e3b0c442...",
          "[4/4] AUTOMATIC ROLLBACK: /opt/app/app.jar restored from .bak (exit code 1)"
        ]
      : [
          "[1/4] Backup remoto criado: /opt/app/app.jar.bak_20261227_220000",
          "[2/4] Transferência SCP concluída: ./dist/app-corrigido.jar (18.4 MB)",
          "[3/4] ALERTA: divergência SHA-256! Local=9f86d081... Remoto=e3b0c442...",
          "[4/4] ROLLBACK AUTOMÁTICO: /opt/app/app.jar restaurado a partir do .bak (exit code 1)"
        ];

    const lines = shouldFail ? linesFail : linesOk;
    deployTerminal.textContent = isEn
      ? "Starting --publicar / --deploy protocol..."
      : "Iniciando protocolo --publicar...";

    lines.forEach((line, idx) => {
      const timerId = setTimeout(() => {
        deployTerminal.textContent = idx === 0 ? line : `${deployTerminal.textContent}\n${line}`;
        const step = deploySteps[idx];
        if (step) {
          step.classList.add(shouldFail && idx >= 2 ? "fail" : "done");
        }
      }, idx * 240);
      deployTimers.push(timerId);
    });
  };

  if (btnDeployOk) btnDeployOk.addEventListener("click", () => runDeploySim(false));
  if (btnDeployRollback) btnDeployRollback.addEventListener("click", () => runDeploySim(true));

  // 8. Interactive CLI Command Builder (Home — 11 real SafePatch scenarios)
  const genBase = document.getElementById("gen-base");
  const genAlvo = document.getElementById("gen-alvo");
  const genFilter = document.getElementById("gen-filter");
  const genGitRepo = document.getElementById("gen-git-repo");
  const genBaseLabel = document.getElementById("gen-base-label");
  const genAlvoLabel = document.getElementById("gen-alvo-label");
  const genAlvoWrap = document.getElementById("gen-alvo-wrap");
  const genFilterWrap = document.getElementById("gen-filter-wrap");
  const genGitRepoWrap = document.getElementById("gen-git-repo-wrap");
  const genExtrasWrap = document.getElementById("gen-extras-wrap");
  const genExtrasLabel = document.getElementById("gen-extras-label");
  const genExtrasPills = document.getElementById("gen-extras-pills");
  const genCodeEl = document.getElementById("gen-code-lines");
  const genCopyBtn = document.getElementById("gen-copy-btn");
  const genExitBadge = document.getElementById("gen-exit-badge");

  if (genCodeEl) {
    let genScenario = "jar";
    let genShell = "bash";
    let genFlagLang = currentLang === "en" ? "en" : "pt";

    const setGenFlagLang = (lang) => {
      genFlagLang = lang === "en" ? "en" : "pt";
      document.querySelectorAll("[data-gen-lang]").forEach((b) => {
        b.classList.toggle("active", (b.getAttribute("data-gen-lang") || "pt") === genFlagLang);
      });
    };
    const extraState = {
      remotoMode: "listar",
      perfilMode: "listar",
      sshKey: false,
      sshBackup: false,
      noBackup: false,
      noVerify: false,
      lazyDiff: false,
      noBrowser: false,
      mcpEntrypoint: "subcmd"
    };

    const optIds = [
      "gen-opt-diff",
      "gen-opt-commits",
      "gen-opt-risk",
      "gen-opt-nocfr",
      "gen-opt-ignore",
      "gen-opt-html",
      "gen-opt-md",
      "gen-opt-json",
      "gen-opt-progress",
      "gen-opt-fail"
    ];

    const cmpDefaults = (overrides) => ({
      diff: false,
      commits: false,
      risk: false,
      nocfr: false,
      ignore: false,
      html: false,
      md: false,
      json: false,
      progress: false,
      fail: false,
      ...overrides
    });

    const scenarioMeta = {
      jar: {
        kind: "compare",
        base: "app-v1.0.jar",
        alvo: "app-v1.1.jar",
        baseLabel: { pt: "Pacote Base (.jar/.war/.zip)", en: "Base Archive (.jar/.war/.zip)" },
        alvoLabel: { pt: "Pacote Alvo (.jar/.war/.zip)", en: "Target Archive (.jar/.war/.zip)" },
        showAlvo: true,
        showFilter: true,
        enabledOpts: optIds,
        defaults: cmpDefaults({ diff: true, risk: true, ignore: true, html: true })
      },
      pasta: {
        kind: "compare",
        base: "cliente-producao.jar",
        alvo: "target/classes",
        baseLabel: { pt: "Pacote ou Pasta Base", en: "Base Archive or Dir" },
        alvoLabel: { pt: "Pasta Compilada Alvo", en: "Target Compiled Folder" },
        showAlvo: true,
        showFilter: true,
        enabledOpts: optIds,
        defaults: cmpDefaults({ diff: true, risk: true, html: true })
      },
      ide: {
        kind: "compare",
        base: "cliente-prod.jar",
        alvo: "src/main/java",
        baseLabel: { pt: "Pacote de Produção", en: "Production Archive" },
        alvoLabel: { pt: "Fontes .java / Workspace", en: ".java Sources / Workspace" },
        showAlvo: true,
        showFilter: true,
        enabledOpts: optIds,
        defaults: cmpDefaults({ diff: true, commits: true, risk: true, html: true })
      },
      ssh: {
        kind: "compare",
        base: "deploy@srv.empresa.com:/opt/app/app.jar",
        alvo: "src/main/java",
        baseLabel: { pt: "URI SSH ou SCP Remota", en: "Remote SSH or SCP URI" },
        alvoLabel: { pt: "Alvo Local (.java / .jar)", en: "Local Target (.java / .jar)" },
        showAlvo: true,
        showFilter: true,
        enabledOpts: optIds,
        defaults: cmpDefaults({ diff: true, commits: true, risk: true, html: true }),
        extrasLabel: { pt: "Opções SSH", en: "SSH Options" },
        extras: [
          { key: "sshKey", pt: "--chave-ssh ~/.ssh/id_rsa", en: "--ssh-key ~/.ssh/id_rsa" },
          { key: "sshBackup", pt: "--salvar-copia-local ./backups", en: "--dir-backup ./backups" }
        ]
      },
      perfil: {
        kind: "perfil",
        base: "prod",
        alvo: "deploy@app.empresa.internal",
        baseLabel: { pt: "Nome do Perfil SSH", en: "SSH Profile Name" },
        alvoLabel: { pt: "Destino (usuario@host)", en: "Target (user@host)" },
        showAlvo: true,
        showFilter: false,
        enabledOpts: [],
        defaults: cmpDefaults({}),
        extrasLabel: { pt: "Ação de Perfil", en: "Profile Action" },
        extras: [
          { radioGroup: "perfilMode", value: "listar", pt: "listar", en: "list" },
          { radioGroup: "perfilMode", value: "adicionar", pt: "adicionar", en: "add" },
          { radioGroup: "perfilMode", value: "remover", pt: "remover", en: "remove" }
        ]
      },
      remoto: {
        kind: "remoto",
        base: "deploy@srv.empresa.com:/opt/app",
        alvo: "",
        baseLabel: { pt: "URI SSH do Diretório", en: "Remote Directory SSH URI" },
        alvoLabel: { pt: "", en: "" },
        showAlvo: false,
        showFilter: false,
        enabledOpts: ["gen-opt-json"],
        defaults: cmpDefaults({ json: false }),
        extrasLabel: { pt: "Ação Remota & SSH", en: "Remote Action & SSH" },
        extras: [
          { radioGroup: "remotoMode", value: "listar", pt: "listar", en: "list" },
          { radioGroup: "remotoMode", value: "navegar", pt: "navegar (interativo)", en: "browse (interactive)" },
          { key: "sshKey", pt: "--chave-ssh ~/.ssh/id_rsa", en: "--ssh-key ~/.ssh/id_rsa" }
        ]
      },
      deploy: {
        kind: "deploy",
        base: "./dist/app-corrigido.jar",
        alvo: "deploy@srv.empresa.com:/opt/app/app.jar",
        baseLabel: { pt: "Pacote Local Aprovado", en: "Approved Local Archive" },
        alvoLabel: { pt: "Destino SSH Remoto", en: "Remote SSH Target" },
        showAlvo: true,
        showFilter: false,
        enabledOpts: [],
        defaults: cmpDefaults({}),
        extrasLabel: { pt: "Controles de Deploy", en: "Deploy Controls" },
        extras: [
          { key: "noBackup", pt: "--sem-backup", en: "--no-backup" },
          { key: "noVerify", pt: "--sem-verificacao", en: "--no-verify" },
          { key: "sshKey", pt: "--chave-ssh ~/.ssh/id_rsa", en: "--ssh-key ~/.ssh/id_rsa" }
        ]
      },
      cicd: {
        kind: "compare",
        base: "release-anterior.jar",
        alvo: "target/app.jar",
        baseLabel: { pt: "Release Anterior (Base)", en: "Previous Release (Base)" },
        alvoLabel: { pt: "Artefato do Build (Alvo)", en: "Build Artifact (Target)" },
        showAlvo: true,
        showFilter: true,
        enabledOpts: optIds,
        defaults: cmpDefaults({ risk: true, fail: true })
      },
      headless: {
        kind: "compare",
        base: "ssh://deploy@srv/opt/app.jar",
        alvo: "src/main/java",
        baseLabel: { pt: "Origem (Local ou SSH)", en: "Source (Local or SSH)" },
        alvoLabel: { pt: "Destino (Local ou Fontes)", en: "Target (Local or Sources)" },
        showAlvo: true,
        showFilter: true,
        enabledOpts: optIds,
        defaults: cmpDefaults({ json: true, progress: true, risk: true }),
        extrasLabel: { pt: "Inspeção GUI", en: "GUI Inspection" },
        extras: [
          { key: "lazyDiff", pt: "Diff sob demanda (--diff-arquivo)", en: "Lazy diff (--diff-file)" }
        ]
      },
      ui: {
        kind: "ui",
        base: "prod.jar",
        alvo: "src/main/java",
        baseLabel: { pt: "Base Inicial (opcional)", en: "Initial Base (optional)" },
        alvoLabel: { pt: "Alvo Inicial (opcional)", en: "Initial Target (optional)" },
        showAlvo: true,
        showFilter: false,
        enabledOpts: [],
        defaults: cmpDefaults({}),
        extrasLabel: { pt: "Inicialização Web UI", en: "Web UI Startup" },
        extras: [
          { key: "noBrowser", pt: "--sem-navegador (containers/WSL)", en: "--no-browser (containers/WSL)" }
        ]
      },
      mcp: {
        kind: "mcp",
        base: ".",
        alvo: "",
        baseLabel: { pt: "Diretório Raiz (--mcp-raiz)", en: "Allowed Root (--mcp-root)" },
        alvoLabel: { pt: "", en: "" },
        showAlvo: false,
        showFilter: false,
        enabledOpts: [],
        defaults: cmpDefaults({}),
        extrasLabel: { pt: "Invocação MCP", en: "MCP Invocation" },
        extras: [
          { radioGroup: "mcpEntrypoint", value: "subcmd", pt: "safepatch mcp", en: "safepatch mcp" },
          { radioGroup: "mcpEntrypoint", value: "bin", pt: "safepatch-mcp (entrypoint)", en: "safepatch-mcp (entrypoint)" }
        ]
      },
      auditoria: {
        kind: "auditoria",
        base: "20",
        alvo: "",
        baseLabel: { pt: "Limite de registros (--limite)", en: "Record limit (--limite)" },
        alvoLabel: { pt: "Arquivo JSONL (opcional)", en: "Custom JSONL file (optional)" },
        showAlvo: true,
        showFilter: false,
        enabledOpts: ["gen-opt-json"],
        defaults: cmpDefaults({ json: false })
      }
    };

    const optKeyMap = {
      diff: "gen-opt-diff",
      commits: "gen-opt-commits",
      risk: "gen-opt-risk",
      nocfr: "gen-opt-nocfr",
      ignore: "gen-opt-ignore",
      html: "gen-opt-html",
      md: "gen-opt-md",
      json: "gen-opt-json",
      progress: "gen-opt-progress",
      fail: "gen-opt-fail"
    };

    const limparEntradaCli = (rawVal) => {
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
    };

    const quoteCliArg = (rawVal, shell, opts) => {
      const { permitirTil = false, normalizarPastaFinal = true } = opts || {};
      let s = limparEntradaCli(rawVal);
      if (!s) return "''";

      if (shell === "ps") {
        if (normalizarPastaFinal) {
          if (/^[A-Za-z]:\\$/.test(s)) {
            s = `${s.slice(0, 2)}/`;
          } else if (s.length > 1 && s.endsWith("\\") && !/^\\\\[^\\]+\\[^\\]+\\?$/.test(s)) {
            s = s.replace(/\\+$/, "") || s;
          }
        }
        return `'${s.replace(/['\u2018\u2019\u201a\u201b]/g, (q) => q + q)}'`;
      }

      if (permitirTil && (s === "~" || s.startsWith("~/"))) {
        if (s === "~") return "~";
        const rest = s.slice(2);
        if (/^[A-Za-z0-9._/@:+-]+$/.test(rest)) {
          return `~/${rest}`;
        }
        return `~/'${rest.replace(/'/g, "'\\''")}'`;
      }

      if (/^[A-Za-z0-9._/:@+-]+$/.test(s) && !s.startsWith("-")) {
        return s;
      }
      return `'${s.replace(/'/g, "'\\''")}'`;
    };

    const formatFlagArg = (flag, rawVal, shell, opts) => {
      const limpo = limparEntradaCli(rawVal);
      if (limpo.startsWith("-")) {
        const flagLonga =
          flag === "-f"
            ? "--filtro"
            : (flag === "-i" ? "--ignorar" : flag);
        if (shell === "ps") {
          return quoteCliArg(`${flagLonga}=${limpo}`, "ps", opts);
        }
        const quoted = quoteCliArg(limpo, shell, opts);
        return `${flagLonga}=${quoted}`;
      }
      const quoted = quoteCliArg(limpo, shell, opts);
      return `${flag} ${quoted}`;
    };

    const syncScenarioUI = () => {
      const meta = scenarioMeta[genScenario] || scenarioMeta.jar;
      const lang = currentLang === "en" ? "en" : "pt";
      const ehLazyHeadless = genScenario === "headless" && Boolean(extraState.lazyDiff);
      const ehPerfilListar = genScenario === "perfil" && extraState.perfilMode === "listar";
      const mostrarAlvo = meta.showAlvo && !(genScenario === "perfil" && extraState.perfilMode !== "adicionar");
      const genBaseWrap = document.getElementById("gen-base-wrap");

      if (genBaseLabel) genBaseLabel.textContent = meta.baseLabel[lang];
      if (genAlvoLabel) genAlvoLabel.textContent = meta.alvoLabel[lang];
      if (genBaseWrap) genBaseWrap.classList.toggle("is-hidden", ehPerfilListar);
      if (genAlvoWrap) genAlvoWrap.classList.toggle("is-hidden", !mostrarAlvo);
      if (genFilterWrap) genFilterWrap.classList.toggle("is-hidden", !meta.showFilter || ehLazyHeadless);
      if (genGitRepoWrap) genGitRepoWrap.classList.toggle("is-hidden", meta.kind !== "compare" || ehLazyHeadless);

      const lazyAllowedOpts = new Set(["gen-opt-json", "gen-opt-progress"]);
      optIds.forEach((id) => {
        const input = document.getElementById(id);
        if (!input) return;
        const enabled = meta.enabledOpts.includes(id) && (!ehLazyHeadless || lazyAllowedOpts.has(id));
        input.disabled = !enabled;
        const label = input.closest(".gen-check");
        if (label) label.classList.toggle("is-disabled", !enabled);
      });

      if (genExtrasWrap && genExtrasPills) {
        if (!meta.extras || meta.extras.length === 0) {
          genExtrasWrap.hidden = true;
          genExtrasPills.replaceChildren();
        } else {
          genExtrasWrap.hidden = false;
          if (genExtrasLabel && meta.extrasLabel) {
            genExtrasLabel.textContent = meta.extrasLabel[lang];
          }
          const frag = document.createDocumentFragment();
          meta.extras.forEach((item) => {
            const btn = document.createElement("button");
            btn.type = "button";
            const active = item.radioGroup
              ? extraState[item.radioGroup] === item.value
              : Boolean(extraState[item.key]);
            btn.className = active ? "gen-pill active" : "gen-pill";
            btn.textContent = lang === "en" ? item.en : item.pt;
            btn.addEventListener("click", () => {
              if (item.radioGroup) {
                extraState[item.radioGroup] = item.value;
              } else {
                extraState[item.key] = !extraState[item.key];
              }
              syncScenarioUI();
              buildCliCommand();
            });
            frag.appendChild(btn);
          });
          genExtrasPills.replaceChildren(frag);
        }
      }
    };

    const applyScenarioDefaults = () => {
      const meta = scenarioMeta[genScenario] || scenarioMeta.jar;
      if (genBase) genBase.value = meta.base;
      if (genAlvo) genAlvo.value = meta.alvo;
      if (genFilter) genFilter.value = "";
      if (genGitRepo) genGitRepo.value = "";
      Object.entries(optKeyMap).forEach(([k, id]) => {
        const el = document.getElementById(id);
        if (el) el.checked = Boolean(meta.defaults[k]);
      });
      syncScenarioUI();
    };

    const buildCliCommand = () => {
      const meta = scenarioMeta[genScenario] || scenarioMeta.jar;
      const pt = genFlagLang === "pt";
      const enUi = currentLang === "en";
      const rawBase = genBase ? limparEntradaCli(genBase.value) : "";
      const rawAlvo = genAlvo ? limparEntradaCli(genAlvo.value) : "";
      const baseVal = rawBase || meta.base;
      const alvoVal = rawAlvo || meta.alvo;
      const filterVal = genFilter ? limparEntradaCli(genFilter.value) : "";
      const gitRepoVal = genGitRepo ? limparEntradaCli(genGitRepo.value) : "";

      const isChecked = (id) => {
        const el = document.getElementById(id);
        return Boolean(el && !el.disabled && el.checked);
      };

      const q = (v, opts) => quoteCliArg(v, genShell, opts);
      const qFlag = (flag, v, opts) => formatFlagArg(flag, v, genShell, opts);

      const parts = [];
      let expectedExit = enUi ? "Exit 0 (success)" : "Exit 0 (sucesso)";

      if (meta.kind === "deploy") {
        const sep = baseVal.startsWith("-") || alvoVal.startsWith("-") ? " --" : "";
        parts.push(`safepatch ${pt ? "publicar" : "deploy"}${sep} ${q(baseVal)} ${q(alvoVal)}`);
        if (extraState.noBackup) parts.push(pt ? "--sem-backup" : "--no-backup");
        if (extraState.noVerify) parts.push(pt ? "--sem-verificacao" : "--no-verify");
        if (extraState.sshKey) parts.push(qFlag(pt ? "--chave-ssh" : "--ssh-key", "~/.ssh/id_rsa", { permitirTil: true }));
        expectedExit = enUi
          ? "Exit 0 (SHA-256 verified) | Exit 1 (auto rollback)"
          : "Exit 0 (SHA-256 ok) | Exit 1 (rollback automático)";
      } else if (meta.kind === "perfil") {
        if (extraState.perfilMode === "adicionar") {
          const destino = alvoVal.includes("@") ? alvoVal : "deploy@" + alvoVal;
          const [uPart, hPart] = destino.split("@", 2);
          parts.push(`safepatch ${pt ? "perfil adicionar" : "profile add"} ${q(baseVal)}`);
          parts.push(`--host ${q(hPart || "srv.internal")}`);
          parts.push(`${pt ? "--usuario" : "--user"} ${q(uPart || "deploy")}`);
          parts.push(`${pt ? "--chave-ssh" : "--ssh-key"} ${q("~/.ssh/id_ed25519", { permitirTil: true })}`);
          expectedExit = enUi ? "Exit 0 (saved to ~/.safepatch/perfis_ssh.json)" : "Exit 0 (salvo em ~/.safepatch/perfis_ssh.json)";
        } else if (extraState.perfilMode === "remover") {
          parts.push(`safepatch ${pt ? "perfil remover" : "profile remove"} ${q(baseVal)}`);
          expectedExit = enUi ? "Exit 0 (profile removed)" : "Exit 0 (perfil removido)";
        } else {
          parts.push(`safepatch ${pt ? "perfil listar" : "profile list"}`);
          expectedExit = enUi ? "Exit 0 (lists saved SSH profiles)" : "Exit 0 (lista perfis SSH salvos)";
        }
      } else if (meta.kind === "remoto") {
        const action =
          extraState.remotoMode === "navegar"
            ? pt
              ? "navegar"
              : "browse"
            : pt
              ? "listar"
              : "list";
        const sep = baseVal.startsWith("-") ? " --" : "";
        parts.push(`safepatch ${pt ? "remoto" : "remote"} ${action}${sep} ${q(baseVal)}`);
        if (extraState.sshKey) parts.push(qFlag(pt ? "--chave-ssh" : "--ssh-key", "~/.ssh/id_rsa", { permitirTil: true }));
        if (isChecked("gen-opt-json") && extraState.remotoMode === "listar") {
          parts.push("--json -");
          expectedExit = enUi ? "Exit 0 (pure JSON array on stdout)" : "Exit 0 (JSON puro no stdout)";
        } else if (extraState.remotoMode === "navegar") {
          expectedExit = enUi ? "Interactive SSH directory browser (↑/↓/Enter)" : "Navegador interativo SSH (↑/↓/Enter)";
        } else {
          expectedExit = enUi ? "Exit 0 (remote directory table)" : "Exit 0 (tabela remota no terminal)";
        }
      } else if (meta.kind === "ui") {
        parts.push(`safepatch ui ${pt ? "--porta" : "--port"} 8765`);
        if (extraState.noBrowser) parts.push(pt ? "--sem-navegador" : "--no-browser");
        if (rawBase) parts.push(qFlag("--base", rawBase));
        if (rawAlvo) parts.push(qFlag("--alvo", rawAlvo));
        expectedExit = enUi
          ? "Local Web UI server on http://127.0.0.1:8765"
          : "Servidor HTTP local em http://127.0.0.1:8765";
      } else if (meta.kind === "mcp") {
        const binCmd = extraState.mcpEntrypoint === "bin" ? "safepatch-mcp" : "safepatch mcp";
        parts.push(binCmd);
        if (baseVal) parts.push(qFlag(pt ? "--mcp-raiz" : "--mcp-root", baseVal));
        expectedExit = enUi
          ? "MCP server running on stdio (requires safepatch[mcp])"
          : "Servidor MCP ativo sobre stdio (requer safepatch[mcp])";
      } else if (meta.kind === "auditoria") {
        const limNum = parseInt(baseVal, 10);
        const lim = Number.isFinite(limNum) && limNum > 0 ? limNum : 20;
        parts.push(`safepatch ${pt ? "auditoria" : "audit"} --limite ${lim}`);
        if (rawAlvo) parts.push(qFlag(pt ? "--arquivo-auditoria" : "--audit-file", rawAlvo));
        if (isChecked("gen-opt-json")) {
          parts.push("--json -");
          expectedExit = enUi ? "Exit 0 (JSON audit records on stdout)" : "Exit 0 (registros JSON no stdout)";
        } else {
          expectedExit = enUi ? "Exit 0 (reads ~/.safepatch/.auditoria.jsonl)" : "Exit 0 (lê ~/.safepatch/.auditoria.jsonl)";
        }
      } else {
        const sep = baseVal.startsWith("-") || alvoVal.startsWith("-") ? " --" : "";
        parts.push(`safepatch ${pt ? "comparar" : "compare"}${sep} ${q(baseVal)} ${q(alvoVal)}`);
        if (genScenario === "headless" && extraState.lazyDiff) {
          parts.push(qFlag(pt ? "--diff-arquivo" : "--diff-file", "com/empresa/UserDTO.class", { normalizarPastaFinal: false }));
          if (isChecked("gen-opt-progress")) parts.push(pt ? "--eventos-progresso" : "--progress-events");
          if (isChecked("gen-opt-json")) parts.push("--json -");
        } else {
          if (filterVal) parts.push(qFlag("-f", filterVal, { normalizarPastaFinal: false }));
          if (isChecked("gen-opt-ignore")) parts.push(qFlag("-i", "META-INF/*", { normalizarPastaFinal: false }));
          if (isChecked("gen-opt-diff")) {
            parts.push("--diff");
          }
          const temCommits = isChecked("gen-opt-commits") || Boolean(gitRepoVal);
          if (temCommits) parts.push(pt ? "--com-commits" : "--with-commits");
          if (gitRepoVal) parts.push(qFlag(pt ? "--repo-git" : "--git-repo", gitRepoVal));
          if (!isChecked("gen-opt-risk")) {
            parts.push(pt ? "--sem-risco" : "--no-risk");
          } else {
            if (isChecked("gen-opt-nocfr")) parts.push(pt ? "--sem-cfr" : "--no-cfr");
            if (genScenario === "cicd" || isChecked("gen-opt-fail")) {
              parts.push(`${pt ? "--falhar-em-risco" : "--fail-on-risk"} ${pt ? "alto" : "high"}`);
            }
          }
          if (genScenario === "ssh") {
            if (extraState.sshKey) parts.push(qFlag(pt ? "--chave-ssh" : "--ssh-key", "~/.ssh/id_rsa", { permitirTil: true }));
            if (extraState.sshBackup) parts.push(qFlag(pt ? "--salvar-copia-local" : "--dir-backup", "./backups"));
          }
          if (isChecked("gen-opt-html")) parts.push(qFlag("--html", "relatorio.html"));
          if (isChecked("gen-opt-md")) parts.push(qFlag("--md", "relatorio.md"));
          if (isChecked("gen-opt-progress")) parts.push(pt ? "--eventos-progresso" : "--progress-events");
          if (isChecked("gen-opt-json")) parts.push("--json -");
          if (isChecked("gen-opt-fail")) parts.push("--fail-on-conflict");
        }

        if (isChecked("gen-opt-fail")) {
          expectedExit = enUi
            ? "Exit 0 (clean) | Exit 2 (conflict/risk) | Exit 1 (error)"
            : "Exit 0 (limpo) | Exit 2 (conflito/risco) | Exit 1 (erro)";
        } else if (isChecked("gen-opt-json") && isChecked("gen-opt-progress")) {
          expectedExit = enUi
            ? "Exit 0 (JSON on stdout · NDJSON progress on stderr)"
            : "Exit 0 (JSON no stdout · progresso NDJSON no stderr)";
        } else if (isChecked("gen-opt-json")) {
          expectedExit = enUi ? "Exit 0 (pure JSON on stdout)" : "Exit 0 (JSON puro no stdout)";
        }
      }

      const cont = genShell === "ps" ? " `" : " \\";
      const linesRaw = [parts[0]];
      for (let i = 1; i < parts.length; i += 2) {
        const chunk = parts.slice(i, i + 2).join(" ");
        linesRaw.push(`  ${chunk}`);
      }

      const fullSingleLine = parts.join(" ");
      const formattedCopy = linesRaw.length > 1
        ? linesRaw.map((l, idx) => (idx < linesRaw.length - 1 ? `${l}${cont}` : l)).join("\n")
        : fullSingleLine;

      if (genCopyBtn) genCopyBtn.setAttribute("data-copy", formattedCopy);
      if (genExitBadge) genExitBadge.textContent = expectedExit;

      const tokenLines = linesRaw.map((line, idx) => {
        const suffix = idx < linesRaw.length - 1 ? cont : "";
        return [{ cls: idx === 0 ? "tok-fn" : "tok-kw", text: `${line}${suffix}` }];
      });
      renderTokenizedLines(genCodeEl, tokenLines);
    };

    document.querySelectorAll("[data-gen-scenario]").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll("[data-gen-scenario]").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        genScenario = btn.getAttribute("data-gen-scenario") || "jar";
        applyScenarioDefaults();
        buildCliCommand();
      });
    });

    document.querySelectorAll("[data-gen-shell]").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll("[data-gen-shell]").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        genShell = btn.getAttribute("data-gen-shell") || "bash";
        buildCliCommand();
      });
    });

    document.querySelectorAll("[data-gen-lang]").forEach((btn) => {
      btn.addEventListener("click", () => {
        setGenFlagLang(btn.getAttribute("data-gen-lang") || "pt");
        buildCliCommand();
      });
    });

    [genBase, genAlvo, genFilter].forEach((input) => {
      if (input) input.addEventListener("input", buildCliCommand);
    });
    if (genGitRepo) {
      genGitRepo.addEventListener("input", () => {
        if (limparEntradaCli(genGitRepo.value)) {
          const commitsOpt = document.getElementById("gen-opt-commits");
          if (commitsOpt && !commitsOpt.disabled) commitsOpt.checked = true;
        }
        buildCliCommand();
      });
    }
    optIds.forEach((id) => {
      const el = document.getElementById(id);
      if (el) el.addEventListener("change", buildCliCommand);
    });

    onLangUpdated = () => {
      setGenFlagLang(currentLang);
      syncScenarioUI();
      buildCliCommand();
    };

    setGenFlagLang(currentLang);
    applyScenarioDefaults();
    buildCliCommand();
  }

  // 9. Interactive Mockup (safepatch ui + HTML Report)
  document.querySelectorAll("[data-mockup-tab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = btn.getAttribute("data-mockup-tab");
      document.querySelectorAll("[data-mockup-tab]").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".mockup-view").forEach((v) => v.classList.remove("active"));
      btn.classList.add("active");
      const view = document.getElementById(`mockup-${target}`);
      if (view) view.classList.add("active");
      const urlEl = document.getElementById("mockup-url-bar");
      if (urlEl) {
        urlEl.textContent =
          target === "html"
            ? "file:///C:/relatorios/safepatch-relatorio.html (100% offline)"
            : "http://127.0.0.1:8765/#" + target;
      }
    });
  });

  // 10. Documentation live search + CLI category filtering (/docs/)
  const searchInput = document.getElementById("doc-search");
  const searchClear = document.getElementById("doc-search-clear");
  const searchStatus = document.getElementById("doc-search-status");
  const docsEmpty = document.getElementById("docs-empty");
  const chapters = Array.from(document.querySelectorAll(".doc-chapter"));
  const tocLinks = Array.from(document.querySelectorAll("#docs-toc a"));
  const cliRows = Array.from(document.querySelectorAll("#cli-table-body tr.cli-row"));
  const cliCount = document.getElementById("cli-count");

  if (chapters.length > 0) {
    const chapterIndex = chapters.map((el) => {
      const initial = normalizeText(`${el.getAttribute("data-keywords") || ""} ${el.textContent || ""}`);
      return {
        el,
        id: el.id,
        seen: initial,
        searchable: initial
      };
    });

    const cliIndex = cliRows.map((row) => {
      const initial = normalizeText(row.textContent || "");
      return {
        el: row,
        cat: row.getAttribute("data-cat") || "",
        seen: initial,
        searchable: initial
      };
    });

    refreshDocsSearchIndexFn = () => {
      chapterIndex.forEach((chap) => {
        const cur = normalizeText(`${chap.el.getAttribute("data-keywords") || ""} ${chap.el.textContent || ""}`);
        if (!chap.seen.includes(cur)) chap.seen = `${chap.seen} ${cur}`;
        chap.searchable = chap.seen;
      });
      cliIndex.forEach((item) => {
        const cur = normalizeText(item.el.textContent || "");
        if (!item.seen.includes(cur)) item.seen = `${item.seen} ${cur}`;
        item.searchable = item.seen;
      });
    };

    const applyDocsFilter = () => {
      const rawQuery = searchInput ? searchInput.value.trim() : "";
      const query = normalizeText(rawQuery);
      const terms = query ? query.split(/\s+/).filter(Boolean) : [];

      if (searchClear) searchClear.hidden = rawQuery.length === 0;

      let visibleCli = 0;
      cliIndex.forEach((item) => {
        const catOk = activeCliCat === "todas" || item.cat === activeCliCat;
        const queryOk = terms.length === 0 || terms.every((t) => item.searchable.includes(t));
        const show = catOk && queryOk;
        item.el.classList.toggle("is-hidden", !show);
        if (show) visibleCli += 1;
      });

      if (cliCount) {
        cliCount.textContent =
          currentLang === "en"
            ? `Showing ${visibleCli} of ${cliIndex.length}`
            : `Exibindo ${visibleCli} de ${cliIndex.length}`;
      }

      let visibleChapters = 0;
      chapterIndex.forEach((chap) => {
        let show = terms.length === 0 || terms.every((t) => chap.searchable.includes(t));
        if (chap.id === "cli" && terms.length > 0) {
          show = visibleCli > 0 || show;
        }
        chap.el.classList.toggle("is-hidden", !show);
        if (show) visibleChapters += 1;

        const tocLink = tocLinks.find((link) => link.getAttribute("data-toc") === chap.id);
        if (tocLink) tocLink.classList.toggle("is-hidden", !show);
      });

      if (docsEmpty) docsEmpty.classList.toggle("visible", visibleChapters === 0);
      if (searchStatus) {
        searchStatus.textContent =
          currentLang === "en"
            ? `${visibleChapters} chapter(s) · ${visibleCli} CLI param(s)`
            : `${visibleChapters} capítulo(s) · ${visibleCli} parâmetro(s) CLI`;
      }
    };
    applyDocsFilterFn = applyDocsFilter;

    if (searchInput) {
      searchInput.addEventListener("input", applyDocsFilter);
      searchInput.addEventListener("keydown", (event) => {
        if (event.key === "Escape" && searchInput.value) {
          searchInput.value = "";
          applyDocsFilter();
        }
      });
    }

    if (searchClear && searchInput) {
      searchClear.addEventListener("click", () => {
        searchInput.value = "";
        applyDocsFilter();
        searchInput.focus();
      });
    }

    document.querySelectorAll(".cli-cat-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll(".cli-cat-btn").forEach((item) => item.classList.remove("active"));
        btn.classList.add("active");
        activeCliCat = btn.getAttribute("data-cli-cat") || "todas";
        applyDocsFilter();
      });
    });

    applyDocsFilter();

    if ("IntersectionObserver" in window) {
      const setActiveToc = (id) => {
        tocLinks.forEach((link) => {
          link.classList.toggle("active", link.getAttribute("data-toc") === id);
        });
      };
      const observer = new IntersectionObserver(
        (entries) => {
          const visible = entries
            .filter((entry) => entry.isIntersecting)
            .sort((a, b) => a.boundingClientRect.top - b.boundingClientRect.top);
          if (visible.length > 0) setActiveToc(visible[0].target.id);
        },
        { rootMargin: "-90px 0px -65% 0px", threshold: 0.01 }
      );
      chapters.forEach((chapter) => observer.observe(chapter));
    }
  }

  // 11. Changelog filter (/changelog/)
  const changelogEntries = Array.from(document.querySelectorAll(".changelog-entry"));
  if (changelogEntries.length > 0) {
    const clCount = document.getElementById("cl-count");
    const applyChangelogFilter = () => {
      let count = 0;
      changelogEntries.forEach((entry) => {
        const tags = (entry.getAttribute("data-tags") || "").split(/\s+/);
        const show = activeClFilter === "todos" || tags.includes(activeClFilter);
        entry.classList.toggle("is-hidden", !show);
        if (show) count += 1;
      });
      if (clCount) {
        clCount.textContent =
          currentLang === "en"
            ? `Showing ${count} of ${changelogEntries.length} releases`
            : `Exibindo ${count} de ${changelogEntries.length} releases`;
      }
    };
    updateChangelogCountFn = applyChangelogFilter;

    document.querySelectorAll("[data-cl-filter]").forEach((btn) => {
      btn.addEventListener("click", () => {
        activeClFilter = btn.getAttribute("data-cl-filter") || "todos";
        document.querySelectorAll("[data-cl-filter]").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        applyChangelogFilter();
      });
    });
    applyChangelogFilter();
  }

  // 12. Global Command Palette Modal (Ctrl+K or '/')
  const cmdkBackdrop = document.getElementById("cmdk-backdrop");
  const cmdkTrigger = document.getElementById("cmdk-trigger");
  const cmdkInput = document.getElementById("cmdk-input");
  const cmdkResults = document.getElementById("cmdk-results");
  let cmdkActiveIndex = 0;
  let currentCmdkItems = [];

  function renderCommandPalette() {
    if (!cmdkResults) return;
    const raw = cmdkInput ? cmdkInput.value.trim() : "";
    const query = normalizeText(raw);
    const terms = query ? query.split(/\s+/).filter(Boolean) : [];
    const index = window.SAFEPATCH_SEARCH_INDEX || [];

    currentCmdkItems = index.filter((item) => {
      if (terms.length === 0) return true;
      const hay = normalizeText(
        `${item.title} ${item.titleEn || ""} ${item.sub} ${item.subEn || ""} ${item.group} ${item.groupEn || ""}`
      );
      return terms.every((t) => hay.includes(t));
    });

    if (cmdkActiveIndex >= currentCmdkItems.length) cmdkActiveIndex = 0;

    const frag = document.createDocumentFragment();
    if (currentCmdkItems.length === 0) {
      const emptyEl = document.createElement("div");
      emptyEl.style.padding = "1.2rem";
      emptyEl.className = "muted";
      emptyEl.textContent =
        currentLang === "en"
          ? "No matching documentation, CLI flag, or MCP tool found."
          : "Nenhum capítulo, parâmetro CLI ou ferramenta MCP encontrado.";
      frag.appendChild(emptyEl);
      cmdkResults.replaceChildren(frag);
      return;
    }

    currentCmdkItems.forEach((item, idx) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = idx === cmdkActiveIndex ? "cmdk-item active" : "cmdk-item";

      const left = document.createElement("div");
      const title = document.createElement("span");
      title.className = "cmdk-item-title";
      title.textContent = currentLang === "en" && item.titleEn ? item.titleEn : item.title;
      const sub = document.createElement("span");
      sub.className = "cmdk-item-sub";
      sub.textContent = currentLang === "en" && item.subEn ? item.subEn : item.sub;
      left.append(title, sub);

      const tag = document.createElement("span");
      tag.className = "cmdk-item-tag";
      tag.textContent = currentLang === "en" && item.groupEn ? item.groupEn : item.group;

      btn.append(left, tag);
      btn.addEventListener("click", () => navigateCmdkItem(item));
      frag.appendChild(btn);
    });
    cmdkResults.replaceChildren(frag);
  }

  const resolveItemHref = (href) => {
    if (!href) return basePrefix;
    if (href.startsWith("#")) return `${basePrefix}${href}`;
    return `${basePrefix}${href}`;
  };

  const navigateCmdkItem = (item) => {
    closeCmdk();
    window.location.href = resolveItemHref(item.href);
  };

  const openCmdk = () => {
    if (!cmdkBackdrop) return;
    cmdkBackdrop.classList.add("open");
    cmdkBackdrop.setAttribute("aria-hidden", "false");
    cmdkActiveIndex = 0;
    renderCommandPalette();
    if (cmdkInput) {
      cmdkInput.value = "";
      cmdkInput.focus();
    }
  };

  const closeCmdk = () => {
    if (!cmdkBackdrop) return;
    cmdkBackdrop.classList.remove("open");
    cmdkBackdrop.setAttribute("aria-hidden", "true");
  };

  if (cmdkTrigger) cmdkTrigger.addEventListener("click", openCmdk);
  if (cmdkBackdrop) {
    cmdkBackdrop.addEventListener("click", (e) => {
      if (e.target === cmdkBackdrop) closeCmdk();
    });
  }

  if (cmdkInput) {
    cmdkInput.addEventListener("input", () => {
      cmdkActiveIndex = 0;
      renderCommandPalette();
    });
    cmdkInput.addEventListener("keydown", (e) => {
      if (e.key === "ArrowDown") {
        e.preventDefault();
        if (currentCmdkItems.length > 0) {
          cmdkActiveIndex = (cmdkActiveIndex + 1) % currentCmdkItems.length;
          renderCommandPalette();
        }
      } else if (e.key === "ArrowUp") {
        e.preventDefault();
        if (currentCmdkItems.length > 0) {
          cmdkActiveIndex = (cmdkActiveIndex - 1 + currentCmdkItems.length) % currentCmdkItems.length;
          renderCommandPalette();
        }
      } else if (e.key === "Enter" && currentCmdkItems[cmdkActiveIndex]) {
        e.preventDefault();
        navigateCmdkItem(currentCmdkItems[cmdkActiveIndex]);
      } else if (e.key === "Escape") {
        closeCmdk();
      }
    });
  }

  document.addEventListener("keydown", (event) => {
    const tag = (document.activeElement?.tagName || "").toUpperCase();
    const isTyping = ["INPUT", "TEXTAREA", "SELECT"].includes(tag);

    if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") {
      event.preventDefault();
      if (cmdkBackdrop && cmdkBackdrop.classList.contains("open")) closeCmdk();
      else openCmdk();
      return;
    }

    if (event.key === "/" && !isTyping) {
      event.preventDefault();
      if (searchInput) searchInput.focus();
      else openCmdk();
    } else if (event.key === "Escape" && cmdkBackdrop && cmdkBackdrop.classList.contains("open")) {
      closeCmdk();
    }
  });

  // Apply initial saved language after DOM setup
  applyLanguage(currentLang);
})();
