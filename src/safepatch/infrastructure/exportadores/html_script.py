"""Script JavaScript embutido (100% offline e DOM seguro) do relatório HTML do SafePatch."""

SCRIPT_RELATORIO_HTML = """        document.addEventListener("DOMContentLoaded", function() {
            const inputBusca = document.getElementById("filtro-busca");
            const botoes = document.querySelectorAll(".btn-filtro");
            const botoesRisco = document.querySelectorAll(".btn-risco");
            const statusFiltro = document.getElementById("status-filtro");
            const emptyState = document.getElementById("empty-state");
            const popover = document.getElementById("sp-blame-popover");
            const btnTema = document.getElementById("btn-tema-relatorio");
            const dbEl = document.getElementById("sp-commits-db");

            if (btnTema) {
                btnTema.addEventListener("click", function() {
                    const atual = document.documentElement.getAttribute("data-theme") === "light" ? "light" : "dark";
                    const proximo = atual === "dark" ? "light" : "dark";
                    document.documentElement.setAttribute("data-theme", proximo);
                    btnTema.textContent = proximo === "dark" ? "Claro" : "Escuro";
                });
            }
            let commitsDb = {};
            if (dbEl && dbEl.textContent) {
                try { commitsDb = JSON.parse(dbEl.textContent); } catch (e) { commitsDb = {}; }
            }
            let tipoAtivo = "todos";
            let riscoAtivo = "todos";

            function atualizarVisualizacao() {
                const termo = (inputBusca.value || "").trim().toLowerCase();
                const linhas = document.querySelectorAll("tr.data-row");
                let totalVisiveis = 0;

                linhas.forEach(linha => {
                    const caminho = (linha.getAttribute("data-caminho") || "").toLowerCase();
                    const tipo = linha.getAttribute("data-tipo") || "";
                    const riscoLinha = linha.getAttribute("data-risco") || "nenhum";
                    const matchTipo = (tipoAtivo === "todos" || tipo === tipoAtivo);
                    const matchRisco = (riscoAtivo === "todos" || riscoLinha === riscoAtivo);
                    const matchTermo = !termo || caminho.includes(termo);
                    const exibir = matchTipo && matchRisco && matchTermo;

                    linha.style.display = exibir ? "" : "none";
                    let sib = linha.nextElementSibling;
                    while (sib && sib.classList.contains("diff-row")) {
                        sib.style.display = exibir ? "" : "none";
                        sib = sib.nextElementSibling;
                    }
                    if (exibir) totalVisiveis++;
                });

                document.querySelectorAll("section.secao-categoria").forEach(sec => {
                    const visiveisNaSecao = sec.querySelectorAll("tr.data-row:not([style*='display: none'])").length;
                    sec.style.display = visiveisNaSecao > 0 ? "" : "none";
                });

                if (emptyState) {
                    emptyState.style.display = (totalVisiveis === 0 && (linhas.length > 0)) ? "block" : "none";
                }

                if (statusFiltro) {
                    statusFiltro.textContent = totalVisiveis + " arquivo(s) exibido(s)";
                }
            }

            if (inputBusca) {
                inputBusca.addEventListener("input", atualizarVisualizacao);
            }

            botoes.forEach(btn => {
                btn.addEventListener("click", function() {
                    botoes.forEach(b => b.classList.remove("ativo"));
                    this.classList.add("ativo");
                    tipoAtivo = this.getAttribute("data-tipo") || "todos";
                    atualizarVisualizacao();
                });
            });

            botoesRisco.forEach(btn => {
                btn.addEventListener("click", function() {
                    botoesRisco.forEach(b => b.classList.remove("ativo"));
                    this.classList.add("ativo");
                    riscoAtivo = this.getAttribute("data-risco-filtro") || "todos";
                    atualizarVisualizacao();
                });
            });

            function criarUrlSegura(urlTexto) {
                if (!urlTexto) return null;
                try {
                    const parsed = new URL(urlTexto);
                    if (
                        (parsed.protocol === "http:" || parsed.protocol === "https:") &&
                        !parsed.username &&
                        !parsed.password
                    ) {
                        return parsed.href;
                    }
                } catch (e) {
                    return null;
                }
                return null;
            }

            function construirSecaoCommit(titulo, dados) {
                const sec = document.createElement("div");
                sec.className = "blame-pop-sec";

                const titEl = document.createElement("div");
                titEl.className = "blame-pop-title";
                titEl.textContent = titulo;
                sec.appendChild(titEl);

                const metaEl = document.createElement("div");
                metaEl.className = "blame-pop-meta";
                const shaExibir = dados.hash_completo ? dados.hash + " (" + dados.hash_completo.slice(0, 12) + ")" : dados.hash;
                metaEl.textContent = shaExibir + " • " + (dados.autor || "Desconhecido") + " • " + (dados.data || "");
                sec.appendChild(metaEl);

                if (dados.mensagem) {
                    const msgEl = document.createElement("div");
                    msgEl.className = "blame-pop-msg";
                    msgEl.textContent = dados.mensagem;
                    sec.appendChild(msgEl);
                }

                const linksEl = document.createElement("div");
                linksEl.className = "blame-pop-links";
                const urlCommit = criarUrlSegura(dados.url_commit);
                if (urlCommit) {
                    const aCommit = document.createElement("a");
                    aCommit.className = "blame-pop-btn";
                    aCommit.href = urlCommit;
                    aCommit.target = "_blank";
                    aCommit.rel = "noopener noreferrer";
                    aCommit.textContent = "Abrir Commit ↗";
                    linksEl.appendChild(aCommit);
                }
                const urlMr = criarUrlSegura(dados.url_mr);
                if (urlMr && dados.mr_id) {
                    const aMr = document.createElement("a");
                    aMr.className = "blame-pop-btn";
                    aMr.href = urlMr;
                    aMr.target = "_blank";
                    aMr.rel = "noopener noreferrer";
                    aMr.textContent = "Abrir MR " + dados.mr_id + " ↗";
                    linksEl.appendChild(aMr);
                } else if (dados.mr_id) {
                    const spanMr = document.createElement("span");
                    spanMr.className = "mr-chip";
                    spanMr.textContent = "MR " + dados.mr_id;
                    linksEl.appendChild(spanMr);
                }
                if (linksEl.childNodes.length > 0) {
                    sec.appendChild(linksEl);
                }
                return sec;
            }

            function abrirPopover(btn) {
                if (!popover) return;
                const commitKey = btn.getAttribute("data-commit-key") || "";
                const origKey = btn.getAttribute("data-orig-key") || "";
                const operacao = btn.getAttribute("data-operacao") || "";
                const principal = commitsDb[commitKey] || null;
                const origem = commitsDb[origKey] || null;
                if (!principal && !origem) return;

                popover.replaceChildren();

                const header = document.createElement("div");
                header.className = "blame-popover-header";
                const badge = document.createElement("span");
                if (operacao === "adicionado") {
                    badge.className = "legend-item legend-add";
                    badge.textContent = "+ Código Adicionado";
                } else if (operacao === "modificado") {
                    badge.className = "legend-item legend-mod";
                    badge.textContent = "~ Código Modificado";
                } else {
                    badge.className = "legend-item legend-del";
                    badge.textContent = "- Código Removido";
                }
                header.appendChild(badge);

                const closeBtn = document.createElement("button");
                closeBtn.type = "button";
                closeBtn.className = "blame-popover-close";
                closeBtn.textContent = "×";
                closeBtn.setAttribute("aria-label", "Fechar detalhes");
                closeBtn.addEventListener("click", function() { popover.hidden = true; });
                header.appendChild(closeBtn);
                popover.appendChild(header);

                if (principal) {
                    const rotuloPrincipal = operacao === "removido"
                        ? "Commit que removeu"
                        : (operacao === "modificado" ? "Commit da alteração" : "Commit que introduziu");
                    popover.appendChild(construirSecaoCommit(rotuloPrincipal, principal));
                }
                if (origem) {
                    popover.appendChild(construirSecaoCommit("Origem histórica (introduzido originalmente por)", origem));
                }

                popover.hidden = false;
                const rect = btn.getBoundingClientRect();
                const popRect = popover.getBoundingClientRect();
                const top = Math.min(window.innerHeight - popRect.height - 12, Math.max(12, rect.bottom + 6));
                const left = Math.min(window.innerWidth - popRect.width - 12, Math.max(12, rect.left));
                popover.style.top = top + "px";
                popover.style.left = left + "px";
            }

            document.addEventListener("click", function(ev) {
                const toggleBtn = ev.target.closest ? ev.target.closest(".btn-toggle-blame") : null;
                if (toggleBtn) {
                    const container = toggleBtn.closest(".diff-container");
                    if (container) {
                        const oculto = container.classList.toggle("hide-blame");
                        toggleBtn.textContent = oculto ? "Exibir autoria" : "Ocultar autoria";
                        toggleBtn.setAttribute("aria-pressed", oculto ? "false" : "true");
                    }
                    return;
                }

                const pillBtn = ev.target.closest ? ev.target.closest(".blame-pill") : null;
                if (pillBtn) {
                    ev.stopPropagation();
                    abrirPopover(pillBtn);
                    return;
                }

                if (popover && !popover.hidden && !popover.contains(ev.target)) {
                    popover.hidden = true;
                }
            });

            document.addEventListener("keydown", function(ev) {
                if (ev.key === "Escape" && popover && !popover.hidden) {
                    popover.hidden = true;
                }
            });

            atualizarVisualizacao();
        });"""
