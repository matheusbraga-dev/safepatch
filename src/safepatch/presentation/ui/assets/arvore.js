/* Visualização em árvore agrupada por pacote/pasta para a Web UI v2 (DOM seguro) */
(function (root) {
  "use strict";

  var PESO_RISCO = { nenhum: 0, baixo: 1, medio: 2, alto: 3, critico: 4 };

  function maiorRisco(a, b) {
    var pa = Object.prototype.hasOwnProperty.call(PESO_RISCO, a) ? PESO_RISCO[a] : 0;
    var pb = Object.prototype.hasOwnProperty.call(PESO_RISCO, b) ? PESO_RISCO[b] : 0;
    return pb > pa ? b : a;
  }

  function criarNoPasta(nome, caminho) {
    return {
      tipo: "pasta",
      nome: nome,
      caminho: caminho,
      pastas: new Map(),
      arquivos: [],
      total: 0,
      riscoMax: "nenhum",
    };
  }

  function compactarPastasUnicas(no) {
    var filhosPasta = Array.from(no.pastas.values());
    for (var i = 0; i < filhosPasta.length; i++) {
      compactarPastasUnicas(filhosPasta[i]);
    }
    if (no.caminho && no.arquivos.length === 0 && no.pastas.size === 1) {
      var unico = filhosPasta[0];
      no.nome = no.nome + "/" + unico.nome;
      no.caminho = unico.caminho;
      no.pastas = unico.pastas;
      no.arquivos = unico.arquivos;
    }
  }

  function construirArvoreArquivos(itens) {
    var raiz = criarNoPasta("", "");
    for (var i = 0; i < (itens || []).length; i++) {
      var item = itens[i];
      var caminho = String((item && item.caminho) || "");
      var partes = caminho.split("/").filter(Boolean);
      var nomeArq = partes.length ? partes[partes.length - 1] : caminho;
      var atual = raiz;
      var riscoItem = (item && item.risco && item.risco.nivel) || "nenhum";
      atual.total += 1;
      atual.riscoMax = maiorRisco(atual.riscoMax, riscoItem);

      for (var j = 0; j < partes.length - 1; j++) {
        var seg = partes[j];
        var proxCaminho = atual.caminho ? (atual.caminho + "/" + seg) : seg;
        if (!atual.pastas.has(seg)) {
          atual.pastas.set(seg, criarNoPasta(seg, proxCaminho));
        }
        atual = atual.pastas.get(seg);
        atual.total += 1;
        atual.riscoMax = maiorRisco(atual.riscoMax, riscoItem);
      }

      atual.arquivos.push({ nome: nomeArq, item: item });
    }
    compactarPastasUnicas(raiz);
    return raiz;
  }

  function renderizarArvoreDOM(container, arvore, opts) {
    if (!container) return;
    var el = opts.el;
    var colapsadas = opts.pastasColapsadas || new Set();
    var onTogglePasta = opts.onTogglePasta || function () {};
    var onSelectArquivo = opts.onSelectArquivo || function () {};
    var selecionado = opts.arquivoSelecionado || null;
    var textoVazio = opts.textoVazio || "Nenhum arquivo encontrado.";
    var statusLabel = opts.statusLabel || function (st) {
      return st === "modificado" ? "[~]" : st === "adicionado" ? "[+]" : st === "removido" ? "[-]" : "[=]";
    };

    if (typeof container.replaceChildren === "function") {
      container.replaceChildren();
    } else {
      container.textContent = "";
    }

    if (!arvore || arvore.total === 0) {
      container.appendChild(el("div", { className: "empty-state", textContent: textoVazio }));
      return;
    }

    function renderNo(no, nivel) {
      var frag = typeof root.document !== "undefined" && typeof root.document.createDocumentFragment === "function"
        ? root.document.createDocumentFragment()
        : container;

      var pastasOrdenadas = Array.from(no.pastas.values()).sort(function (a, b) {
        return a.nome.localeCompare(b.nome);
      });

      for (var pIdx = 0; pIdx < pastasOrdenadas.length; pIdx++) {
        var sub = pastasOrdenadas[pIdx];
        var recolhida = colapsadas.has(sub.caminho);
        var folderChildren = [
          el("span", { className: "tree-chevron", textContent: recolhida ? "▸" : "▾" }),
          el("span", { className: "tree-folder-name", textContent: sub.nome }),
          el("span", { className: "tree-count", textContent: String(sub.total) }),
        ];
        if (sub.riscoMax && sub.riscoMax !== "nenhum") {
          folderChildren.push(
            el("span", {
              className: "tag tag-sm risco-" + sub.riscoMax,
              textContent: sub.riscoMax.toUpperCase(),
            })
          );
        }
        var btnPasta = el(
          "button",
          {
            type: "button",
            className: "tree-folder-btn",
            "aria-expanded": recolhida ? "false" : "true",
          },
          folderChildren
        );
        (function (caminhoPasta) {
          btnPasta.addEventListener("click", function () {
            onTogglePasta(caminhoPasta);
          });
        })(sub.caminho);

        var pastaRow = el("div", { className: "tree-folder-row" }, [btnPasta]);
        if (pastaRow.style) pastaRow.style.paddingLeft = (nivel * 12) + "px";
        frag.appendChild(pastaRow);

        if (!recolhida) {
          var subNode = renderNo(sub, nivel + 1);
          if (subNode !== frag) frag.appendChild(subNode);
        }
      }

      var arqsOrdenados = no.arquivos.slice().sort(function (a, b) {
        return a.nome.localeCompare(b.nome);
      });
      for (var aIdx = 0; aIdx < arqsOrdenados.length; aIdx++) {
        var entry = arqsOrdenados[aIdx];
        var item = entry.item;
        var st = item.status || "modificado";
        var riscoNivel = (item.risco && item.risco.nivel) || "nenhum";
        var badgeSt = el("span", { className: "st-tag st-" + st, textContent: statusLabel(st) });
        var childrenArq = [
          badgeSt,
          el("span", { className: "tree-file-name", textContent: entry.nome, title: item.caminho }),
        ];
        if (riscoNivel !== "nenhum") {
          childrenArq.push(
            el("span", { className: "tag tag-sm risco-" + riscoNivel, textContent: riscoNivel.toUpperCase() })
          );
        }
        var btnArq = el(
          "button",
          {
            type: "button",
            className: "tree-file-btn" + (selecionado === item.caminho ? " active" : ""),
            title: item.caminho,
          },
          childrenArq
        );
        (function (arqItem) {
          btnArq.addEventListener("click", function () {
            onSelectArquivo(arqItem);
          });
        })(item);

        var rowArq = el("div", { className: "tree-file-row" }, [btnArq]);
        if (rowArq.style) rowArq.style.paddingLeft = (nivel * 12 + 10) + "px";
        frag.appendChild(rowArq);
      }
      return frag;
    }

    var built = renderNo(arvore, 0);
    if (built !== container) container.appendChild(built);
  }

  root.SafePatchArvore = Object.freeze({
    construirArvoreArquivos: construirArvoreArquivos,
    renderizarArvoreDOM: renderizarArvoreDOM,
  });
})(typeof window !== "undefined" ? window : globalThis);
