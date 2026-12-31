"""Folha de estilos CSS embutida para o relatório HTML offline do SafePatch."""

ESTILOS_RELATORIO_HTML = """        :root,
        [data-theme="dark"] {
            --bg: #1a1b1f;
            --surface: #22242a;
            --surface-2: #2a2c34;
            --surface-3: #141519;
            --border: #383b45;
            --border-subtle: rgba(241, 242, 245, 0.08);
            --text: #f1f2f5;
            --text-muted: #9ca3b3;
            --primary: #eb9b38;
            --primary-strong: #f3aa4e;
            --accent-soft: rgba(235, 155, 56, 0.12);
            --primary-fg: #1c160c;
            --success: #7ec699;
            --success-bg: rgba(126, 198, 153, 0.1);
            --warning: #d7b86b;
            --warning-bg: rgba(215, 184, 107, 0.1);
            --danger: #e06c75;
            --danger-bg: rgba(224, 108, 117, 0.1);
            --info: #8bb8e8;
            --info-bg: rgba(139, 184, 232, 0.12);
            --code-bg: #141519;
            --font-sans: "Space Grotesk", "Segoe UI", system-ui, -apple-system, sans-serif;
            --font-mono: "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
            --radius: 4px;
            --radius-code: 6px;
        }
        [data-theme="light"] {
            --bg: #f5f5f2;
            --surface: #ecece8;
            --surface-2: #e2e2dc;
            --surface-3: #f5f5f2;
            --border: #cecec6;
            --border-subtle: rgba(24, 25, 29, 0.08);
            --text: #18191d;
            --text-muted: #555a66;
            --primary: #b86c0d;
            --primary-strong: #9c5908;
            --accent-soft: rgba(184, 108, 13, 0.11);
            --primary-fg: #faf9f6;
            --success: #2a7e4d;
            --success-bg: rgba(42, 126, 77, 0.09);
            --warning: #8a6d1b;
            --warning-bg: rgba(138, 109, 27, 0.09);
            --danger: #b93842;
            --danger-bg: rgba(185, 56, 66, 0.09);
            --info: #2d5f9a;
            --info-bg: rgba(45, 95, 154, 0.1);
            --code-bg: #18191e;
        }
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body {
            font-family: var(--font-sans);
            background-color: var(--bg);
            color: var(--text);
            line-height: 1.55;
            font-size: 14px;
            padding: 1.6rem 1.4rem;
            -webkit-font-smoothing: antialiased;
        }
        .container { max-width: 1380px; margin: 0 auto; }
        header {
            background: var(--surface);
            padding: 1.15rem 1.4rem;
            border-radius: var(--radius-code);
            border: 1px solid var(--border);
            margin-bottom: 1.25rem;
        }
        .header-top {
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 1rem;
            flex-wrap: wrap;
            margin-bottom: 0.75rem;
        }
        .brand {
            display: flex;
            align-items: center;
            gap: 0.65rem;
        }
        .brand-mark {
            display: block;
            width: 26px;
            height: 26px;
            border-radius: var(--radius);
            flex-shrink: 0;
        }
        .brand-wordmark {
            font-family: var(--font-mono);
            font-size: 0.82rem;
            font-weight: 700;
            letter-spacing: 0.18em;
            text-transform: uppercase;
            color: var(--text);
        }
        .mono-btn {
            font-family: var(--font-mono);
            font-size: 0.72rem;
            font-weight: 600;
            letter-spacing: 0.06em;
            text-transform: uppercase;
            padding: 0.34rem 0.68rem;
            border-radius: var(--radius);
            border: 1px solid var(--border);
            background: var(--surface-2);
            color: var(--text);
            cursor: pointer;
        }
        .mono-btn:hover { border-color: var(--primary); color: var(--primary); }
        h1 {
            font-size: 1.38rem;
            font-weight: 700;
            color: var(--text);
            letter-spacing: -0.02em;
            margin-bottom: 0.35rem;
        }
        .meta { color: var(--text-muted); font-size: 0.86rem; }
        .meta p { margin-bottom: 0.2rem; }
        .grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
            gap: 0.75rem;
            margin-bottom: 1.25rem;
        }
        .card {
            background: var(--surface);
            padding: 1rem 1.1rem;
            border-radius: var(--radius);
            border: 1px solid var(--border);
            text-align: center;
        }
        .card .number {
            font-family: var(--font-mono);
            font-size: 1.75rem;
            font-weight: 700;
            margin-bottom: 0.18rem;
        }
        .card .label {
            font-family: var(--font-mono);
            font-size: 0.72rem;
            text-transform: uppercase;
            letter-spacing: 0.06em;
            color: var(--text-muted);
        }
        .card.modificados .number { color: var(--primary); }
        .card.adicionados .number { color: var(--success); }
        .card.removidos .number { color: var(--danger); }
        .card.inalterados .number { color: var(--info); }
        section {
            background: var(--surface);
            padding: 1.15rem 1.3rem;
            border-radius: var(--radius-code);
            border: 1px solid var(--border);
            margin-bottom: 1.15rem;
            overflow: hidden;
        }
        h2 {
            font-size: 1.05rem;
            font-weight: 600;
            margin-bottom: 0.9rem;
            display: flex;
            align-items: center;
            gap: 0.45rem;
            letter-spacing: -0.01em;
        }
        .table-responsive { width: 100%; overflow-x: auto; }
        table {
            width: 100%;
            border-collapse: collapse;
            font-size: 0.85rem;
            table-layout: fixed;
        }
        th, td {
            text-align: left;
            padding: 0.62rem 0.75rem;
            border-bottom: 1px solid var(--border);
            vertical-align: middle;
            overflow: hidden;
            text-overflow: ellipsis;
        }
        th {
            font-family: var(--font-mono);
            font-size: 0.72rem;
            text-transform: uppercase;
            letter-spacing: 0.06em;
            background: var(--surface-2);
            color: var(--text-muted);
            font-weight: 600;
        }
        .col-file { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
        code {
            font-family: var(--font-mono);
            background: var(--surface-2);
            border: 1px solid var(--border);
            padding: 0.08rem 0.34rem;
            border-radius: var(--radius);
            font-size: 0.84em;
            word-break: break-all;
        }
        .badge {
            display: inline-block;
            font-family: var(--font-mono);
            padding: 0.14rem 0.5rem;
            border-radius: var(--radius);
            font-size: 0.73rem;
            font-weight: 600;
            border: 1px solid transparent;
        }
        .badge-danger { background: var(--danger-bg); color: var(--danger); border-color: var(--danger); }
        .badge-info { background: var(--info-bg); color: var(--info); border-color: var(--info); }
        .painel-risco {
            background: var(--surface);
            border: 1px solid var(--border);
            border-radius: var(--radius-code);
            padding: 1.1rem 1.3rem;
            margin-bottom: 1.15rem;
        }
        .painel-risco-topo {
            display: flex;
            align-items: center;
            justify-content: space-between;
            flex-wrap: wrap;
            gap: 0.85rem;
            margin-bottom: 0.85rem;
        }
        .painel-risco-topo h2 { margin-bottom: 0.2rem; }
        .risco-geral-box {
            display: flex;
            align-items: center;
            gap: 0.55rem;
        }
        .risco-geral-label {
            font-family: var(--font-mono);
            font-size: 0.72rem;
            text-transform: uppercase;
            letter-spacing: 0.06em;
            color: var(--text-muted);
            font-weight: 700;
        }
        .badge-risco {
            display: inline-block;
            font-family: var(--font-mono);
            padding: 0.12rem 0.45rem;
            border-radius: var(--radius);
            font-size: 0.69rem;
            font-weight: 700;
            letter-spacing: 0.03em;
            border: 1px solid transparent;
            vertical-align: middle;
        }
        .badge-risco-lg {
            padding: 0.24rem 0.7rem;
            font-size: 0.8rem;
        }
        .risco-critico { background: var(--danger-bg); color: var(--danger); border-color: var(--danger); }
        .risco-alto { background: var(--accent-soft); color: var(--primary); border-color: var(--primary); }
        .risco-medio { background: var(--warning-bg); color: var(--warning); border-color: var(--warning); }
        .risco-baixo { background: var(--success-bg); color: var(--success); border-color: var(--success); }
        .risco-nenhum { background: var(--surface-2); color: var(--text-muted); border-color: var(--border); }
        .risco-contadores {
            display: flex;
            flex-wrap: wrap;
            gap: 0.4rem;
        }
        .btn-risco {
            background: var(--surface-2);
            color: var(--text-muted);
            border: 1px solid var(--border);
            padding: 0.26rem 0.65rem;
            border-radius: var(--radius);
            font-size: 0.77rem;
            font-weight: 600;
            cursor: pointer;
        }
        .btn-risco:hover { border-color: var(--primary); color: var(--text); }
        .btn-risco.ativo {
            background: var(--primary);
            color: var(--primary-fg);
            border-color: var(--primary);
        }
        .risco-motivos {
            list-style: none;
            margin: 0.4rem 0 0 0;
            padding: 0;
            font-size: 0.77rem;
            color: var(--text-muted);
            white-space: normal;
            display: flex;
            flex-direction: column;
            gap: 0.22rem;
        }
        .diff-row td {
            padding: 0 0.85rem 0.85rem 0.85rem !important;
            border-bottom: 1px solid var(--border);
            background: var(--surface-3);
        }
        .diff-details { width: 100%; margin-top: 0.5rem; }
        .diff-details summary {
            cursor: pointer;
            color: var(--primary);
            font-weight: 600;
            padding: 0.34rem 0.72rem;
            background: var(--accent-soft);
            border-radius: var(--radius);
            border: 1px solid var(--primary);
            outline: none;
            display: inline-block;
            user-select: none;
            font-size: 0.8rem;
        }
        .diff-details summary:hover {
            background: var(--primary);
            color: var(--primary-fg);
        }
        .commits-lista {
            margin: 0.55rem 0 0 1.2rem;
            font-size: 0.83rem;
            color: var(--text-muted);
            display: flex;
            flex-direction: column;
            gap: 0.32rem;
        }
        .commit-link {
            color: var(--primary);
            text-decoration: none;
        }
        .commit-link:hover { text-decoration: underline; }
        .mr-chip {
            display: inline-block;
            padding: 0.04rem 0.4rem;
            border-radius: var(--radius);
            background: var(--accent-soft);
            border: 1px solid var(--primary);
            color: var(--primary);
            font-family: var(--font-mono);
            font-size: 0.72rem;
            font-weight: 600;
        }
        .mr-badge { color: var(--primary); text-decoration: none; }
        .mr-badge:hover { text-decoration: underline; }
        .diff-container {
            background: var(--code-bg);
            border: 1px solid var(--border);
            border-radius: var(--radius-code);
            margin-top: 0.55rem;
            padding: 0 0 0.35rem 0;
            font-family: var(--font-mono);
            font-size: 0.8rem;
            line-height: 1.48;
            color: #f1f2f5;
            overflow-x: auto;
            max-width: 100%;
        }
        .diff-toolbar {
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 0.7rem;
            padding: 0.45rem 0.85rem;
            border-bottom: 1px solid #2a2c34;
            margin-bottom: 0.25rem;
            font-family: var(--font-sans);
            font-size: 0.78rem;
            background: #1a1b1f;
        }
        .diff-legend {
            display: flex;
            flex-wrap: wrap;
            gap: 0.4rem;
        }
        .legend-item {
            font-family: var(--font-mono);
            padding: 0.1rem 0.45rem;
            border-radius: var(--radius);
            font-weight: 600;
            font-size: 0.71rem;
        }
        .legend-add { background: rgba(126, 198, 153, 0.1); color: #7ec699; border: 1px solid #7ec699; }
        .legend-mod { background: rgba(215, 184, 107, 0.1); color: #d7b86b; border: 1px solid #d7b86b; }
        .legend-del { background: rgba(224, 108, 117, 0.1); color: #e06c75; border: 1px solid #e06c75; }
        .btn-toggle-blame {
            background: #22242a;
            color: #f1f2f5;
            border: 1px solid #383b45;
            border-radius: var(--radius);
            padding: 0.22rem 0.58rem;
            font-size: 0.74rem;
            font-weight: 600;
            cursor: pointer;
        }
        .btn-toggle-blame:hover {
            border-color: #eb9b38;
            color: #eb9b38;
        }
        .diff-blame-grid {
            display: flex;
            flex-direction: column;
            min-width: max-content;
        }
        .diff-grid-row {
            display: grid;
            grid-template-columns: 230px 46px 46px minmax(0, 1fr);
            align-items: stretch;
        }
        .diff-container.hide-blame .diff-grid-row {
            grid-template-columns: 0px 46px 46px minmax(0, 1fr);
        }
        .diff-container.hide-blame .diff-blame-cell {
            display: none;
        }
        .diff-blame-cell {
            padding: 0.08rem 0.45rem;
            border-right: 1px solid #2a2c34;
            background: #1a1b1f;
            display: flex;
            align-items: center;
            overflow: hidden;
        }
        .diff-lnum {
            padding: 0.12rem 0.4rem;
            text-align: right;
            color: #707788;
            user-select: none;
            border-right: 1px solid #2a2c34;
            font-size: 0.73rem;
        }
        .diff-code {
            padding: 0.12rem 0.85rem;
            white-space: pre;
            font-family: var(--font-mono);
        }
        .blame-pill {
            display: inline-flex;
            align-items: center;
            gap: 0.3rem;
            width: 100%;
            max-width: 100%;
            padding: 0.1rem 0.38rem;
            border-radius: var(--radius);
            border: 1px solid transparent;
            background: #22242a;
            color: #f1f2f5;
            font-family: var(--font-sans);
            font-size: 0.7rem;
            cursor: pointer;
            text-align: left;
        }
        .blame-pill:hover { border-color: #eb9b38; }
        .blame-pill.op-add { border-left: 3px solid #7ec699; }
        .blame-pill.op-mod { border-left: 3px solid #eb9b38; }
        .blame-pill.op-del { border-left: 3px solid #e06c75; }
        .pill-txt {
            overflow: hidden;
            text-overflow: ellipsis;
            white-space: nowrap;
            flex: 1;
        }
        .pill-mr {
            background: rgba(235, 155, 56, 0.22);
            color: #eb9b38;
            border-radius: 3px;
            padding: 0 0.26rem;
            font-size: 0.65rem;
            font-weight: 700;
            flex-shrink: 0;
        }
        .blame-cont {
            display: block;
            width: 3px;
            height: 100%;
            min-height: 1.2rem;
            margin-left: 0.25rem;
            border-radius: 2px;
        }
        .blame-cont.op-add { background: rgba(126, 198, 153, 0.45); }
        .blame-cont.op-mod { background: rgba(235, 155, 56, 0.5); }
        .blame-cont.op-del { background: rgba(224, 108, 117, 0.45); }
        .diff-line {
            padding: 0.12rem 0.9rem;
            white-space: pre;
            font-family: var(--font-mono);
        }
        .diff-line.diff-add, .diff-code.diff-add {
            color: #7ec699;
            background-color: rgba(126, 198, 153, 0.09);
            border-left: 3px solid #7ec699;
        }
        .diff-line.diff-del, .diff-code.diff-del {
            color: #e06c75;
            background-color: rgba(224, 108, 117, 0.09);
            border-left: 3px solid #e06c75;
        }
        .diff-line.diff-hunk {
            color: #eb9b38;
            background-color: rgba(235, 155, 56, 0.08);
            font-weight: 600;
        }
        .diff-line.diff-meta { color: #9ca3b3; font-weight: 600; }
        .diff-line.diff-ctx, .diff-code.diff-ctx { color: #e3e6ee; }
        .blame-popover {
            position: fixed;
            z-index: 9999;
            width: min(440px, calc(100vw - 24px));
            background: var(--surface);
            border: 1px solid var(--border);
            border-radius: var(--radius-code);
            box-shadow: 0 16px 34px rgba(0, 0, 0, 0.42);
            padding: 0.9rem;
            color: var(--text);
            font-size: 0.84rem;
        }
        .blame-popover-header {
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 0.5rem;
            padding-bottom: 0.55rem;
            margin-bottom: 0.65rem;
            border-bottom: 1px solid var(--border);
        }
        .blame-popover-close {
            background: var(--surface-2);
            border: 1px solid var(--border);
            color: var(--text-muted);
            border-radius: var(--radius);
            width: 26px;
            height: 26px;
            cursor: pointer;
            font-weight: 700;
        }
        .blame-popover-close:hover { color: var(--text); border-color: var(--primary); }
        .blame-pop-sec { margin-bottom: 0.7rem; }
        .blame-pop-sec:last-child { margin-bottom: 0; }
        .blame-pop-title {
            font-family: var(--font-mono);
            font-size: 0.71rem;
            text-transform: uppercase;
            letter-spacing: 0.05em;
            color: var(--text-muted);
            margin-bottom: 0.28rem;
            font-weight: 700;
        }
        .blame-pop-msg {
            background: var(--surface-2);
            border: 1px solid var(--border);
            border-radius: var(--radius);
            padding: 0.48rem 0.62rem;
            margin: 0.32rem 0;
            white-space: pre-wrap;
            word-break: break-word;
            font-size: 0.82rem;
        }
        .blame-pop-meta {
            color: var(--text-muted);
            font-size: 0.77rem;
            margin-bottom: 0.32rem;
        }
        .blame-pop-links {
            display: flex;
            flex-wrap: wrap;
            gap: 0.45rem;
            margin-top: 0.32rem;
        }
        .blame-pop-btn {
            display: inline-block;
            padding: 0.24rem 0.58rem;
            border-radius: var(--radius);
            background: var(--accent-soft);
            border: 1px solid var(--primary);
            color: var(--primary);
            text-decoration: none;
            font-size: 0.76rem;
            font-weight: 600;
        }
        .blame-pop-btn:hover { background: var(--primary); color: var(--primary-fg); }
        .footer {
            text-align: center;
            margin-top: 2.2rem;
            padding: 1.1rem 0;
            color: var(--text-muted);
            font-family: var(--font-mono);
            font-size: 0.78rem;
            border-top: 1px solid var(--border);
        }
        .footer a { color: var(--primary); text-decoration: none; font-weight: 600; }
        .footer a:hover { text-decoration: underline; }
        .search-filter-box {
            background: var(--surface);
            border: 1px solid var(--border);
            border-radius: var(--radius-code);
            padding: 0.9rem 1.15rem;
            margin-bottom: 1.15rem;
            display: flex;
            flex-direction: column;
            gap: 0.75rem;
        }
        .search-wrapper {
            display: flex;
            align-items: center;
            position: relative;
        }
        #filtro-busca {
            width: 100%;
            background: var(--surface-3);
            border: 1px solid var(--border);
            color: var(--text);
            padding: 0.55rem 0.8rem;
            border-radius: var(--radius);
            font-family: var(--font-sans);
            font-size: 0.9rem;
            outline: none;
        }
        #filtro-busca:focus { border-color: var(--primary); }
        .filtro-botoes {
            display: flex;
            flex-wrap: wrap;
            gap: 0.4rem;
            align-items: center;
        }
        .btn-filtro {
            background: var(--surface-2);
            color: var(--text-muted);
            border: 1px solid var(--border);
            padding: 0.3rem 0.72rem;
            border-radius: var(--radius);
            font-size: 0.8rem;
            font-weight: 600;
            cursor: pointer;
        }
        .btn-filtro:hover {
            color: var(--text);
            border-color: var(--primary);
        }
        .btn-filtro.ativo {
            background: var(--primary);
            color: var(--primary-fg);
            border-color: var(--primary);
        }
        .badge-status-filtro {
            margin-left: auto;
            font-family: var(--font-mono);
            font-size: 0.78rem;
            color: var(--text-muted);
        }
        .empty-filter-state {
            display: none;
            text-align: center;
            padding: 2.2rem 1rem;
            background: var(--surface);
            border: 1px dashed var(--border);
            border-radius: var(--radius-code);
            color: var(--text-muted);
            font-size: 0.95rem;
            margin-bottom: 1.15rem;
        }"""
