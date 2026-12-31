# Changelog

Todas as alterações notáveis neste projeto serão documentadas neste arquivo.

O formato é baseado em [Keep a Changelog](https://keepachangelog.com/pt-BR/1.0.0/),
e este projeto adere ao [Semantic Versioning](https://semver.org/lang/pt-BR/).

---

## [1.10.0] - 2026-12-31

### Adicionado
- **Parser Binário Híbrido para Bytecode Java 17/21/25 (`infrastructure/bytecode/`, `--sem-cfr`)**:
  - Implementado `LeitorClassFile` (`ClassFileInfo`, `leitor_classfile.py`) e `LeitorBytecodeJava` / `converter_classfile_para_resumo` (`adaptador_contrato.py`) em Python puro (zero dependências), com suporte a `record`, `sealed`/`PermittedSubclasses`, generics `Signature`, filtro de métodos sintéticos/accessors implícitos e limites anti-DoS de Constant Pool/MUTF-8/surrogates.
  - Atua automaticamente como fallback resiliente quando CFR/Java estiver ausente ou desativado via `--sem-cfr` (`--no-cfr`), mantendo integralmente as regras e severidades da análise de risco (`v1.9.3`).
- **Cache Persistente Atômico do CFR em Disco (`infrastructure/descompilador/cache_cfr_disco.py`)**:
  - Cache em `~/.safepatch/cache_cfr/` indexado por SHA-256 + identidade da versão CFR, com teto global de `5.000` entradas / `256 MB` e `2,5 MB` por entrada (além do cache LRU de `256` entradas em memória no `DescompiladorCFR`), validação de integridade, permissões `0o700`/`0o600`, checagem anti-symlink/dono em POSIX, suporte a `SAFEPATCH_SEM_CACHE_CFR` e rejeição de `cfr.jar` explícito via symlink em `_resolver_caminho_cfr`.
- **Perfis SSH Seguros (`~/.safepatch/perfis_ssh.json`)**:
  - Adicionados modelo `PerfilSSH`, repositório `RepositorioPerfisSSH` (`infrastructure/remoto/repositorio_perfis_ssh.py`), caso de uso `GerenciarPerfisSSHCasoDeUso`, subcomando `safepatch perfil <listar|adicionar|remover>` (`profile <list|add|remove>`), flags `--perfil` (`--profile`), `--perfil-base` (`--profile-base`), `--perfil-alvo` (`--profile-alvo`) e `--pedir-senha` (`--ask-password`, prompt oculto via `getpass`), e rotas API `/api/perfis-ssh/{listar,salvar,senha-sessao,remover}`.
  - Armazena em disco apenas metadados (`host`, `usuario`, `porta`, `chave_ssh`, `caminho_padrao`, `ssh_estrito`) e nome opcional de variável `SAFEPATCH_SSH_*` (`env_senha`), rejeitando senhas em texto puro, injeções e symlinks; na Web UI, senhas digitadas ficam apenas em memória nesta sessão (`/api/perfis-ssh/senha-sessao`), além de aplicar `--ui-raiz` sobre `chave_ssh`.
- **Web UI v2 Editorial, Guia para Iniciantes & ExportadorHTML Alinhado (`presentation/ui/assets/`, `infrastructure/exportadores/`, `shared/i18n.py`)**:
  - Nova SPA modular com `i18n.js` e `arvore.js` (zero `innerHTML`/`insertAdjacentHTML` dinâmico): estética editorial Monochrome Graphite (`#1a1b1f` / `#eb9b38`) e Editorial Paper Light (`#f5f5f2` / `#b86c0d`) alinhada ao GitHub Pages com emblema SVG, alternância bilíngue PT-BR/EN-US (`--idioma`/`--lang` e `safepatch_ui_lang`), popover compacto de ambiente (`Ambiente N/5`), **guia rápido em 3 passos (`? Guia`) e tooltips `?` para iniciantes**, recolhimento automático pós-comparação (`Editar entrada`), botões `Limpar tudo`/`Limpar` preservando perfis SSH e senhas em sessão, árvore agrupada por pastas + lista plana, aba de Perfis SSH com campo de senha em sessão, bloco SSH visível no Comparador + botões dedicados Local/SSH, navegador SSH com normalização de caminho para perfis, opção `--sem-cfr`, preview CLI recolhível seguro e remoção completa de estilos inline (conformidade estrita com CSP `style-src 'self'`).
  - `ExportadorHTML` (`html_estilos.py`, `html_script.py`, `exportador_html.py`) alinhado à mesma paleta editorial Graphite/Light do site oficial e da Web UI com emblema SVG no cabeçalho e botão toggle `Claro`/`Escuro` 100% offline.
- **Paridade de Origem no MCP (`presentation/mcp_server.py`)**:
  - `comparar_pacotes` passou a expor `caminho_origem` em `adicionados`/`removidos` (além de `modificados`), além das opções `incluir_inalterados` e `incluir_diff` (com limites de proteção MCP `MAX_CAMINHOS_MCP=500`, `MAX_BYTES_DIFF_MCP=4MB`, `MAX_BYTES_DIFF_RESPOSTA_MCP=256KB`); `obter_diff_arquivo` e `rastrear_commits` propagam `mapa_origens` de forma consistente.

### Alterado
- **Modernização para Python `>=3.11` (`3.11`–`3.15`)**:
  - Encerrado o suporte ao Python 3.10 (EOL) em `pyproject.toml`, `.github/workflows/ci.yml` e documentação; adoção de APIs nativas modernas da biblioteca padrão (`tomllib`, `enum.StrEnum`, `datetime.now(timezone.utc)`, `hashlib.file_digest` no `DescompiladorCFR` e streaming HTTP, `typing.Self`).
- **Modularização & Alinhamento Clean Architecture**:
  - Extraída raiz de composição `src/safepatch/composicao.py` (`ContextoComposicao`); divididos `application/` (`casos_comparacao.py`, `casos_git.py`, `casos_remoto.py`, `casos_auditoria.py`, `casos_exportacao.py`, `casos_local.py`, `_provedores_padrao.py`), `infrastructure/git/` (`cliente_git.py`, `correlator_blame.py`, `provedor_remoto_git.py`), `infrastructure/risco/` (`classificadores_arquivo.py`, `analisador_java_risco.py`), `infrastructure/exportadores/` (`html_estilos.py`, `html_secoes.py`, `html_script.py`), `presentation/cli_parser.py` & `cli_comandos.py`, e `presentation/ui/seguranca_http.py` & `rotas_api.py`, preservando todas as facades retrocompatíveis e `Protocolo*`.
- **Hardening Git & Testes**:
  - `_executar_git` endurecido com `--literal-pathspecs`, `-c core.quotePath=false` e `-c core.pager=`; validação de `objects/info/alternates` (<= 64 KB), confinamento anti-symlink no working tree e caminhos com `validar_caminho_origem_repo`.
  - Suíte ampliada de 237 para **266 testes** aprovados (`python -m unittest discover tests -v`), além de validação `ruff check src tests` e `mypy src/safepatch`.

---

## [1.9.4] - 2026-12-31

### Segurança & Hardening
- **Confinamento MCP, Git e Web UI (`presentation/mcp_server.py`, `application/casos_de_uso.py`, `infrastructure/git/rastreador_git.py`, `presentation/cli.py`)**:
  - Repassado `raiz_local_confinada` / `raiz_confinada` em todas as ferramentas MCP (`comparar_pacotes`, `gerar_relatorio`, `obter_diff_arquivo`, `rastrear_commits`), impedindo escape via `git rev-parse --show-toplevel`, `--git-common-dir` e `--git-dir` quando `--mcp-raiz` está configurado.
  - `_validar_caminho_local` no MCP passou a resolver caminhos relativos contra `raiz_permitida`, bloquear caractere nulo `\x00` e validar extensão/anti-symlink na saída de `gerar_relatorio`.
  - `RastreadorGit._executar_git` endurecido com `-c protocol.file.allow=never`, `-c core.alternateRefsCommand=`, `-c diff.external=`, `-c core.hooksPath=...`, `stdin=DEVNULL` e `CREATE_NO_WINDOW` no Windows.
  - Adicionada flag `--ui-raiz` (`--ui-root`) em `safepatch ui` e `--ui` para confinar leitura/navegação local na Web UI.
- **Transporte SSH/SCP e Publicação Atômica (`infrastructure/remoto/`, `presentation/cli.py`, `presentation/navegador_cli.py`)**:
  - `parsear_destino_ssh` rejeita caracteres de controle em `caminho_remoto` e `InfoDestinoSSH.nome_arquivo` sanitiza caracteres inválidos e nomes reservados do Windows (`CON`, `NUL`, `:`, etc.).
  - `TransporteNativoOpenSSH` ganhou modo opt-in `--ssh-estrito` (`--strict-ssh`, `StrictHostKeyChecking=yes`), validação de metacaracteres no caminho SCP e desabilitação de `ControlMaster` quando autenticação por senha (`SAFEPATCH_ASKPASS_SECRET`) está ativa.
  - `ResolvedorCaminhoRemoto.publicar_remoto` rejeita destino remoto symlink (`exit 43`), realiza staging temporário + validação SHA-256 antes de promover via `mv -f` quando backup e verificação estão ativos, e aplica `mascarar_uri_ssh` em todos os erros/logs de rollback.
  - `NavegadorRemotoTerminal` sanitiza saídas remotas contra ANSI escape injection e mascara `destino_uri` em exceções.
- **Web UI HTTP (`presentation/ui/servidor.py`, `sessoes.py`)**:
  - `sha256_esperado` obrigatório (64 hex) em `/api/publicar/executar` (fim do bypass TOCTOU).
  - Timeout de socket (30s), validação de `Content-Type: application/json`, rejeição de `Transfer-Encoding: chunked`, validação de `Sec-Fetch-Site`, erro `400` em `Content-Length` negativo, proteção contra `BrokenPipeError` no streaming NDJSON e semáforo de concorrência em `GerenciadorTarefasUI`.
- **Leitores, Risco, CFR, Exportadores e Auditoria**:
  - `LeitorPacoteZip` e `ConfiguracoesSafePatch` limitam quantidade máxima de entradas (`50.000`) e total acumulado descompactado (`512 MB`) contra Zip Bombs multi-arquivo; `validar_caminho_interno_zip` bloqueia `:` (ADS) e nomes reservados do Windows.
  - `extrair_chaves_xml` limita profundidade (`64`) e elementos (`20.000`) contra DoS quadrático $O(N^2)$; `extrair_chaves_yaml` bloqueia `- *alias`/`!tag`; `_eh_seguranca` inclui `id_rsa`/`id_ed25519`/`secrets.*`/`credentials.*`.
  - `DescompiladorCFR` trata `OSError` na preparação de lote, valida permissões/anti-symlink em `~/.safepatch/cfr.jar` e aplica `stdin=DEVNULL`/`CREATE_NO_WINDOW`.
  - `ExportadorMarkdown` escapa nomes/commits em tabelas e usa cerca dinâmica contra quebra de bloco ```diff; `ExportadorHTML`/`JSON`/`Markdown` aplicam `mascarar_uri_ssh` nos rótulos de pacote; `escrever_arquivo_atomico` e `GravadorAuditoriaJSONL` rejeitam symlinks e usam `threading.Lock` na trilha JSONL; `sanitizacao.py` mascara `ssh://token@`, `git://token@` e senhas com `@`; `formatacao.py` e `console.py` sanitizam ANSI escapes.

### Corrigido
- **Web UI SPA (`presentation/ui/assets/app.js`)**: falha explícita quando stream encerra sem `"resultado"`, `forcar` aborta listagem em andamento, `nav-ssh-subir` suporta caminhos SCP relativos (`deploy@srv:pasta` -> `.`), prioridade correta de senha embutida em nova URI, limpeza e extração de senhas SSH após envio e listener de alteração em `#aud-limite`.
- **Assinaturas Java & CLI Headless (`analisador_assinaturas_java.py`, `cli.py`)**: preservação de campos públicos inicializados com expressões contendo `{` (`= () -> { ... }`), emissão de erro JSON no `stdout` quando `--json -` está ativo sem `--base`/`--alvo`, erro de `--ui` direcionado a `stderr`, encaminhamento de `--sem-auditoria` e rótulos SSH mascarados no `CompararPacotesCasoDeUso`.
- **Documentação, Site & Guidelines (`docs/`, `README.md`, `AGENTS.md`, `.agents/plugins/safepatch-dev/`)**: corrigidos `--filtro`/`--ignorar` e supressão de flags incompatíveis com `--diff-arquivo` em `docs/assets/app.js`; corrigidos `"hash"`, NDJSON `"risco"`/`86.0`, saída real de console e severidade do exemplo de dependência em `docs/`; sincronizados exit codes, variáveis de ambiente, ferramentas MCP, subcomandos e requisito Python `>=3.10` em `README.md` e guias do plugin.

### Qualidade & CI
- Adicionados `ruff` e `mypy` estritamente em `[project.optional-dependencies].dev` (preservando `dependencies = []` em runtime) com jobs dedicados de qualidade, Node.js e smoke test da wheel no `.github/workflows/ci.yml`.
- Suíte `unittest` ampliada e limpeza garantida de artefatos temporários de teste.

---

## [1.9.3] - 2026-12-29

### Adicionado
- **Nova Métrica de Análise de Risco (`src/safepatch/infrastructure/risco/`, `application/casos_de_uso.py`, `presentation/cli.py`)**:
  - `analise_profunda` ativa por padrão sempre que `--sem-risco` não estiver ativo (`--analisar-risco` mantida apenas por compatibilidade).
  - Novos `import`s fora de `java.*` (em arquivos modificados e adicionados, respeitando curingas `pkg.*` na base) classificados como **CRÍTICO** (`dependencia_codigo`); novos `import`s da biblioteca padrão `java.*` em arquivos modificados classificados como **MÉDIO**.
  - Novas métricas para classes `.class`/`.java` adicionadas, anotações DI/runtime (**ALTO**), novos membros `public`/`protected` adicionados (**MÉDIO**; **ALTO** quando `>= 3` membros ou construtor), volume de linhas úteis adicionadas em Java modificado (`>= 15` **ALTO**, `5..14` **MÉDIO**, `0..4` **BAIXO**), JAR aninhado adicionado (**MÉDIO**) e alterações extensas em arquivos de texto geral (`>= 15` linhas como **MÉDIO**).
  - Suporte a `@Anno({...})` e Text Blocks `"""` no scanner Java, blocos escalares multilinha YAML (`|`/`>`) mantendo política estrita *key-only*, e orçamento global (`250` classes, `2 MB`/arquivo e `32 MB` Java) priorizando arquivos modificados.

### Melhorado
- **Web UI (`safepatch ui`) & Motor de Diff (`src/safepatch/presentation/ui/`, `application/casos_de_uso.py`, `infrastructure/diff/motor_diff.py`, `shared/normalizador_java.py`, `infrastructure/descompilador/executor_cfr.py`, `infrastructure/git/rastreador_git.py`)**:
  - Controles `--com-commits` e `--repo-git` (com botão **Procurar Pasta** restrito ao disco local e diretórios) movidos para a área principal visível do comparador e *toggle* de risco unificado.
  - Inspetor da Web UI com paridade completa ao `ExportadorHTML`: grid `.diff-blame-grid` de 4 colunas com numeração Base/Alvo, agrupamento `.blame-cont`, legenda `+`/`~`/`-`, popover enriquecido, renderização via `DocumentFragment` até `5000` linhas e temas escuro/claro.
  - Resolução de `caminho_origem` em subpastas customizadas `.java`, preservação de declarações `import` no diff `.jar` ↔ `.java`, preservação de strings como URLs ao remover comentários e reaproveitamento de `diffs_precomputados` (até `2 MB`/entrada e `32 MB` totais).
  - `DescompiladorCFR` com `-Xmx512m`, cache LRU em memória de `256` entradas e orçamento de `32 MB` por lote sem cascata de tentativas CFR após *timeout* em lote.
  - `RastreadorGit` com `-c core.fsmonitor=false` e validação `raiz_local_confinada` em `--show-toplevel`/`--git-common-dir`; validação de confinamento local sem SSH em campos locais (`chave_ssh`, `caminho_repo_git` e `caminho_origem_local`).
- **Site / Gerador CLI (`docs/index.html`, `docs/assets/app.js`, `docs/assets/i18n.js`)**:
  - Quoting seguro para caminhos com espaços, aspas coladas, barra invertida final no PowerShell 5.1, apóstrofos Unicode `\u2018-\u201b`, `--` antes de posicionais iniciados por `-` e proteção de flags iniciadas por `-` contra injeção no PowerShell (`'--filtro=...'` / `'--repo-git=...'`).
  - Suporte a `--repo-git` / `--git-repo` marcando `--com-commits` automaticamente.
- **Testes**:
  - Suíte ampliada de 225 para **237 testes** aprovados (`python -m unittest discover tests -v`).

---

## [1.9.2] - 2026-12-27

### Corrigido
- **Metadados PyPI, README e SEO do Site Oficial (`pyproject.toml`, `README.md`, `docs/`)**:
  - Atualizados `Homepage` (`https://safepatch.matheusbraga.dev/`), `Documentation` (`https://safepatch.matheusbraga.dev/docs/`) e `Changelog` (`https://safepatch.matheusbraga.dev/changelog/`) em `pyproject.toml` para os links oficiais no PyPI.
  - Atualizado o `README.md` para a versão atual com badge e links para o site oficial, documentação, changelog, atalho `safepatch ui`, detalhamento do código de saída `2` (`--fail-on-conflict` / `--falhar-em-risco`) e pasta `docs/` na estrutura do projeto.
  - Atualizadas as metatags SEO/Open Graph (`og:url`, `og:image`, `twitter:image`, `rel="canonical"`), `docs/sitemap.xml` e `docs/robots.txt` para o domínio oficial `https://safepatch.matheusbraga.dev/`.

---

## [1.9.1] - 2026-12-27

### Corrigido
- **Web UI (`src/safepatch/presentation/ui/assets/app.js` e `servidor.py`)**:
  - Alinhados os contratos JSON consumidos pela SPA com `domain/modelos.py` e `transporte.py` (`c.hash` / `c.data`, `rl.indice_linha` com *lookup* em `rastreabilidade.commits`, `caminho_alvo` / `caminho_base` na tabela de dependências e `item.modificado_em` no navegador SSH).
  - Extraída senha embutida da URI `#nav-ssh-uri` para `#nav-ssh-senha` sem permanecer em texto claro no campo da URI.
  - Corrigido potencial *deadlock* em `ServidorWebSafePatch.encerrar()` quando o loop HTTP não foi iniciado.
  - Propagada e validada fim-a-fim a verificação de `sha256_esperado` em `/api/publicar/executar` (anti-TOCTOU).
  - Aplicada resolução relativa e validação de `chave_ssh` quando `raiz_local` está configurada.
- **Comparação Fat JAR vs `.java` e Análise de Risco**:
  - `CompararPacotesCasoDeUso.obter_diff_arquivo` resolve `BOOT-INF/classes/` e `WEB-INF/classes/` e checa equivalência lógica Java sem classificar modificados como adicionados ou removidos.
  - `AnalisadorRiscoPacote.analisar` isola `analise_arquivo_ok` por classe evitando vazamento de rótulo entre arquivos avaliados.
  - `_parsear_membro` (`analisador_assinaturas_java.py`) corrige retorno antecipado em declarações `package`, `import` e blocos `static`.
  - `ComparadorPacotesConjuntos` preserva remoção de *inner classes* (`$`) em comparações `.jar` vs `.jar` e evita recomputação de `diffs_precomputados` já calculados com `--com-commits` + `--diff`.
- **Leitores, Streaming e Blindagem**:
  - `LeitorPacoteZip.mapear` agora aplica `eh_symlink_zip` e `validar_caminho_interno_zip` e contabiliza bytes reais no streaming (`_calcular_hash_streaming`) contra Zip Bomb com `file_size` forjado.
  - Leitores de diretório e código-fonte ignoram symlinks e validam `caminho_dentro_da_raiz` (`LeitorFonteJava` passa a usar `Path.is_relative_to()` nativo do Python 3.10+).
  - `MotorDiff.obter_linhas` valida `tamanho_maximo_descompactado` antes de ler arquivos `.java`/texto do disco.
- **SSH, Deploy e CLI**:
  - `parsear_destino_ssh` trata `ValueError` em portas inválidas e valida a faixa `1..65535`.
  - `ResolvedorCaminhoRemoto` mascara `destino_uri` em exceções de URI inválida e verifica existência remota (`[ -e ... ]`) antes do `cp -p` para não sobrescrever arquivo existente se o backup falhar.
  - `cli.py` mascara URIs SSH nos erros de `--listar-remoto`, `--publicar` e `--diff-arquivo`, valida mistura posicional + `--base`, encaminha `--arquivo-auditoria` para `obter_diff_arquivo` e usa `CONFIGURACOES_PADRAO.limite_padrao_console`.
  - `navegador_cli.py` corrige `..` para caminho remoto relativo de 1 segmento (`"."`).
- **Limpeza & Higiene**:
  - Removidos campo morto `ParametrosComparacao.diff_arquivo` e imports/variáveis não utilizados (`__init__.py`, `exportador_html.py`, `analisador_risco.py`, `resolvedor_ssh.py`, `navegador_cli.py`, `transporte_paramiko.py`, `docs/assets/app.js`).
  - Atualizada exceção no `.gitignore` para rastrear HTMLs de `docs/` sem liberar relatórios temporários na raiz.
- **Testes**:
  - Suíte ampliada de 216 para **225 testes** (`python -m unittest discover tests -v` -> `Ran 225 tests ... OK`).

---

## [1.9.0] - 2026-12-27

### Adicionado
- **Interface Web Local Zero-Dependências (`safepatch ui` / `--ui`)**:
  - Servidor HTTP local em `127.0.0.1` (`ThreadingHTTPServer`, 100% biblioteca padrão) servindo SPA Vanilla offline com tema claro/escuro:
    - **Comparador Interativo**: seleção Base/Alvo local ou SSH, barra de progresso em tempo real (`NDJSON`), Painel Executivo de Risco, filtros por severidade/categoria, Tabela de Dependências Aninhadas, inspeção *lazy* com diff colorido e gutter/popover de *Git Blame*, além de download direto em **HTML**, **JSON** e **Markdown**.
    - **Navegador de Pastas Visual (Local + SSH)**: seletor visual de arquivos/pastas locais (`ListarLocalCasoDeUso`) e diretórios remotos SSH (`ListarRemotoCasoDeUso`), com cache em memória (TTL 60s, botão **Atualizar**), *spinners* CSS, cancelamento via `AbortController` e bloqueio de múltiplos cliques.
    - **Publicação Segura (`--publicar`)**: preview com SHA-256 local em streaming e **modal de confirmação explícita** (validação TOCTOU, backup `.bak` e validação SHA-256 pós-deploy ligados por padrão).
    - **Aba Auditoria**: consulta e filtros em tempo real de `~/.safepatch/.auditoria.jsonl`.
  - **Cache de Sessão SSH e Rótulos Mascarados**: `GerenciadorSessoesUI` (LRU até 5 sessões com limpeza automática no encerramento) e campos `nome_exibicao_base`/`nome_exibicao_alvo` em `ParametrosComparacao` permitindo inspeção de diff sob demanda sem baixar novamente pacotes SSH.
  - **Blindagem de Segurança Local**: validação estrita de cabeçalhos `Host`, `Origin`, `Referer`, CORS bloqueado, token efêmero de sessão (`X-SafePatch-Token`), limite de payload (1 MB), CSP restritiva sem *inline scripts*, construção DOM sem `innerHTML`, credenciais SSH apenas em memória e confinamento opcional via `raiz_local`.
  - **Autenticação e Velocidade no OpenSSH Nativo (Zero Dependências)**: suporte a `SSH_ASKPASS` + `SSH_ASKPASS_REQUIRE=force` (`SAFEPATCH_ASKPASS_SECRET`), `-o GSSAPIAuthentication=no`, `-T` em comandos remotos, multiplexação segura `ControlMaster`/`ControlPath` restrita a POSIX (`0o700` com `os.lstat` anti-symlink), isolamento de console (`stdin=DEVNULL`, `CREATE_NO_WINDOW`/`start_new_session`) e *fail-fast* em erros de autenticação/conexão.
  - **CLI e Empacotamento**: novo subcomando `safepatch ui` e flags `--ui`, `--porta`/`--port`, `--sem-navegador`/`--no-browser`, com inclusão dos assets Web em `[tool.setuptools.package-data]`.

---

## [1.8.1] - 2026-12-27

### Corrigido
- **Compatibilidade Python 3.10 em JARs aninhados**: adicionado o adapter `_ArquivoSpoolCompativel` em `ler_entrada_zip_para_spool` (`seguranca_caminhos.py`) fornecendo `.seekable()`, `.readable()` e `.writable()` ausentes em `tempfile.SpooledTemporaryFile` no Python 3.10 ao abrir dependências aninhadas via `zipfile.ZipFile` (`Linux`, `Windows` e `macOS`).
- **Testes**: adicionado `test_spool_zip_compativel_python310_sem_seekable` (suíte ampliada para 200 testes).

---

## [1.8.0] - 2026-12-26

### Adicionado
- **Análise de Risco e Impacto de Patch (`AnalisadorRiscoPacote`, HTML, JSON, Markdown, Console, CLI e MCP)**:
  - Novos modelos de domínio `AchadoRisco`, `DependenciaAlteradaInfo` e `ResumoRiscoPacote`, protocolo `ProtocoloAnalisadorRisco` e campo `risco` em `RelatorioComparacao`.
  - **Breaking Changes Java**: scanner léxico $O(n)$ em Python puro comparando visibilidade de tipos, `extends`/`implements` e assinaturas `public`/`protected` (métodos, construtores e campos), ignorando nomes sintéticos de parâmetros do CFR.
  - **Dependências Aninhadas (`BOOT-INF/lib/*.jar`, `WEB-INF/lib/*.jar`, `lib/*.jar`)**: pareamento automático por artefato, leitura segura em streaming de `pom.properties` e `META-INF/MANIFEST.MF` com classificação de *major/minor/patch bump*, adições e remoções.
  - **Arquivos Sensíveis e Configurações**: destaque para migrations SQL, certificados/chaves, scripts e diferenças de chaves em `.properties`, `.yml`/`.yaml` e `*.xml` com **política estrita *key-only*** (sem expor valores/segredos) e parser XML `expat` bloqueando `DOCTYPE`/`ENTITY`.
  - **Experiência nos Relatórios e CI/CD**: Painel Executivo de Risco, filtros por severidade e Tabela de Dependências no HTML; objeto `risco` no JSON/MCP; resumo e badges no Markdown e Console; novas flags `--analisar-risco` (`--analyze-risk`), `--sem-risco` (`--no-risk`) e `--falhar-em-risco` (`--fail-on-risk`) retornando código `2`.
- **Hardening Adicional**:
  - Proteção contra Double Zip Bomb (`ler_entrada_zip_para_spool`), validação contra path traversal/symlinks em ZIPs (`validar_caminho_interno_zip`, `eh_symlink_zip`), mascaramento ampliado para URIs `jdbc:*`, `redis://`, `amqp://`, `mongodb://` e sanitização contra ANSI escape injection no console (`sanitizar_texto_console`).

---

## [1.7.0] - 2026-12-25

### Adicionado
- **Rastreabilidade Histórica por Trecho/Linha de Diff (`RastreadorGit`, HTML, JSON, Markdown, Console e MCP)**:
  - Novos modelos de domínio `LinhaDiffRastreada` e `RastreabilidadeArquivo` (exportados em `safepatch`), enriquecimento de `CommitGitInfo` com `hash_completo`, `url_commit`, `mr_id`, `mr_titulo` e `url_mr`, e novo campo `rastreabilidade_por_arquivo` em `RelatorioComparacao`.
  - Correlação linha a linha para operações `adicionado`, `modificado` e `removido` (incluindo arquivos completamente removidos e renomeações com `--follow`), identificando tanto o commit de modificação/remoção quanto o commit que **originalmente introduziu** cada linha removida ou substituída (`git blame` em working tree/HEAD, `git log -p --follow`, `git blame <rem>^` cacheado e fallback `git log -S` literal limitado).
  - Descoberta automática de links para Commit e Merge/Pull Request (GitLab, GitHub, Bitbucket e Azure DevOps) via `git remote get-url origin` (com descarte de tokens/credenciais), regex de mensagens e consulta `--ancestry-path --merges` cacheada por SHA.
  - **Experiência Visual no Relatório HTML**: coluna lateral compacta (gutter estilo *Git Blame* com agrupamento de blocos contíguos), diferenciação visual por operação (`+ Adicionado`, `~ Modificado`, `- Removido`), botão para ocultar/exibir autoria e popover interativo CSP-safe com histórico completo e links clicáveis.
  - Ativação nativa em HTML e JSON com `--com-commits` (desativável via `--sem-commits-por-linha` / `--no-line-commits`), modo opt-in em Markdown e Console via `--commits-por-linha` / `--line-commits`, e override de URL via `--url-repo-git` / `--git-repo-url`.
- **Hardening de Segurança**:
  - Ampliação de `shared/sanitizacao.py` (`mascarar_uri_ssh` para tokens HTTP/HTTPS/Git, `sanitizar_url_http`, `validar_sha_git` e `escapar_json_para_html`), proteção contra flag/config injection em subprocessos Git (`--no-ext-diff`, `--no-textconv`, rejeição de `\x00`) e construção DOM segura no JS do HTML sem `innerHTML`.

---

## [1.6.0] - 2026-12-20

### Adicionado
- **Descompilação CFR em Lote/Paralela e Cache em Memória na Sessão**:
  - `DescompiladorCFR` agora oferece `descompilar_lote` via `--outputdir` + `ThreadPoolExecutor` com fallback automático por arquivo (`cfr` → `javap`) e cache apenas em memória por SHA-256 do bytecode (zero arquivos persistidos em disco entre versões).
  - Pré-aquecimento em lote (`pre_aquecer_descompilacao`) integrado ao `ComparadorPacotesConjuntos` e `CompararPacotesCasoDeUso` antes da comparação semântica e exportações.
- **Paridade Completa de `git blame` no Servidor MCP**:
  - Tools MCP `gerar_relatorio` e `obter_diff_arquivo` passam a aceitar `incluir_commits`, `limite_commits` e `caminho_repo_git`, incluindo atribuição `origem_diff` / `linhas_no_diff`.
  - Tool `rastrear_commits` e `RastrearCommitsCasoDeUso` passam a suportar `caminho_base`, `caminho_alvo` e `diffs_por_arquivo` para atribuir commits exatos via `git blame`.
- **Documentação**:
  - `README.md` atualizado com seção inicial de funcionalidades, paridade MCP e seção dedicada **15. Correlação Exata com Commits Git (`--com-commits`, `--repo-git` e `git blame`)**.

### Melhorado
- **Simetria Completa `.java` ↔ `.jar` no `MotorDiff`**:
  - Normalização visual e rotulagem simétrica em `diff_modificado` tanto para `--base .jar / --alvo .java` quanto para `--base .java / --alvo .jar`.
- **Precisão de `RastreadorGit`**:
  - Desambiguação de `mapa_origens` em monorepos priorizando o pacote completo antes de sufixos simples.
  - Pareamento sequencial de contexto para linhas curtas (`< 12` caracteres) e repetidas no `git blame` (normalizando `this.`).
- **Cobertura de Testes**:
  - Expansão da suíte para 185 testes, atingindo 93% de cobertura agregada nos módulos alterados (`executor_cfr.py` 93%, `rastreador_git.py` 90%, `motor_diff.py` 89%, `normalizador_java.py` 97%, `comparador_conjuntos.py` 98%).

---

## [1.5.0] - 2026-12-20

### Adicionado
- **Correlação Exata de Commits Git (`--com-commits` / `git blame`)**:
  - Novas flags na CLI `--com-commits` (`--with-commits`), `--limite-commits` (`--commits-limit`) e `--repo-git` (`--git-repo`) para associar arquivos divergentes ao histórico Git local.
  - Atribuição exata via `git blame --porcelain` identificando o commit autor das linhas alteradas no diff (ou alterações locais não commitadas no *working tree* como `WORKING`), com destaque `[MODIFICOU O DIFF · N linha(s)]` no console, Markdown, HTML e JSON.
  - Nova tool MCP `rastrear_commits` e suporte a `incluir_commits`, `limite_commits` e `caminho_repo_git` em `comparar_pacotes` e `gerar_relatorio` (`RastrearCommitsCasoDeUso` e `ProtocoloRastreadorGit`).

### Corrigido
- **Pareamento Fat JAR/WAR (`BOOT-INF/classes/`, `WEB-INF/classes/`) vs `.java`**:
  - `ComparadorPacotesConjuntos` agora realiza pareamento canônico quando um dos lados é código-fonte `.java` ou diverge no prefixo de container, evitando falsos adicionados/removidos e corrigindo a supressão de inner classes (`$`).
  - `MotorDiff` e `DescompiladorCFR` resolvem entradas com ou sem prefixo de container e localizam arquivos `.java`/`.class` em subdiretórios intermediários (`src/`, `target/`, subpacotes).
- **Redução de Ruídos de Descompilação CFR**:
  - `normalizador_java.py` agora normaliza `record`s multilinhas, anotações `@Anotacao(value=...)` / `value={...}` e espaçamento em atributos, anotações duplicadas pelo CFR em `record`s, escapes `\uXXXX`, chamadas encadeadas (`.orElse(...)`), `if` de instrução única e upcasts sintéticos (`(Object)`, `(HttpStatusCode)`, `(CharSequence)`, `(Serializable)`).
  - Reaproveitamento de `diffs_precomputados` nos exportadores JSON, Markdown e HTML para evitar descompilações duplicadas.

### Segurança
- **Proteção contra Path Traversal, Zip Bomb e ReDoS**:
  - Validação `is_relative_to` (`caminho_dentro_da_raiz`) em `MotorDiff` e `DescompiladorCFR` ao resolver arquivos em diretórios locais.
  - Leitura limitada em blocos (`ler_entrada_zip_segura`) para entradas ZIP contra `file_size` forjado e propagação explícita de `LimiteTamanhoExcedidoError` no `MotorDiff`.
  - Remoção de quantificadores `\s` sobrepostos em `_normalizar_parametros_metodos` para prevenir backtracking exponencial (ReDoS).

---

## [1.4.2] - 2026-12-19

### Corrigido
- **Controle Unificado de Cores no `--help` (Python 3.14–3.15)**:
  - Substituída a checagem direta de versão por *feature detection* (`inspect.signature` em `argparse.ArgumentParser.__init__`), desativando a coloração nativa do `argparse` no Python 3.14+ tanto no parser principal quanto nos subparsers (`remoto listar` / `remoto navegar`).
  - Garante que `--no-color` e `NO_COLOR` suprimam 100% os códigos ANSI em toda a matriz Python `3.10`–`3.15`, mantendo `_FormatadorHelpColorido` como fonte única de estilo.

---

## [1.4.1] - 2026-12-19

### Melhorado
- **Usabilidade da CLI e `--help` Colorido**:
  - Adicionados subcomandos intuitivos com aliases em inglês e argumentos posicionais curtos:
    - `comparar` (`compare`) `<base> <alvo>`
    - `remoto` (`remote`) `listar|list <uri>` e `navegar|browse <uri>`
    - `publicar` (`deploy`) `<arquivo_local> <destino_remoto>`
    - `auditoria` (`audit`)
    - `mcp`
  - Reestruturado o `--help` principal e dos subcomandos com grupos temáticos (`Geral`, `Comparação e Filtros`, `Exibição e Exportação`, `Conexão Remota SSH`, `Publicação Segura`, `Auditoria`, `Servidor MCP`), metavars curtos (`<caminho>`, `<glob>`, `<arq>`, `<n>`, `<uri>`, `<pasta>`), exemplos rápidos e mensagens 100% em PT-BR.
  - Adicionada coloração ANSI automática no `--help` quando executado em terminal interativo (TTY), respeitando `--no-color` e `NO_COLOR`.
  - Mantida 100% a retrocompatibilidade com todas as flags diretas na raiz (`--base`, `--alvo`, `--publicar`, etc.) e o guia rápido ao executar `safepatch` sem argumentos.

---

## [1.4.0] - 2026-12-19

### Adicionado
- **Servidor MCP (Model Context Protocol) Opcional (`safepatch[mcp]`)**:
  - Novo extra opcional `pip install "safepatch[mcp]"` utilizando o SDK oficial `mcp` (`FastMCP`) sobre `stdio`, mantendo o núcleo do SafePatch livre de dependências obrigatórias.
  - Novo entrypoint `safepatch-mcp` e flags na CLI principal `--mcp` e `--mcp-raiz` / `--mcp-root` (ou variável `SAFEPATCH_MCP_ROOT`) para confinar leitura de pacotes e gravação de relatórios a um diretório específico.
  - 4 ferramentas MCP locais integradas à IDE (Antigravity, Cursor, VS Code, Claude Desktop):
    - `comparar_pacotes`: retorna resumo estruturado e listas truncadas por `limite` (padrão `50`), omitindo `inalterados`.
    - `obter_diff_arquivo`: gera diff unificado (inclusive Java descompilado via CFR) sob demanda.
    - `gerar_relatorio`: exporta relatórios completos em `html`, `json` ou `markdown`/`md`.
    - `consultar_auditoria`: consulta o histórico recente de `~/.safepatch/.auditoria.jsonl`.
  - Bloqueio explícito de destinos SSH nas tools MCP locais da v1 e aviso amigável caso `--mcp` ou `safepatch-mcp` seja acionado sem `safepatch[mcp]` instalado.

### Alterado
- **Suporte de Versões Python (`3.10`–`3.15`)**:
  - Atualizado `requires-python = ">=3.10"` (encerrando suporte a Python 3.8 e 3.9) e classifiers até Python `3.15` no `pyproject.toml`, `README.md` e matriz do `.github/workflows/ci.yml`.

---

## [1.3.2] - 2026-12-19

### Melhorado
- **Arquitetura e Desacoplamento (Clean Architecture)**:
  - Adicionados casos de uso dedicados em `application/casos_de_uso.py`: `ConsultarAuditoriaCasoDeUso`, `ListarRemotoCasoDeUso` e `PublicarPacoteCasoDeUso`, removendo a orquestração direta de infraestrutura em `cli.py`.
  - Adicionados `ProtocoloResolvedorRemoto`, `obter_linhas()` em `ProtocoloDiferenciador` e `ler_historico()` em `ProtocoloAuditoria` (`domain/protocolos.py`).
  - Expostos `ProtocoloDescompilador`, `ProtocoloResolvedorRemoto`, `LimiteTamanhoExcedidoError` e `DescompilacaoTimeoutError` em `safepatch.__init__.__all__`.
  - Consolidado o comando SHA-256 remoto em `montar_comando_sha256_remoto` (`infrastructure/remoto/transporte.py`).
- **Leitura em Streaming e Qualidade**:
  - `ResolvedorCaminhoRemoto.publicar_remoto` atualizado para calcular SHA-256 local em streaming de 64 KB.
  - `LeitorFonteJava._mapear_arquivo_unico` passa a validar `tamanho_maximo_descompactado` lançando `LimiteTamanhoExcedidoError`.
  - Suíte de testes ampliada para **149 testes** (cobertura global de **91%**), incluindo testes dedicados para `DescompiladorCFR` e `escrever_arquivo_atomico`.

### Corrigido
- **Saída ANSI em `--diff-arquivo`**: Corrigida a chamada a `formatar_diff_colorido()` em `cli.py` para receber a lista completa de linhas em vez de iterar caractere por caractere.
- **`--diff` no console para origens SSH**: `CompararPacotesCasoDeUso.executar` pré-computa os diffs (`RelatorioComparacao.diffs_precomputados`) antes da limpeza dos arquivos temporários remotos para exibição correta no `RenderizadorConsole`.
- **Modo Headless em `--navegar-remoto`**: Tratamento de exceções em `cli.py` passa a emitir JSON estruturado no `stdout` quando `--json -` / `--json-stdout` está ativo.
- **CI/CD**: Matriz do GitHub Actions ajustada para `ubuntu-24.04` garantindo suporte contínuo a Python 3.8 e 3.9.

---

## [1.3.1] - 2026-12-19

### Segurança
- **Prevenção de Command Injection e Argument Injection em SSH/SFTP**:
  - Aplicado `shlex.quote()` em todos os caminhos e argumentos remotos executados via `ssh` e `scp` (`TransporteNativoOpenSSH`, `TransporteParamiko` e `ResolvedorCaminhoRemoto`).
  - Inserido separador de opções `--` antes de argumentos posicionais em comandos `ssh` e `scp` e bloqueio de hosts/usuários iniciando com `-` ou contendo espaços/caracteres de controle em `parsear_destino_ssh()`.
  - Leitura remota de SHA-256 via fallback `python3` atualizada para streaming em blocos de 64 KB.
- **Proteção de Credenciais e Auditoria**:
  - Mascaramento automático de senhas em URIs SSH/SFTP (`ssh://usuario:***@host`) no log `.auditoria.jsonl`, eventos NDJSON, mensagens de erro e saídas da CLI (`mascarar_uri_ssh`).
  - Suporte à variável de ambiente `SAFEPATCH_SSH_PASSWORD` como alternativa segura ao parâmetro `--senha-ssh`.
  - Restrição de permissões POSIX (`0o700` no diretório `~/.safepatch` e `0o600` no arquivo `.auditoria.jsonl`).
- **Validação de Host Key no Paramiko**:
  - Carregamento de `known_hosts` do sistema (`load_system_host_keys()`) com `paramiko.RejectPolicy()` como política padrão contra ataques MITM.
- **Proteção contra Path Traversal e CSP no HTML**:
  - Sanitização de `InfoDestinoSSH.nome_arquivo` e validação de caminhos resolvidos em `ResolvedorCaminhoRemoto` e listagem SFTP.
  - Adicionada diretiva `Content-Security-Policy` no cabeçalho dos relatórios gerados pelo `ExportadorHTML`.

### Corrigido
- **Integridade Pós-Deploy e Rollback em `--publicar`**:
  - Removido o bypass silencioso quando o cálculo remoto de SHA-256 falha: agora dispara rollback automático e lança `TransferenciaRemotaError`.
  - Validação do código de retorno do comando de rollback (`cp -p`) antes de reportar restauração bem-sucedida na CLI e na auditoria.
  - Tratamento defensivo para registros de auditoria com campo `operacao` ausente/nulo em `--listar-auditoria`.

---

## [1.3.0] - 2026-10-28

### Adicionado
- **Conexão Remota SSH/SFTP Híbrida**:
  - Permite auditar pacotes diretamente no servidor remoto do cliente sem necessidade de download manual via WinSCP.
  - Suporte flexível a sintaxes de URI (`ssh://usuario:senha@host:porta/caminho/app.jar`) e sintaxe clássica SCP (`usuario@host:/caminho/app.jar`).
  - **Arquitetura de Transporte Híbrida**:
    - **Modo Zero Dependências**: Utiliza automaticamente o cliente OpenSSH (`scp`) nativo do sistema operacional (Windows 10/11, Linux e macOS).
    - **Modo Paramiko**: Utiliza a biblioteca `paramiko` via dependência opcional (`pip install safepatch[ssh]`) para SFTP programático.
  - **Parâmetros de Conexão na CLI**:
    - `--chave-ssh` / `--ssh-key`: Aponta para a chave privada (`.pem`, `.id_rsa`).
    - `--porta-ssh` / `--ssh-port`: Define porta personalizada do servidor SSH.
    - `--senha-ssh` / `--ssh-password`: Suporte a autenticação por senha.
    - `--salvar-copia-local` / `--dir-backup`: Salva uma cópia inalterada de backup do arquivo original baixado na máquina local.
  - Limpeza automática e segura de diretórios temporários via context manager.
- **Exploração e Navegação Remota de Diretórios (File Explorer para CLI e GUIs)**:
  - `--listar-remoto` / `--list-remote <destino>`: Lista pastas e arquivos remotos. Emite JSON puro quando usado com `--json -` (ideal para árvores e modais na GUI em Java/Flutter/C#) ou tabela formatada no console.
  - `--navegar-remoto` / `--browse-remote <destino>`: Navegador interativo pelo teclado no terminal (`↑`/`↓` para navegar, `Enter` para entrar em pastas ou selecionar pacotes `.jar`/`.war`, `Backspace` para subir de nível e `q` para sair).
  - Dataclass `ItemRemotoInfo` padronizada com identificação automática de pacotes Java (`.jar`, `.war`, `.zip`, `.ear`), tamanhos legíveis (`13.5 MB`, `<DIR>`), datas e permissões.
- **Publicação Reversa e Deploy Seguro com Rollback Automático**:
  - `--publicar` / `--deploy <arquivo_local> <destino_remoto>`: Envia o pacote aprovado de volta para o servidor remoto do cliente.
  - **Backup Remoto Automático**: Cria uma cópia com timestamp (`app.jar.bak_YYYYMMDD_HHMMSS`) no servidor remoto antes de aplicar a modificação.
  - **Verificação de Integridade Pós-Deploy**: Calcula e valida o hash SHA-256 local contra o hash calculado no servidor remoto.
  - **Mecanismo de Rollback Imediato**: Restaura o backup instantaneamente caso o checksum remoto divirja do pacote local ou a transferência seja corrompida.
  - Flags de controle: `--sem-backup` / `--no-backup` e `--sem-verificacao` / `--no-verify`.
  - Registro de auditoria do deploy (sucesso, falha ou rollback) em `~/.safepatch/.auditoria.jsonl`.
- **Canais de Comunicação para GUIs (Java Desktop, Flutter, C#/.NET)**:
  - `--json-stdout` / `--json -`: Emite o relatório JSON estruturado exclusivamente no `stdout`, roteando mensagens informativas para o `stderr`.
  - `--eventos-progresso` / `--progress-events`: Emite eventos de progresso em tempo real em formato **NDJSON** no `stderr` para sincronização com barras de progresso no frontend HTML/JS.
  - `--diff-arquivo` / `--diff-file`: Gera o diff descompilado sob demanda exclusivamente para o arquivo especificado (*Lazy Loading* em milissegundos).
  - `--silencioso` / `-s` / `--quiet` / `-q`: Suprime mensagens informativas no console.
  - Erros estruturados em formato JSON no modo headless para tratamento nativo por GUIs externas.
- **Auditoria de Logs e Compliance em Arquivo Oculto (Passo 7 do Fluxo Automatizado)**:
  - Registro append-only atômico em arquivo JSONL oculto (`~/.safepatch/.auditoria.jsonl`).
  - Coleta automática e imutável de: `timestamp` (UTC ISO 8601), `usuario` do sistema operacional, `maquina` (hostname), tipo de `operacao`, status de `sucesso`, erros e dados detalhados da comparação (hashes, arquivos alterados, totais).
  - **Desacoplamento Arquitetural**: Implementado via `ProtocoloAuditoria` com injeção de dependência na camada de aplicação, sem amarrações e com failsafe que nunca interrompe a execução caso a gravação falhe.
  - No Windows, aplica automaticamente o atributo de sistema de arquivo oculto (`FILE_ATTRIBUTE_HIDDEN`).
  - **Novos Comandos e Flags na CLI**:
    - `--listar-auditoria` / `--list-audit`: Exibe o histórico recente de operações (ótimo para a aba de histórico na GUI Java).
    - `--arquivo-auditoria` / `--audit-file`: Permite apontar para um caminho customizado de log.
    - `--sem-auditoria` / `--no-audit`: Desativa temporariamente a auditoria caso necessário em esteiras ou testes.

---

## [1.2.0] - 2026-10-25

### Adicionado
- **Comparação Direta de Código-Fonte Java (.java / Workspace IDE) vs Pacote Compilado (.jar)**:
  - Permite auditar alterações feitas na IDE diretamente contra o pacote de produção do cliente (`app.jar`), **sem precisar rodar `mvn package` ou `gradle build`**.
  - Suporte a apontar para a raiz do projeto (ex: `--alvo .`), diretório de código-fonte (`--alvo src/main/java`) ou arquivo Java individual (`--alvo UserDTO.java`).
  - Reconhecimento automático de convenções de layout Maven/Gradle (`src/main/java`, `src/main/resources`).
  - **Extração Semântica de Pacote**: Leitura da declaração `package ...;` para mapeamento automático com a chave canônica correspondente no pacote (.class).
  - **Comparação Semântica com Normalização de Código Java**: Desconsidera comentários humanos, blocos Javadoc, espaçamento e cabeçalhos CFR para detectar com precisão cirúrgica alterações reais de código.
  - **Resolução de Classes Internas**: Classes internas compiladas (`Outer$Inner.class`, `Outer$1.class`) presentes no JAR base deixam de gerar falsos positivos de "removido" quando a classe externa correspondente (`Outer.java`) estiver presente no código-fonte.
  - **Diff Unificado Cruzado**: Gera diffs estilo Git entre o código descompilado do `.class` e o código-fonte `.java` em edição na IDE.
  - Criação do `LeitorFonteJava` e integração transparente no `LeitorPacoteUniversal`.

---

## [1.1.0] - 2026-10-25

### Adicionado
- **Suporte Direto a Diretórios Locais**: `--base` e `--alvo` agora aceitam pastas descompactadas (ex: `target/classes`, `build/classes`) permitindo comparar `pasta vs jar`, `jar vs pasta` ou `pasta vs pasta` sem precisar empacotar previamente.
- **Filtro de Inclusão por Glob/Classe (`-f / --filtro`)**: Permite auditar apenas arquivos, classes ou pacotes específicos (ex: `-f "*UserDTO*"` ou `-f "com/exemplo/*"`). Pode ser repetido múltiplas vezes.
- **Busca e Filtro Interativo no Relatório HTML**:
  - Campo de busca em tempo real no dashboard HTML para filtrar arquivos instantaneamente por nome ou caminho.
  - Botões de seleção por categoria (*Todos*, *Modificados*, *Adicionados*, *Removidos*) com contadores dinâmicos.
  - Feedback visual de resultados encontrados e estado vazio elegante.
  - 100% autossuficiente em Vanilla JavaScript e CSS embutidos (zero conexões de rede ou CDNs externas).
- **Leitor Universal Polimórfico**: `LeitorPacoteUniversal` e `LeitorDiretorio` com normalização de caminhos POSIX (`/`) e leitura em streaming de 64KB garantindo consistência entre Windows e Linux.

---

## [1.0.0] - 2026-10-25

### Adicionado
- Versão inicial do SafePatch: Plataforma CLI de auditoria e comparação de pacotes (.jar, .war, .zip).
- Leitura e processamento de pacotes em streaming (blocos de 64KB) com consumo mínimo de memória RAM.
- Verificação de integridade e detecção de modificações por hash SHA-256.
- Cálculo de variação de tamanho (delta) em bytes por arquivo modificado.
- Visualização de diff no estilo Git (`-d / --diff`) para arquivos de texto e descompilação de bytecode Java (.class) via CFR integrado.
- Filtro de exclusão flexível com suporte a múltiplos padrões glob (`-i / --ignorar`).
- Suporte a múltiplos formatos de relatório simultâneos: Console (ANSI colorido), JSON (`--json`), Markdown (`--md`) e HTML (`--html`).
- Integração nativa com esteiras de CI/CD via `--fail-on-conflict` (código de saída `2`).
- Flag `-V` / `--version` para consulta rápida da versão instalada.
- Suíte completa de testes automatizados unitários, de integração e CLI.
- Workflows de CI/CD via GitHub Actions e publicação automatizada no PyPI.