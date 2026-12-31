# 🛡️ SafePatch (.jar / .war / .zip)

[![PyPI version](https://img.shields.io/pypi/v/safepatch.svg)](https://pypi.org/project/safepatch/)
[![Python Versions](https://img.shields.io/pypi/pyversions/safepatch.svg)](https://pypi.org/project/safepatch/)
[![Site Oficial](https://img.shields.io/badge/Site-safepatch.matheusbraga.dev-0f766e.svg)](https://safepatch.matheusbraga.dev/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Uma ferramenta de linha de comando (CLI) em Python de alta performance para inspeção, auditoria e comparação de pacotes compactados (`.jar`, `.war`, `.zip`). Desenvolvida para detectar conflitos, arquivos alterados, adições e remoções entre versões de artefatos de release, patches e bibliotecas.

Zero dependências externas: construída exclusivamente com a **biblioteca padrão do Python**.

> 🌐 **Site Oficial & Documentação (`v1.9.4`):** [safepatch.matheusbraga.dev](https://safepatch.matheusbraga.dev/) · [Documentação Completa](https://safepatch.matheusbraga.dev/docs/) · [Changelog](https://safepatch.matheusbraga.dev/changelog/) · [PyPI](https://pypi.org/project/safepatch/)

---

## 🚀 Funcionalidades

* ⚡ **Leitura Otimizada em Streaming**: Processa pacotes lendo blocos de 64KB sob demanda, permitindo analisar arquivos pesados com consumo mínimo de memória RAM.
* 🌐 **Conexão Remota SSH/SFTP Híbrida**: Audite pacotes diretamente no servidor remoto do cliente sem depender de download manual via WinSCP. Suporta sintaxe SCP clássica (`usuario@servidor:/caminho/app.jar`) e URIs SSH (`ssh://usuario:senha@servidor:porta/caminho/app.jar`).
  * **Zero Dependências**: Utiliza automaticamente o cliente OpenSSH nativo do sistema operacional (`scp`/`ssh`).
  * **Modo Paramiko Opcional**: Suporte a SFTP de alta performance via `pip install safepatch[ssh]`.
* 🧭 **Navegação e Exploração Remota de Diretórios**:
  * **CLI Interativa**: Explore pastas do servidor remoto diretamente no terminal usando as **setas do teclado** (`↑`/`↓`), <kbd>Enter</kbd> para navegar ou selecionar arquivos `.jar`/`.war`, e <kbd>Backspace</kbd> para subir de pasta (`--navegar-remoto`).
  * **Saída Tabular ou JSON**: Exibe os itens no terminal ou emite JSON estruturado sob demanda para alimentar árvores de navegação em GUIs externas (`--listar-remoto`).
* 🚀 **Publicação Reversa e Deploy Seguro com Rollback Automático**:
  * Envia o pacote corrigido e aprovado de volta para o servidor do cliente (`--publicar`).
  * **Backup Remoto Automático**: Cria uma cópia com timestamp (`app.jar.bak_YYYYMMDD_HHMMSS`) antes de substituir o arquivo original.
  * **Validação de Integridade Pós-Deploy**: Valida o hash SHA-256 local contra o hash gerado no servidor remoto.
  * **Rollback Automático Imediato**: Restaura o arquivo original instantaneamente caso seja detectada divergência de integridade.
* 🖥️ **Pronto para Integração com GUIs Externas (Java Desktop, Flutter, C#/.NET)**:
  * **JSON no stdout (`--json -` / `--json-stdout`)**: Roteia o relatório estruturado puramente no `stdout`, enviando mensagens informativas para o `stderr`.
  * **Streaming de Progresso NDJSON (`--eventos-progresso`)**: Emite eventos JSON linha a linha no `stderr` para alimentar barras de progresso no frontend em tempo real.
  * **Diff Sob Demanda em Milissegundos (`--diff-arquivo`)**: Gera o diff descompilado exclusivamente para o arquivo inspecionado no momento pelo usuário na GUI (*Lazy Loading*).
* 🛡️ **Auditoria de Compliance em Arquivo Oculto**:
  * Registra operações de auditoria, diff e deploy em log imutável append-only JSONL (`~/.safepatch/.auditoria.jsonl`) com timestamp UTC, usuário, máquina e hashes.
  * No Windows, define automaticamente o atributo de sistema de arquivo oculto. Consulta rápida via `--listar-auditoria`.
* 💡 **Comparação Direta com Código-Fonte (`.java` vs `.class`) e Fat JARs (`BOOT-INF` / `WEB-INF`)**: Audite alterações feitas na sua IDE diretamente contra o `.jar`/`.war` de produção **sem precisar compilar ou rodar build** (`mvn package`, `gradle build`). O SafePatch pareia automaticamente pacotes Spring Boot/WAR (`BOOT-INF/classes/`, `WEB-INF/classes/`), suprime ruídos do descompilador e gera o diff limpo do que mudou em qualquer direção (`.jar` ↔ `.java`).
* 🔀 **Correlação Exata e Rastreabilidade por Linha no Git (`--com-commits`, `--commits-por-linha`)**: Cruza arquivos modificados, adicionados e **removidos** com o histórico Git (`git blame`, `git log -p --follow` e `-S`), identificando **quem introduziu, modificou ou removeu cada trecho** — inclusive o commit que originalmente introduziu linhas removidas — além de links para o **Commit** e **Merge/Pull Request** (GitLab, GitHub, Bitbucket e Azure DevOps) no HTML, JSON, Markdown, Console e servidor MCP.
* 🚦 **Análise de Risco e Impacto de Patch (ativa por padrão salvo `--sem-risco`; `--falhar-em-risco`)**: Executa análise profunda automaticamente por padrão e classifica mudanças em `CRÍTICO`, `ALTO`, `MÉDIO` e `BAIXO`, detectando **novos `import`s fora de `java.*` como `CRÍTICO`**, **anotações DI/runtime (`ALTO`)**, **classes `.class`/`.java` adicionadas**, **volume de adições úteis**, **breaking changes de contratos Java** (métodos/construtores/campos `public`/`protected` removidos ou alterados, redução de visibilidade, interfaces removidas), **dependências aninhadas** (`BOOT-INF/lib/*.jar`, `WEB-INF/lib/*.jar` com *major/minor/patch bump* e adições) e arquivos sensíveis (migrations SQL, certificados, scripts e alterações de chaves em `.properties`/`.yml`/`*.xml` *key-only* sem expor segredos).
* 🧩 **Servidor MCP Integrado para IDEs e Agentes (`safepatch[mcp]`)**: Expõe ferramentas nativas para Antigravity, Cursor, VS Code e Claude Desktop compararem artefatos com fontes locais, gerarem relatórios e rastrearem commits via `git blame`.
* 🌐 **Interface Web Local Zero-Dependências (`safepatch ui`)**: Workspace interativo no navegador em `127.0.0.1` (100% biblioteca padrão do Python) reunindo comparador com progresso em tempo real, navegador de arquivos Local + SSH, inspetor *lazy* de diffs/risco/Git Blame, trilha de auditoria e publicação SSH com modal de confirmação SHA-256.
* 📁 **Suporte Híbrido a Pacotes, Pastas e Fontes**: Aceita arquivos `.jar`, `.war`, `.zip`, **pastas compiladas** (`target/classes`), **pastas de código-fonte** (`src/main/java`, `.`) ou arquivos `.java` individuais.
* 🔒 **Verificação de Integridade (SHA-256)**: Compara o hash SHA-256 de cada arquivo interno para garantir a detecção exata de modificações lógicas, mesmo quando as datas de modificação ou atributos forem alterados.
* 📊 **Cálculo de Variação (Delta)**: Exibe a diferença de tamanho (em bytes, KB, MB) para cada arquivo modificado (ex: `1.81 KB → 2.39 KB | +602 B`).
* ☕ **Diff Descompilado no Estilo Git (`-d / --diff`)**:
  * Mostra as linhas adicionadas (`+`) e removidas (`-`) em arquivos modificados, novos e deletados.
  * Suporta arquivos de texto puro (XML, JSON, properties, YAML, SQL, código-fonte, etc.).
  * **Descompilação Automática de Bytecode Java (.class) em Lote/Paralelo**: Descompila arquivos `.class` em lotes paralelos via CFR Decompiler integrado (com reaproveitamento seguro em memória por SHA-256 durante a execução), permitindo ler métodos e classes rapidamente sem ter que decifrar instruções de bytecode.
* 🎯 **Filtros Flexíveis por Padrões Glob**:
  * **Inclusão (`-f / --filtro`)**: Concentre a auditoria em classes ou pacotes específicos (ex: `-f "*UserDTO*"`, `-f "com/exemplo/servico/*"`).
  * **Exclusão (`-i / --ignorar`)**: Ignore metadados voláteis como `META-INF/*`, arquivos de documentação (`*.md`) ou logs.
* 📄 **Múltiplos Formatos de Relatório**:
  * **Console (Terminal)**: Colorido via ANSI com modo compacto ou verboso (`--verbose`).
  * **JSON (`--json`)**: Estruturado com metadados e totais, ideal para integrações e APIs.
  * **Markdown (`--markdown / --md`)**: Tabelas e diffs prontas para documentação ou Pull Requests.
  * **HTML Interativo (`--html`)**: Dashboard visual moderno e responsivo com **campo de busca instantânea**, filtros rápidos por categoria (Modificados, Adicionados, Removidos), **coluna lateral de autoria estilo *Git Blame*** (agrupada por blocos, com diferenciação visual de código adicionado/modificado/removido e *popover* interativo com histórico completo e links para Commit/MR), 100% offline (zero CDNs externas).
* 🤖 **Pronto para CI/CD (`--fail-on-conflict`)**: Retorna código de saída `2` se detectar arquivos conflitantes/modificados, permitindo travar esteiras de deploy indesejadas.

---

## 📋 Requisitos

* **Python 3.10+** (suportado de 3.10 a 3.15; compatível com Linux, macOS e Windows).
* Java JRE/JDK 8+ instalado no sistema (para descompilação de arquivos `.class`).

---

## 🛠️ Instalação

### Via PyPI (Recomendado)

```bash
# Instalação padrão (Zero dependências externas, utiliza OpenSSH nativo)
pip install safepatch

# Opcional: com suporte à biblioteca Paramiko para transporte SFTP programático
pip install "safepatch[ssh]"

# Opcional: com suporte ao servidor MCP (Model Context Protocol) para integração com IDEs e agentes
pip install "safepatch[mcp]"
```

### Via Código-Fonte (Desenvolvimento)

```bash
git clone https://github.com/matheusbraga-dev/safepatch.git
cd safepatch
pip install -e .
```

Para validar a integridade da instalação, execute a suíte de testes:

```bash
python -m unittest discover tests
```

---

## 💻 Guia de Uso

### Atalhos por Subcomandos (Recomendado)

```bash
safepatch --version                                  # exibe safepatch 1.9.4
safepatch ui                                         # inicia a Web UI local em 127.0.0.1
safepatch comparar app-v1.jar app-v2.jar -d          # ou: safepatch compare ...
safepatch remoto listar deploy@servidor:/opt/app     # ou: safepatch remote list ...
safepatch remoto navegar deploy@servidor:/opt/app    # ou: safepatch remote browse ...
safepatch publicar dist/app.jar deploy@srv:/app.jar  # ou: safepatch deploy ...
safepatch auditoria --limite 20                      # ou: safepatch audit ...
safepatch mcp --mcp-raiz .                           # inicia servidor MCP sobre stdio
```
*(Todas as flags diretas como `--base`/`--alvo`, `--publicar`, `--listar-remoto` continuam 100% compatíveis.)*

---

### 1. Comparação Básica

Para comparar dois pacotes `.jar`, `.war` ou `.zip`:

```bash
safepatch --base "app-v1.0.jar" --alvo "app-v1.1.jar"
```

**Exemplo de saída no terminal:**
```text
Iniciando varredura dos pacotes...
Lendo pacote base: app-v1.0.jar...
Lendo pacote alvo: app-v1.1.jar...
Analisando diferenças e detectando conflitos...

=== RELATÓRIO DE COMPARAÇÃO DE PACOTES ===
Pacote Base: app-v1.0.jar
Pacote Alvo: app-v1.1.jar
==========================================

Total Adicionados: 0
Total Removidos:   0
Total Modificados: 1
Total Inalterados: 7
------------------------------------------

[~] ARQUIVOS MODIFICADOS (Atenção - Possíveis Conflitos):
    com/example/dto/UserDTO.class (875 B → 1.08 KB | +227 B)
```

---

### 2. Visualizando Diferenças Detalhadas Estilo Git (`--diff / -d`)

Para inspecionar o código exato das alterações (linhas adicionadas `+` e removidas `-`), utilize a flag `-d` ou `--diff`:

```bash
safepatch --base "app-v1.0.jar" --alvo "app-v1.1.jar" --diff
```

**Exemplo de saída com diff Java descompilado e colorido:**
```diff
[~] ARQUIVOS MODIFICADOS (Atenção - Possíveis Conflitos):
    com/example/dto/UserDTO.class (875 B → 1.08 KB | +227 B)
diff --git a/com/example/dto/UserDTO.class b/com/example/dto/UserDTO.class
--- a/com/example/dto/UserDTO.class
+++ b/com/example/dto/UserDTO.class
@@ -40,4 +40,8 @@
     public void setEmail(String string) {
         this.email = string;
     }
+
+    public String getDisplayName() {
+        return this.name + " (" + this.email + ")";
+    }
 }
```

> **Dica:** O diff também é automaticamente incorporado aos relatórios exportados em Markdown e HTML quando a flag `--diff` for utilizada junto com `--md` ou `--html`.
> No PowerShell (Windows), para quebrar linhas em comandos utilize o caractere de acento grave (`` ` ``) em vez da barra invertida (`\`).

---

### 3. Exportando Relatórios (JSON, Markdown e HTML)

Você pode gerar relatórios em um ou mais formatos simultaneamente:

```bash
safepatch --base "app-v1.0.jar" \
          --alvo "app-v1.1.jar" \
          --diff \
          --json relatorio.json \
          --md relatorio.md \
          --html relatorio.html
```

---

### 4. Filtrando Classes ou Pacotes Específicos (`-f / --filtro`)

Para focar a auditoria apenas nas classes ou pacotes relevantes para o seu patch:

```bash
# Audita apenas a classe UserDTO e arquivos do pacote financeiro
safepatch --base "app-v1.0.jar" \
          --alvo "app-v1.1.jar" \
          -f "*UserDTO*" \
          -f "com/empresa/financeiro/*"
```

---

### 5. Comparando Diretórios Locais e Pacotes (`pasta vs jar` ou `pasta vs pasta`)

O SafePatch aceita pastas descompactadas diretamente (como o diretório de saída do Maven `target/classes` ou Gradle `build/classes/java/main`), dispensando a necessidade de empacotar em JAR antes de analisar:

```bash
# Compara a pasta compilada local contra o JAR de produção do cliente
safepatch --base "cliente-producao.jar" \
          --alvo "target/classes" \
          --diff

# Ou compara duas pastas compiladas diretamente
safepatch --base "workspace-v1/target/classes" \
          --alvo "workspace-v2/target/classes"
```

---

### 6. Comparação Direta com Código-Fonte da IDE (`.java` vs `.class` sem Build!)

Você pode comparar o `.jar` de produção do cliente diretamente contra os arquivos `.java` que você está editando na sua IDE, **sem precisar rodar `mvn package` ou `gradle build`**:

```bash
# Compara o JAR do cliente diretamente contra a pasta de fontes da IDE
safepatch --base "cliente-producao.jar" \
          --alvo "src/main/java" \
          --diff

# Ou compare um arquivo Java específico que você acabou de alterar
safepatch --base "cliente-producao.jar" \
          --alvo "src/main/java/com/empresa/dto/UserDTO.java" \
          --diff

# Ou aponte para a raiz do projeto (ignora .git, target, build etc. automaticamente)
safepatch --base "cliente-producao.jar" \
          --alvo "." \
          -f "*Service*" \
          --diff
```

---

### 7. Ignorando Metadados ou Padrões Específicos (`-i / --ignorar`)

Para evitar falsos positivos gerados por manifests de build ou documentação:

```bash
safepatch --base "pacote_v1.jar" \
          --alvo "pacote_v2.jar" \
          -i "META-INF/*" \
          -i "*.properties"
```

---

### 8. Modo Verboso e Controle de Limite de Exibição

Por padrão, a CLI exibe no máximo 10 arquivos por categoria no console para evitar poluição. Para ver todos os arquivos:

```bash
# Exibe todos os arquivos no terminal sem paginação
safepatch --base "base.jar" --alvo "alvo.jar" --verbose

# Ou configure um limite personalizado (ex: 25 itens)
safepatch --base "base.jar" --alvo "alvo.jar" --limite 25
```

---

### 9. Integração Contínua (CI/CD)

Use a flag `--fail-on-conflict` para interromper scripts de automação se houver alterações inesperadas:

```bash
safepatch --base "base.jar" --alvo "alvo.jar" --fail-on-conflict
```

#### Códigos de Saída (Exit Codes):
| Código | Significado |
| :---: | :--- |
| `0` | Sucesso (análise concluída sem conflitos ou riscos bloqueantes). |
| `1` | Erro de execução ou validação em runtime (arquivo não encontrado, pacote inválido, erro SSH ou extra `mcp` ausente). |
| `2` | Conflito/risco bloqueante (`--fail-on-conflict` ou `--falhar-em-risco`) ou erro de sintaxe/argumentos CLI (`argparse`). |

---

### 10. Conexão e Auditoria Remota via SSH / SFTP (Passo 2 do Fluxo Automatizado)

Você pode apontar diretamente para pacotes hospedados no servidor remoto do cliente sem precisar baixá-los manualmente com WinSCP:

```bash
# Sintaxe SCP clássica
safepatch --base "deploy@servidor.empresa.com:/opt/app/app-producao.jar" \
          --alvo "target/classes" \
          --chave-ssh "~/.ssh/id_rsa" \
          --diff

# Ou usando formato de URI SSH (com porta e senha se aplicável)
safepatch --base "ssh://deploy:senha123@servidor.empresa.com:2222/opt/app/app-producao.jar" \
          --alvo "app-novo.jar" \
          --salvar-copia-local "./backups" \
          --diff
```

* `--salvar-copia-local <pasta>`: Preserva uma cópia local inalterada do arquivo original baixado para histórico ou auditoria.
* **Segurança e Caching**: O arquivo remoto é baixado para um diretório temporário isolado e removido automaticamente ao término da execução.

---

### 11. Navegação e Exploração de Diretórios Remotos

Não precisa decorar o caminho exato do arquivo no servidor do cliente. O SafePatch oferece navegação interativa pelo terminal e saída estruturada para interfaces gráficas:

#### A) Navegação Interativa pelo Teclado no Terminal:
```bash
safepatch --navegar-remoto "deploy@servidor.empresa.com:/opt/app"
```
* Use as setas <kbd>↑</kbd> e <kbd>↓</kbd> do teclado para navegar entre pastas e arquivos (ou digite o número).
* Pressione <kbd>Enter</kbd> para entrar em subdiretórios ou selecionar um `.jar`/`.war`.
* Selecione `..` ou pressione <kbd>Backspace</kbd> para subir de pasta.
* Pressione <kbd>q</kbd> ou <kbd>Esc</kbd> para cancelar.

#### B) Listagem Tabular ou JSON:
```bash
# Exibição tabular no terminal
safepatch --listar-remoto "deploy@servidor.empresa.com:/opt/app"

# Emissão em JSON puro (ideal para árvores de arquivos e modais em GUIs externas)
safepatch --listar-remoto "deploy@servidor.empresa.com:/opt/app" --json -
```

---

### 12. Publicação Reversa e Deploy Seguro com Rollback (Passo 6 do Fluxo Automatizado)

Após comparar, auditar e aprovar a alteração, substitua o JAR no servidor remoto com segurança total:

```bash
safepatch --publicar "./dist/app-corrigido.jar" "deploy@servidor.empresa.com:/opt/app/app.jar"
```

#### Protocolo de Segurança em 4 Etapas:
1. **Backup Remoto Pré-Deploy**: Gera uma cópia preservada com timestamp no servidor (ex: `/opt/app/app.jar.bak_20261028_220000`).
2. **Transferência Segura**: Transfere o arquivo aprovado via SCP ou SFTP.
3. **Validação de Integridade Pós-Transferência (SHA-256)**: Compara o hash SHA-256 calculado localmente contra o hash gerado no arquivo do servidor.
4. **Mecanismo de Rollback Automático**: Se os hashes divergirem (corrupção na rede ou falha de escrita), o backup original é restaurado imediatamente no servidor e a operação é abortada com alerta.

Flags de ajuste:
* `--sem-backup`: Desativa a criação da cópia `.bak`.
* `--sem-verificacao`: Desativa a validação SHA-256 pós-transferência.

---

### 13. Integração com GUIs Externas e Streaming em Tempo Real

O SafePatch foi construído para atuar como motor de comparação para qualquer aplicação externa (JavaFX/WebView, Flutter Desktop, C#/.NET, Electron, etc.):

* **JSON Puro no `stdout` (`--json -` ou `--json-stdout`)**:
  ```bash
  safepatch --base "v1.jar" --alvo "v2.jar" --json -
  ```
  Garante que 100% da saída do `stdout` seja JSON parseável pela interface gráfica, redirecionando logs informativos para o `stderr`.

* **Streaming de Progresso NDJSON (`--eventos-progresso`)**:
  ```bash
  safepatch --base "ssh://servidor/app.jar" --alvo "." --eventos-progresso --json -
  ```
  Emite eventos estruturados linha a linha no `stderr` em formato NDJSON:
  ```json
  {"evento": "progresso", "etapa": "download_ssh_progresso", "percentual": 45.0, "mensagem": "Baixando pacote via SSH (45.0%)..."}
  ```

* **Carregamento sob Demanda de Diff (*Lazy Loading* em Milissegundos)**:
  ```bash
  safepatch --base "v1.jar" --alvo "v2.jar" --diff-arquivo "com/empresa/UserDTO.class" --json -
  ```
  Permite que a interface gráfica abra o comparador instantaneamente apenas para o arquivo em que o usuário clicou.

* **Modo Silencioso (`-s / --silencioso`)**:
  Suprime saídas de texto no console, ideal para rotinas automatizadas.

---

### 14. Histórico de Auditoria e Compliance (Passo 7 do Fluxo Automatizado)

Todas as operações de comparação, inspeção sob demanda e deploy são registradas automaticamente em um log append-only imutável no arquivo oculto `~/.safepatch/.auditoria.jsonl`.

Cada entrada registra:
* Data/hora UTC (ISO 8601)
* Usuário logado e nome da máquina (hostname)
* Tipo de operação (`comparacao`, `diff_arquivo`, `deploy`)
* Status de sucesso/falha e detalhes dos artefatos (hashes, totais, caminhos)

Para consultar o histórico recente:
```bash
# Visualização resumida no terminal
safepatch --listar-auditoria

# Ou em JSON para exibir na aba de compliance da GUI
safepatch --listar-auditoria --json -
```

---

### 15. Correlação Exata com Commits Git (`--com-commits`, `--repo-git` e `git blame`)

Além de mostrar o diff entre artefato compilado e código-fonte, o SafePatch consegue consultar o repositório Git local via `git blame --porcelain` para responder **qual commit específico** (ou alteração local ainda não commitada) modificou as linhas divergentes:

```bash
# Comparando JAR contra fonte local (infere o repositório Git automaticamente pela pasta/arquivo alvo)
safepatch comparar "target/app-v1.jar" "src/main/java" \
          --diff \
          --com-commits \
          --limite-commits 3

# Quando o comando roda fora da pasta do projeto, informe --repo-git explicitamente
safepatch comparar "C:/builds/cliente/app.jar" "C:/projetos/meu-app/backend/src/main/java/com/empresa/Controller.java" \
          --diff \
          --com-commits \
          --limite-commits 5 \
          --repo-git "C:/projetos/meu-app" \
          --html relatorio.html

# Modo headless para automação / IDEs (emite commits com origem_diff e linhas_no_diff em JSON)
safepatch comparar "target/app.jar" "src/main/java" --diff --com-commits --json -
```

**Exemplo de saída no terminal:**

```text
[~] ARQUIVOS MODIFICADOS (Atenção - Possíveis Conflitos):
    com/empresa/Controller.class (fonte local: Controller.java) (Bytecode: 12.40 KB ↔ Fonte: 11.20 KB)
      • WORKING [MODIFICOU O DIFF · 5 linha(s)] | 2026-12-20 | Local | Alteração local não commitada (working tree)
      • b5cf612 [MODIFICOU O DIFF · 2 linha(s)] | 2026-12-12 | Matheus | feat(api): novo endpoint /status
      • a19d04e | 2026-12-07 | Matheus | refactor: ajustes estruturais no controller
```

* **`[MODIFICOU O DIFF · N linha(s)]`**: destaca os commits que realmente alteraram as linhas `+` do diff (também marcado como `"origem_diff": true` no JSON e destacado no HTML/Markdown).
* **`WORKING`**: identifica alterações presentes apenas no *working tree* que ainda não foram commitadas.
* **Rastreabilidade por Trecho/Linha e Links de Commit/MR**: nos relatórios **HTML** e **JSON**, `--com-commits` inclui nativamente a correlação por linha (identificando commits de introdução, modificação e remoção — inclusive o commit original de linhas removidas — além de links para Commit e Merge Request/Pull Request detectados via `git remote`, mensagens e merge commits `--ancestry-path`). Para desativar em HTML/JSON use `--sem-commits-por-linha` (`--no-line-commits`), e para ativar também no Markdown e Console use `--commits-por-linha` (`--line-commits`). Use `--url-repo-git` (`--git-repo-url`) para sobrescrever a URL base do repositório.

---

### 16. Servidor MCP para Integração com IDEs e Agentes (`safepatch[mcp]`)

O SafePatch oferece um servidor **MCP (Model Context Protocol)** opcional sobre `stdio` para que agentes de IA na sua IDE (Antigravity, Cursor, VS Code, Claude Desktop) comparem pacotes `.jar`/`.war` diretamente contra o código-fonte em edição, inspecionem diffs descompilados e cruzem alterações com o histórico de commits Git:

```bash
pip install "safepatch[mcp]"
```

**Configuração no cliente MCP (`mcp_config.json` / `.mcp.json`):**

```json
{
  "mcpServers": {
    "safepatch": {
      "command": "safepatch-mcp",
      "args": ["--mcp-raiz", "/caminho/do/seu/workspace"]
    }
  }
}
```
*(Também pode ser iniciado via `python -m safepatch --mcp --mcp-raiz /caminho/do/seu/workspace`.)*

**Ferramentas (Tools) disponíveis:**
* `comparar_pacotes`: Compara dois pacotes, diretórios compilados ou código-fonte `.java` retornando totais, listas resumidas (`limite` padrão: `50`) e o resumo de `risco` (incluindo `dependencias` e achados por arquivo), com suporte opcional a `incluir_commits`, `limite_commits`, `caminho_repo_git`, `desativar_commits_por_linha`, `url_repo_git`, `analisar_risco` e `desativar_risco`.
* `obter_diff_arquivo`: Gera o diff unificado (inclusive Java descompilado via CFR) de uma classe/arquivo específico e, com `incluir_commits=true`, retorna os `commits` enriquecidos (com `url_commit`, `mr_id`, `mr_titulo` e `url_mr`) e a `rastreabilidade` linha a linha por padrão (`incluir_rastreabilidade_linhas=true`, com suporte opcional a `desativar_auditoria`, `limite_commits`, `caminho_repo_git` e `url_repo_git`).
* `gerar_relatorio`: Exporta o relatório completo em `html`, `json` ou `markdown` dentro do diretório permitido, aceitando `incluir_diff`, `filtros`, `ignorar`, `desativar_auditoria`, `incluir_commits`, `limite_commits`, `caminho_repo_git`, `commits_por_linha`, `desativar_commits_por_linha`, `url_repo_git`, `analisar_risco` e `desativar_risco`, retornando também `risco_geral` e `totais_risco`.
* `consultar_auditoria`: Lê os registros recentes de `~/.safepatch/.auditoria.jsonl` (ou `caminho_auditoria`, respeitando `--mcp-raiz`).
* `rastrear_commits`: Rastreia os commits Git associados às classes ou arquivos alterados; ao informar `caminho_base` + `caminho_alvo` ou `diffs_por_arquivo`, executa atribuição exata via `git blame`, suportando também `limite_commits`, `incluir_rastreabilidade_linhas=true` (retorna `rastreabilidade_por_arquivo` com origem de linhas adicionadas, modificadas e removidas) e `url_repo_git`.

> **Segurança**: Na v1, as ferramentas MCP operam exclusivamente em arquivos locais (destinos SSH são bloqueados) e respeitam o confinamento opcional de `--mcp-raiz` / `SAFEPATCH_MCP_ROOT`.

---

### 17. Interface Web Local Interativa (`safepatch ui`)

Para trabalhar visualmente sem alternar entre vários comandos no terminal e relatórios HTML avulsos, inicie o servidor Web local integrado (zero dependências externas):

```bash
# Inicia o servidor em 127.0.0.1 (porta livre automática) e abre no navegador
safepatch ui

# Ou especificando porta fixa e já pré-carregando Base e Alvo
safepatch ui --porta 8765 --base prod.jar --alvo src/main/java

# Sem abrir navegador automaticamente (útil em containers / WSL) ou confinando ao diretório atual
safepatch ui --sem-navegador --ui-raiz .

# Apontando um arquivo de auditoria personalizado
safepatch ui --arquivo-auditoria ./auditoria-local.jsonl
```

**Recursos disponíveis na Web UI:**
* **Comparador, Git e Risco em Tempo Real**: acompanha progresso via streaming, traz controles visíveis na área principal para `--com-commits`, navegador local de pasta **Procurar Pasta** para `--repo-git` (restrito ao disco local e diretórios) e *toggle* unificado de Análise de Risco; exibe Painel Executivo de Risco, dependências aninhadas, commits/MRs e inspetor *lazy* em paridade com o `ExportadorHTML` (grid `.diff-blame-grid` de 4 colunas com numeração Base/Alvo, agrupamento `.blame-cont`, legenda `+`/`~`/`-`, popover enriquecido e temas escuro/claro), com botões para download em **HTML**, **JSON** e **Markdown**.
* **Navegador Visual Local + SSH**: navegue pastas do disco local ou servidores SSH visualmente para selecionar pacotes e diretórios sem digitar caminhos longos.
* **Publicação Segura (`--publicar`)**: etapa prévia de revisão (*preview* com SHA-256 local e risco da sessão) antes do envio via SSH com backup `.bak` e verificação pós-deploy.
* **Auditoria**: tabela filtrável do histórico `~/.safepatch/.auditoria.jsonl`.

> **Segurança Local**: o servidor vincula-se exclusivamente a `127.0.0.1`, exige token efêmero de sessão (`X-SafePatch-Token`), bloqueia requisições *cross-origin* (`Host`/`Origin`/CSP estrita) e nunca grava senhas SSH no navegador ou em logs.

---

## 📖 Referência de Parâmetros da CLI

| Parâmetro em Português | Alias em Inglês | Tipo | Descrição |
| :--- | :--- | :---: | :--- |
| `--base` | - | `string` | Caminho base local ou remoto (`.jar`, `.war`, `.zip`, pasta, `.java` ou `ssh://...`). |
| `--alvo` | - | `string` | Caminho alvo local ou remoto (`.jar`, `.war`, `.zip`, pasta, `.java` ou `ssh://...`). |
| `-f`, `--filtro` | - | `string` | Padrão glob de arquivos ou classes a incluir na análise (ex: `'*UserDTO*'`). Pode ser repetido. |
| `-i`, `--ignorar` | - | `string` | Padrão glob de arquivos a ignorar (ex: `'META-INF/*'`). Pode ser repetido. |
| `-d`, `--diff` | - | `flag` | Exibe a diferença detalhada do conteúdo estilo Git em código Java legível. |
| `--diff-arquivo` | `--diff-file` | `string` | Gera o diff sob demanda exclusivamente para o arquivo especificado (ideal para GUIs). |
| `-s`, `--silencioso` | `-q`, `--quiet` | `flag` | Suprime mensagens informativas no console. |
| `--eventos-progresso` | `--progress-events` | `flag` | Emite eventos de progresso em tempo real em NDJSON no `stderr`. |
| `-v`, `--verbose` | - | `flag` | Exibe a lista completa de arquivos no terminal sem limites. |
| `--limite` | - | `int` | Quantidade máxima de itens exibidos (padrão: `10` no comparador; `50` em `safepatch auditoria`). |
| `--no-color` | - | `flag` | Desativa a coloração ANSI na saída do console e no `--help` (também respeita a variável `NO_COLOR`). |
| `--json` | - | `string` | Salva o relatório estruturado em arquivo JSON (ou use `-` para stdout). |
| `--json-stdout` | - | `flag` | Exporta o relatório estruturado em JSON diretamente no stdout. |
| `--md`, `--markdown` | - | `string` | Caminho do arquivo para salvar o relatório em formato Markdown. |
| `--html` | - | `string` | Caminho do arquivo para salvar o dashboard interativo em HTML. |
| `--fail-on-conflict` | - | `flag` | Encerra com código de saída `2` caso haja arquivos modificados. |
| `--com-commits` | `--with-commits` | `flag` | Correlaciona arquivos alterados com o histórico Git e identifica via `git blame` o commit exato de cada trecho do diff. |
| `--limite-commits` | `--commits-limit` | `int` | Quantidade máxima de commits por arquivo com `--com-commits` (padrão: `5`). |
| `--repo-git` | `--git-repo` | `string` | Caminho do repositório Git local (quando diferente de `--alvo`/diretório atual). |
| `--commits-por-linha` | `--line-commits` | `flag` | Ativa rastreabilidade linha a linha também em Markdown e Console (implica `--com-commits`). |
| `--sem-commits-por-linha` | `--no-line-commits` | `flag` | Desativa rastreabilidade por linha inclusive nos relatórios HTML e JSON. |
| `--url-repo-git` | `--git-repo-url` | `string` | URL web base do repositório Git para montar links de commits e MRs (sobrescreve `origin`). |
| `--analisar-risco` | `--analyze-risk` | `flag` | Mantida por compatibilidade (análise profunda de risco já ativa por padrão; use `--sem-risco` para desativar). |
| `--sem-risco` | `--no-risk` | `flag` | Desativa completamente a análise de risco e impacto. |
| `--falhar-em-risco` | `--fail-on-risk` | `string` | Encerra com código `2` se o risco geral atingir o nível (`baixo`, `medio`, `alto`, `critico`). |
| `--chave-ssh` | `--ssh-key` | `string` | Caminho para a chave privada SSH (`~/.ssh/id_rsa`, `.pem`). |
| `--porta-ssh` | `--ssh-port` | `int` | Porta do servidor SSH remoto (padrão: `22`). |
| `--senha-ssh` | `--ssh-password` | `string` | Senha para autenticação no servidor SSH (prefira a variável de ambiente `SAFEPATCH_SSH_PASSWORD`). |
| `--ssh-estrito` | `--strict-ssh` | `flag` | Exige chave do host já presente em `known_hosts` (`StrictHostKeyChecking=yes`). |
| `--salvar-copia-local` | `--dir-backup` | `string` | Salva uma cópia de backup do arquivo remoto baixado na máquina local. |
| `--listar-remoto` | `--list-remote` | `string` | Lista arquivos e pastas no servidor remoto (tabular ou JSON). |
| `--navegar-remoto` | `--browse-remote` | `string` | Abre navegador interativo pelo teclado no terminal. |
| `--publicar` | `--deploy` | `nargs=2` | Publica o pacote aprovado no servidor remoto (`local` `remoto`). |
| `--sem-backup` | `--no-backup` | `flag` | Desativa a criação de backup remoto `.bak` antes do deploy. |
| `--sem-verificacao` | `--no-verify` | `flag` | Desativa a verificação pós-deploy por SHA-256. |
| `--listar-auditoria` | `--list-audit` | `flag` | Exibe os registros recentes gravados no log de auditoria. |
| `--arquivo-auditoria`| `--audit-file` | `string` | Caminho personalizado para o arquivo de log de auditoria. |
| `--sem-auditoria` | `--no-audit` | `flag` | Desativa temporariamente a gravação no log de auditoria. |
| `--mcp` | - | `flag` | Inicia o servidor MCP sobre `stdio` (requer `pip install "safepatch[mcp]"`). |
| `--mcp-raiz` | `--mcp-root` | `string` | Diretório raiz permitido para leitura e geração de relatórios no modo MCP. |
| `--ui` | - | `flag` | Inicia a interface Web local em `127.0.0.1` (também disponível via `safepatch ui`). |
| `--porta` | `--port` | `int` | Porta HTTP local em `127.0.0.1` para a Web UI (padrão: porta livre automática). |
| `--sem-navegador` | `--no-browser` | `flag` | Não abre o navegador automaticamente ao iniciar a Web UI. |
| `--ui-raiz` | `--ui-root` | `string` | Diretório raiz permitido para navegação e leitura local na Web UI. |
| `-V`, `--version` | - | `flag` | Exibe a versão instalada do SafePatch e encerra. |
| `-h`, `--help` | - | `flag` | Exibe a mensagem de ajuda com todos os comandos disponíveis. |

---

## 📁 Estrutura do Projeto (Clean Architecture)

```text
cli/
├── pyproject.toml                     # Metadados e configuração de build (setuptools, v1.9.4)
├── README.md                          # Documentação da ferramenta
├── CHANGELOG.md                       # Histórico de lançamentos e versões
├── LICENSE                            # Termos da licença de código aberto MIT
├── main.py                            # Ponto de entrada raiz
├── docs/                              # Site oficial e docs online (https://safepatch.matheusbraga.dev/)
│
├── src/
│   └── safepatch/                     # Pacote principal
│       ├── __init__.py                # Exportação da API do pacote
│       ├── __main__.py                # Ponto de entrada (python -m safepatch)
│       │
│       ├── config/                    # Configurações centrais
│       │   ├── __init__.py
│       │   └── configuracoes.py       # Buffers de streaming, timeouts e limites
│       │
│       ├── domain/                    # Núcleo de domínio (regras puras, zero I/O)
│       │   ├── __init__.py
│       │   ├── modelos.py             # ArquivoInfo, ArquivoModificadoInfo, RelatorioComparacao
│       │   ├── protocolos.py          # Interfaces: ProtocoloAuditoria, ProtocoloTransporteSSH, etc.
│       │   └── excecoes.py            # Hierarquia de exceções de domínio
│       │
│       ├── application/               # Casos de uso e DTOs
│       │   ├── __init__.py
│       │   ├── dtos.py                # ParametrosComparacao
│       │   └── casos_de_uso.py        # CompararPacotesCasoDeUso (orquestrador de auditoria)
│       │
│       ├── infrastructure/            # Implementações concretas de I/O
│       │   ├── __init__.py
│       │   ├── auditoria/             # Auditoria oculta e compliance (gravador_auditoria.py)
│       │   ├── remoto/                # Conectividade SSH/SFTP, navegação e deploy seguro
│       │   │   ├── uri_ssh.py         # Parser e identificador de URIs SSH
│       │   │   ├── transporte.py      # ProtocoloTransporteSSH e ItemRemotoInfo
│       │   │   ├── transporte_nativo.py # Transporte OpenSSH nativo (zero dependências)
│       │   │   ├── transporte_paramiko.py # Transporte SFTP de alta performance (Paramiko)
│       │   │   └── resolvedor_ssh.py  # Orquestrador de downloads, exploração e rollback
│       │   ├── sistema_arquivos/      # Escrita atômica e proteção contra traversal/Zip Bomb (escritor_atomico.py, seguranca_caminhos.py)
│       │   ├── leitores/              # Leitores streaming (zip, diretorio, fonte Java, universal)
│       │   ├── comparacao/            # Comparação por conjuntos e filtros glob
│       │   ├── descompilador/         # Descompilador CFR com subprocess seguro e timeout
│       │   ├── diff/                  # Motor de unified diff Git (motor_diff.py)
│       │   ├── git/                   # Rastreabilidade Git por arquivo e por linha (rastreador_git.py)
│       │   ├── risco/                 # Análise de risco, contratos Java, deps e configs (analisador_risco.py, analisador_assinaturas_java.py, analisador_configs_e_deps.py)
│       │   └── exportadores/          # Exportadores isolados (json, markdown, html)
│       │
│       ├── presentation/              # Camada de apresentação e CLI
│       │   ├── __init__.py
│       │   ├── cli.py                 # Parser argparse, streaming NDJSON e códigos de saída
│       │   ├── console.py             # Renderizador de terminal com cores ANSI
│       │   ├── mcp_server.py          # Servidor MCP (stdio) opcional para IDEs e agentes
│       │   ├── navegador_cli.py       # File explorer interativo por teclado e tabela remota
│       │   └── ui/                    # Interface Web local 127.0.0.1 (servidor, sessões e SPA offline)
│       │
│       ├── shared/                    # Utilitários compartilhados
│       │   ├── __init__.py
│       │   ├── formatacao.py          # Formatação de bytes, deltas e diff colorido
│       │   ├── normalizador_java.py   # Normalização e extração semântica de código Java
│       │   └── sanitizacao.py         # Sanitização e escape HTML contra XSS
│       │
│       └── bin/                       # Binários embutidos
│           └── cfr.jar                # Descompilador CFR
│
└── tests/                             # Suíte de testes automatizados (237 testes)
    ├── __init__.py
    ├── helpers.py                     # Fixtures e geradores temporários
    ├── unit/                          # Testes unitários (auditoria, remoto, navegador, etc.)
    ├── integration/                   # Testes de integração (Use Cases)
    └── cli/                           # Testes funcionais da interface de linha de comando
```

---

## 🧪 Executando os Testes

Para rodar todos os testes automatizados:

```bash
python -m unittest discover tests
```

Para rodar em modo detalhado (verbose):

```bash
python -m unittest discover tests -v
```

---

## 📄 Licença

Este projeto é disponibilizado sob a licença [MIT](LICENSE). Consulte o arquivo [LICENSE](LICENSE) para mais detalhes.
