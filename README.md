<p align="center">
  <img src="assets/banner.jpeg" alt="PHISHGUARD CLI — Offline Heuristic Email Triage Tool" width="100%" />
</p>

# PhishGuard CLI (v0.3.0)

Ferramenta de linha de comando em Go para **triagem heurística offline** de arquivos `.eml`.

Apoia analistas de suporte, TI e segurança (SOC/Blue Team) na priorização inicial de e-mails suspeitos no terminal, sem acessar a rede e sem executar nada que venha na mensagem.

> **O que não é:** não é prova definitiva de phishing ou legitimidade, não acessa links, não resolve DNS, não verifica assinaturas criptográficas online e não substitui análise humana de SOC ou sandbox.

## Como compilar

Requer Go 1.27.5+ instalado (sem dependências externas):

```bash
go build -o phishguard-cli ./cmd/phishguard-cli
```

## Como usar

```bash
./phishguard-cli analisar testdata/legitimo.eml
./phishguard-cli analisar testdata/phishing_url.eml
./phishguard-cli analisar testdata/anexo_perigoso.eml
./phishguard-cli analisar testdata/
./phishguard-cli analisar --authserv-id mx.empresa.com.br testdata/phishing_url.eml
./phishguard-cli analisar --json testdata/legitimo_anexo.eml
./phishguard-cli analisar --json testdata/
./phishguard-cli analisar --saida relatorio_phishing.md testdata/phishing_url.eml
./phishguard-cli analisar --saida relatorio_pasta.md testdata/
./phishguard-cli analisar --sem-cor testdata/legitimo.eml
./phishguard-cli --help
```

- `--authserv-id HOST`: prioriza apenas headers `Authentication-Results` emitidos pelo servidor receptor confiável informado (comparação case-insensitive e sem ponto final), ignorando headers externos no veredito principal e sinalizando divergências.
- `--sem-cor`: aceita por compatibilidade, sem efeito porque a saída do terminal já não usa cores ANSI.

## Histórico de versões

- **`v0.3.0` — Inspeção de múltiplos `Authentication-Results` e `--authserv-id`:**
  - Parser compatível com comentários `(...)` e aspas segundo a estrutura da RFC 8601 (evita falsos matches em campos como `arc=pass (i=1 spf=fail ...)` e normaliza headers dobrados em múltiplas linhas).
  - Análise de **todos** os headers `Authentication-Results` do `.eml`, extraindo `authserv-id`, `spf`, `dkim` e `dmarc`, com exibição detalhada no terminal, Markdown e JSON (`total_headers`, `headers_analisados`, `authserv_id` e `contradicoes`).
  - Nova regra `auth_resultados_contraditorios` (peso `15`) para conflitos `pass` vs `fail`/`softfail` entre headers diferentes (sem gerar falso positivo em headers divididos por mecanismo ou múltiplas assinaturas `dkim=` no mesmo header).
  - Nova flag `--authserv-id` para fixar o servidor receptor confiável, com as regras `authserv_nao_encontrado` (peso `10`) e `auth_header_nao_confiavel` (peso `5`).
  - Testes de regressão adicionados em `internal/analise/auth_regressao_test.go` e `cmd/phishguard-cli/main_test.go`.
- **`v0.2.2` — Domínio organizacional e recalibração de `Return-Path`:**
  - Extraídas as funções compartilhadas `tamanhoSufixoPublico` e `dominioOrganizacional` em `internal/analise/urls.go` e reutilizadas em `remetente.go`.
  - Comparação de `Reply-To` e `Return-Path` por `MesmoDominioOrganizacional` para evitar falsos positivos em subdomínios irmãos (ex.: `mail.empresa.com.br` vs `mta.empresa.com.br`).
  - Peso de `return_path_diferente` recalibrado de `15` para `8` (mantendo `reply_to_diferente` em `25`).
  - Testes de regressão adicionados em `internal/analise/remetente_regressao_test.go`.
- **`v0.2.1` — Extração de URLs soltas em HTML e sufixos públicos `.br`:**
  - Correção na extração de URLs soltas em corpos HTML (`quoted-printable`, fora de tags `<a>`).
  - Tratamento de sufixos públicos brasileiros compostos (ex.: `.<uf>.gov.br` e `.com.br`) na contagem de subdomínios para evitar falsos positivos.
  - Testes de regressão adicionados em `internal/analise/urls_regressao_test.go`.
- **`v0.2` — Lançamento inicial:**
  - CLI offline em Go sem dependências externas para triagem de `.eml` único ou em pasta (`MaxArquivosPasta = 200`).
  - Leitura de `SPF`/`DKIM`/`DMARC` declarados no header, alinhamento de remetente, lookalike/punycode/TLD suspeito, extração e *defang* de URLs, inspeção de anexos em memória (SHA-256 e *magic bytes*), detecção de urgência, score ponderado com mapeamento MITRE ATT&CK (`T1566`, `T1566.001`, `T1566.002`) e saídas em terminal, Markdown (`--saida`, `0600`) e JSON (`--json`).
  - Documentação pós-publicação atualizada com banner do repositório (`assets/banner.jpeg`).

## Score e classificações

Cada achado deduplicado soma um peso. O score final tem teto de **100** (quando a soma bruta ultrapassa 100, ambos os valores são exibidos). Achados são ordenados do maior peso para o menor, com mapeamento MITRE ATT&CK (`T1566`, `T1566.001`, `T1566.002`) apenas onde faz sentido.

| Score final | Classificação |
|---|---|
| 0 – 19 | sem sinais relevantes |
| 20 – 49 | suspeito |
| 50 – 79 | provável phishing |
| 80 – 100 | phishing muito provável |

## Principais sinais detectados

- **Autenticação declarada no header (`Authentication-Results`):** lê todos os headers `Authentication-Results`, extrai `authserv-id`, `SPF`, `DKIM` e `DMARC` ignorando comentários `(...)`, aponta contradições entre headers (`auth_resultados_contraditorios`) e permite filtrar por `--authserv-id` confiável. Valores sempre marcados como declarados e **não verificados offline**.
- **Cabeçalhos de remetente:** `Reply-To` e `Return-Path` comparados ao `From` por **domínio organizacional** (respeitando sufixos compostos `.br`/`.uk` e ignorando subdomínios irmãos), com peso menor para `return_path_diferente` (`8`).
- **Imitação de marca:** marca conhecida no nome exibido com domínio não oficial, domínio *lookalike* / homoglifos e TLD comumente abusado.
- **URLs desarmadas (`hxxps://dominio[.]com`):** texto exibido diferente do destino real, *lookalike*, encurtador, IP literal, punycode (`xn--`), `@` na URL, porta incomum, excesso de subdomínios (descontando sufixos compostos) e URLs soltas em HTML. URLs no texto exibido também são desarmadas em terminal, Markdown e JSON.
- **Anexos (lidos em memória):** nome sanitizado, `Content-Type`, tamanho, assinatura básica (*magic bytes*) e SHA-256. Detecta extensão perigosa, dupla extensão (`boleto.pdf.exe`), compactado com nome de isca e divergência entre `Content-Type`/extensão e assinatura real dos bytes.
- **Sinais de urgência no texto:** termos de engenharia social no assunto, texto plano e HTML tratado apenas como texto. Sozinhos não provam phishing.

## Segurança e privacidade

- **100% offline:** sem `net/http`, sem `os/exec`, sem resolução DNS, sem download ou acesso a URLs.
- **Anexos nunca são extraídos, executados ou salvos em disco.**
- **Limites:** 25 MB por `.eml`, 10 MB por parte MIME/anexo (`MaxTamanhoParte`), 20 anexos (`MaxAnexos`), profundidade MIME 5 (`MaxProfundidadeMIME`), 100 URLs únicas (`MaxURLs`) e 200 arquivos `.eml` por pasta (`MaxArquivosPasta`), com avisos de truncamento.
- **Escape e desarmamento:** sequências ANSI, CR/LF, caracteres de controle e sintaxe Markdown são escapados em todos os campos vindos do e-mail.
- **Gravação segura (`--saida`):** recusa sobrescrever arquivo existente, não segue links simbólicos e cria o arquivo com permissão `0600`.

## Limitações honestas

- `Authentication-Results` pode ser forjado pelo remetente quando analisado fora do servidor de destino — especialmente sem `--authserv-id` configurado ou sem correlação com a cadeia `Received:`.
- Triagem heurística pode gerar falsos positivos e falsos negativos.
- As listas em `internal/regras/` são estáticas e editáveis.
- Não substitui análise de SOC, reputação de threat intelligence ou sandbox.

## Como rodar os testes

Todos os `.eml` em `testdata/` são sintéticos (sem dados pessoais reais).

```bash
gofmt -w ./cmd ./internal
go vet ./...
go test -v ./...
go test -race ./...
```

## Estrutura do projeto

```text
.
├── cmd/phishguard-cli/  # CLI, flags (--json, --saida, --authserv-id, --sem-cor, --help) e pasta
├── internal/
│   ├── analise/          # Remetente, múltiplos Authentication-Results, URLs, anexos, urgência, score/MITRE
│   ├── email/            # Parser de cabeçalhos e leitura segura em memória
│   ├── regras/           # Listas editáveis de marcas, TLDs, extensões e termos
│   └── relatorio/        # Escape e formatação Terminal, Markdown e JSON
├── testdata/             # Arquivos .eml sintéticos
├── go.mod
├── .gitignore
├── LICENSE
└── README.md
```

## Licença

MIT — consulte `LICENSE` (Copyright (c) 2026 Daniel Santos Widal).
