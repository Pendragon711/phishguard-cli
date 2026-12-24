# PhishGuard CLI (v0.2)

Ferramenta de linha de comando em Go para **triagem heurística offline** de arquivos `.eml`.

Apoia analistas de suporte, TI e segurança (SOC/Blue Team) na priorização inicial de e-mails suspeitos no terminal, sem acessar a rede e sem executar nada que venha na mensagem.

> **O que não é:** não é prova definitiva de phishing ou legitimidade, não acessa links, não resolve DNS, não verifica assinaturas criptográficas online e não substitui análise humana de SOC ou sandbox.

## Como compilar

Requer Go instalado (sem dependências externas):

```bash
go build -o phishguard-cli ./cmd/phishguard-cli
```

Ao publicar no GitHub, atualize `module github.com/Pendragon711/phishguard-cli` em `go.mod` para o caminho real do seu repositório e ajuste os imports internos correspondentes.

## Como usar

```bash
./phishguard-cli analisar testdata/legitimo.eml
./phishguard-cli analisar testdata/phishing_url.eml
./phishguard-cli analisar testdata/anexo_perigoso.eml
./phishguard-cli analisar testdata/
./phishguard-cli analisar --json testdata/legitimo_anexo.eml
./phishguard-cli analisar --json testdata/
./phishguard-cli analisar --saida relatorio_phishing.md testdata/phishing_url.eml
./phishguard-cli analisar --saida relatorio_pasta.md testdata/
./phishguard-cli analisar --sem-cor testdata/legitimo.eml
./phishguard-cli --help
```

A flag `--sem-cor` é aceita por compatibilidade, mas não tem efeito porque a saída do terminal já não usa cores ANSI.

## Score e classificações

Cada achado deduplicado soma um peso. O score final tem teto de **100** (quando a soma bruta ultrapassa 100, ambos os valores são exibidos). Achados são ordenados do maior peso para o menor, com mapeamento MITRE ATT&CK (`T1566`, `T1566.001`, `T1566.002`) apenas onde faz sentido.

| Score final | Classificação |
|---|---|
| 0 – 19 | sem sinais relevantes |
| 20 – 49 | suspeito |
| 50 – 79 | provável phishing |
| 80 – 100 | phishing muito provável |

## Principais sinais detectados

- **Autenticação declarada no header:** SPF, DKIM e DMARC lidos como valores declarados e **não verificados offline**, sempre com aviso explícito.
- **Cabeçalhos de remetente:** `Reply-To` e `Return-Path` em domínio diferente do `From` (ignorando subdomínios legítimos).
- **Imitação de marca:** marca conhecida no nome exibido com domínio não oficial, domínio *lookalike* / homoglifos e TLD comumente abusado.
- **URLs desarmadas (`hxxps://dominio[.]com`):** texto exibido diferente do destino real, *lookalike*, encurtador, IP literal, punycode (`xn--`), `@` na URL, porta incomum e excesso de subdomínios. URLs no texto exibido também são desarmadas em terminal, Markdown e JSON.
- **Anexos (lidos em memória):** nome sanitizado, `Content-Type`, tamanho, assinatura básica (*magic bytes*) e SHA-256. Detecta extensão perigosa, dupla extensão (`boleto.pdf.exe`), compactado com nome de isca e divergência entre `Content-Type`/extensão e assinatura real dos bytes.
- **Sinais de urgência no texto:** termos de engenharia social no assunto, texto plano e HTML tratado apenas como texto. Sozinhos não provam phishing.

## Segurança e privacidade

- **100% offline:** sem `net/http`, sem `os/exec`, sem resolução DNS, sem download ou acesso a URLs.
- **Anexos nunca são extraídos, executados ou salvos em disco.**
- **Limites:** 25 MB por `.eml`, 10 MB por parte MIME/anexo (`MaxTamanhoParte`), 20 anexos (`MaxAnexos`), profundidade MIME 5 (`MaxProfundidadeMIME`), 100 URLs únicas (`MaxURLs`) e 200 arquivos `.eml` por pasta (`MaxArquivosPasta`), com avisos de truncamento.
- **Escape e desarmamento:** sequências ANSI, CR/LF, caracteres de controle e sintaxe Markdown são escapados em todos os campos vindos do e-mail.
- **Gravação segura (`--saida`):** recusa sobrescrever arquivo existente, não segue links simbólicos e cria o arquivo com permissão `0600`.

## Limitações honestas

- `Authentication-Results` pode ser forjado pelo remetente quando analisado fora do servidor de destino.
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
├── cmd/phishguard-cli/          # CLI, flags (--json, --saida, --sem-cor, --help) e pasta
├── internal/
│   ├── analise/          # Remetente, URLs, anexos, urgência, score/MITRE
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
