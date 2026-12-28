package relatorio

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Pendragon711/phishguard-cli/internal/analise"
	"github.com/Pendragon711/phishguard-cli/internal/email"
)

// HeadersPrincipais agrupa apenas os cabeçalhos analisados do e-mail.
type HeadersPrincipais struct {
	Assunto    string `json:"assunto"`
	Data       string `json:"data"`
	MessageID  string `json:"message_id"`
	From       string `json:"from"`
	ReplyTo    string `json:"reply_to"`
	ReturnPath string `json:"return_path"`
	To         string `json:"to"`
}

// RelatorioEML é o modelo único usado para saída em terminal, Markdown e JSON.
type RelatorioEML struct {
	Arquivo         string               `json:"arquivo"`
	TamanhoBytes    int64                `json:"tamanho_bytes"`
	Headers         HeadersPrincipais    `json:"headers"`
	Autenticacao    analise.Autenticacao `json:"autenticacao"`
	URLs            []analise.URLInfo    `json:"urls"`
	URLsTruncadas   bool                 `json:"urls_truncadas,omitempty"`
	Anexos          []email.Anexo        `json:"anexos"`
	AnexosTruncados bool                 `json:"anexos_truncados,omitempty"`
	PartesTruncadas bool                 `json:"partes_truncadas,omitempty"`
	TermosUrgencia  []string             `json:"termos_urgencia"`
	SomaBruta       int                  `json:"soma_bruta"`
	ScoreFinal      int                  `json:"score_final"`
	Classificacao   string               `json:"classificacao"`
	AvisoHeuristica string               `json:"aviso_heuristica"`
	Achados         []analise.Achado     `json:"achados"`
}

// ErroArquivo registra falha ao processar um arquivo específico em análise de pasta.
type ErroArquivo struct {
	Arquivo string `json:"arquivo"`
	Erro    string `json:"erro"`
}

// RelatorioPasta consolida a análise em lote de uma pasta com vários .eml.
type RelatorioPasta struct {
	Pasta                    string         `json:"pasta"`
	TotalAnalisados          int            `json:"total_analisados"`
	TotalErros               int            `json:"total_erros"`
	Truncado                 bool           `json:"truncado,omitempty"`
	LimiteArquivos           int            `json:"limite_arquivos"`
	MaiorScore               int            `json:"maior_score"`
	ContagemPorClassificacao map[string]int `json:"contagem_por_classificacao"`
	Resultados               []RelatorioEML `json:"resultados"`
	Erros                    []ErroArquivo  `json:"erros"`
}

// ConstruirRelatorioEML monta o relatório completo a partir dos dados já analisados.
func ConstruirRelatorioEML(
	msg *email.EmailParsed,
	auth analise.Autenticacao,
	urls []analise.URLInfo,
	urlsTruncadas bool,
	conteudo *email.ConteudoEML,
	termosUrgencia []string,
	score analise.ResultadoScore,
) RelatorioEML {
	if urls == nil {
		urls = []analise.URLInfo{}
	}
	anexos := conteudo.Anexos
	if anexos == nil {
		anexos = []email.Anexo{}
	}
	if termosUrgencia == nil {
		termosUrgencia = []string{}
	}
	achados := score.Achados
	if achados == nil {
		achados = []analise.Achado{}
	}

	return RelatorioEML{
		Arquivo:      msg.Arquivo,
		TamanhoBytes: msg.TamanhoBytes,
		Headers: HeadersPrincipais{
			Assunto:    valorOuNaoInformado(msg.Subject),
			Data:       valorOuNaoInformado(msg.Date),
			MessageID:  valorOuNaoInformado(msg.MessageID),
			From:       formatarUnicoEndereco(msg.From),
			ReplyTo:    formatarListaEnderecos(msg.ReplyTo),
			ReturnPath: valorOuNaoInformado(msg.ReturnPath),
			To:         formatarListaEnderecos(msg.To),
		},
		Autenticacao:    auth,
		URLs:            urls,
		URLsTruncadas:   urlsTruncadas,
		Anexos:          anexos,
		AnexosTruncados: conteudo.AnexosTruncados,
		PartesTruncadas: conteudo.PartesTruncadas,
		TermosUrgencia:  termosUrgencia,
		SomaBruta:       score.SomaBruta,
		ScoreFinal:      score.ScoreFinal,
		Classificacao:   score.Classificacao,
		AvisoHeuristica: score.AvisoHeuristica,
		Achados:         achados,
	}
}

func valorOuNaoInformado(s string) string {
	if strings.TrimSpace(s) == "" {
		return "não informado"
	}
	return s
}

func formatarUnicoEndereco(e email.Endereco) string {
	if strings.TrimSpace(e.Email) == "" && strings.TrimSpace(e.Nome) == "" {
		return "não informado"
	}
	if strings.TrimSpace(e.Nome) != "" {
		return fmt.Sprintf("%s <%s>", e.Nome, e.Email)
	}
	return e.Email
}

func formatarListaEnderecos(lista []email.Endereco) string {
	if len(lista) == 0 {
		return "não informado"
	}
	partes := make([]string, 0, len(lista))
	for _, e := range lista {
		partes = append(partes, formatarUnicoEndereco(e))
	}
	return strings.Join(partes, ", ")
}

// FormatarJSON serializa qualquer relatório com escape seguro da biblioteca padrão.
func FormatarJSON(v any) (string, error) {
	dados, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return "", err
	}
	return string(dados) + "\n", nil
}

// FormatarTerminal gera saída em PT-BR segura para terminal (sem ANSI/controle).
func FormatarTerminal(r RelatorioEML) string {
	var b strings.Builder
	b.WriteString("=== PHISHGUARD CLI (v0.3.0) ===\n")
	fmt.Fprintf(&b, "Arquivo:      %s (%d bytes)\n", EscaparTerminal(r.Arquivo), r.TamanhoBytes)
	fmt.Fprintf(&b, "Assunto:      %s\n", EscaparTerminal(r.Headers.Assunto))
	fmt.Fprintf(&b, "Data:         %s\n", EscaparTerminal(r.Headers.Data))
	fmt.Fprintf(&b, "Message-ID:   %s\n", EscaparTerminal(r.Headers.MessageID))
	fmt.Fprintf(&b, "From:         %s\n", EscaparTerminal(r.Headers.From))
	fmt.Fprintf(&b, "Reply-To:     %s\n", EscaparTerminal(r.Headers.ReplyTo))
	fmt.Fprintf(&b, "Return-Path:  %s\n", EscaparTerminal(r.Headers.ReturnPath))
	fmt.Fprintf(&b, "To:           %s\n", EscaparTerminal(r.Headers.To))

	b.WriteString("\n--- Autenticação (declarada no header) ---\n")
	fmt.Fprintf(&b, "SPF:   %s\n", EscaparTerminal(r.Autenticacao.SPF))
	fmt.Fprintf(&b, "DKIM:  %s\n", EscaparTerminal(r.Autenticacao.DKIM))
	fmt.Fprintf(&b, "DMARC: %s\n", EscaparTerminal(r.Autenticacao.DMARC))
	if r.Autenticacao.HeaderUsado != "" {
		fmt.Fprintf(&b, "Header usado: %s\n", EscaparTerminal(r.Autenticacao.HeaderUsado))
	} else {
		b.WriteString("Header usado: nenhum (Authentication-Results ausente)\n")
	}
	if r.Autenticacao.AuthServID != "" {
		fmt.Fprintf(&b, "authserv-id: %s\n", EscaparTerminal(r.Autenticacao.AuthServID))
	}
	if r.Autenticacao.AuthServIDConfigurado != "" {
		fmt.Fprintf(&b, "authserv-id confiável: %s\n", EscaparTerminal(r.Autenticacao.AuthServIDConfigurado))
	}
	if r.Autenticacao.TotalHeaders > 1 {
		fmt.Fprintf(&b, "Headers Authentication-Results encontrados: %d\n", r.Autenticacao.TotalHeaders)
		for _, h := range r.Autenticacao.HeadersAnalisados {
			status := ""
			if r.Autenticacao.AuthServIDConfigurado != "" {
				if h.Confiavel {
					status = " [confiável]"
				} else {
					status = " [não confiável]"
				}
			}
			authServ := h.AuthServ
			if authServ == "" {
				authServ = "não identificado"
			}
			fmt.Fprintf(&b, "  [%d] %s%s (spf=%s, dkim=%s, dmarc=%s)\n",
				h.Indice,
				EscaparTerminal(authServ),
				status,
				EscaparTerminal(valorAuthOuNA(h.SPF)),
				EscaparTerminal(valorAuthOuNA(h.DKIM)),
				EscaparTerminal(valorAuthOuNA(h.DMARC)),
			)
		}
	}
	if len(r.Autenticacao.Contradicoes) > 0 {
		b.WriteString("Contradições detectadas:\n")
		for _, c := range r.Autenticacao.Contradicoes {
			fmt.Fprintf(&b, "  - %s\n", EscaparTerminal(c))
		}
	}
	fmt.Fprintf(&b, "Aviso: %s\n", r.Autenticacao.Aviso)

	fmt.Fprintf(&b, "\n--- URLs Desarmadas (%d) ---\n", len(r.URLs))
	if r.URLsTruncadas {
		fmt.Fprintf(&b, "Aviso: quantidade de URLs excedeu o limite (%d) e foi truncada.\n", analise.MaxURLs)
	}
	if len(r.URLs) == 0 {
		b.WriteString("Nenhuma URL encontrada.\n")
	} else {
		for _, u := range r.URLs {
			extra := ""
			if u.TextoLink != "" {
				extra = fmt.Sprintf(" | texto: \"%s\"", EscaparTerminal(u.TextoLink))
			}
			fmt.Fprintf(&b, "- [%s] %s%s\n", EscaparTerminal(u.Origem), EscaparTerminal(u.Defanged), extra)
		}
	}

	fmt.Fprintf(&b, "\n--- Anexos (%d) ---\n", len(r.Anexos))
	if r.AnexosTruncados {
		fmt.Fprintf(&b, "Aviso: quantidade de anexos excedeu o limite (%d) e foi truncada.\n", email.MaxAnexos)
	}
	if r.PartesTruncadas {
		b.WriteString("Aviso: uma ou mais partes MIME/anexos excederam o limite de tamanho/profundidade e foram truncadas.\n")
	}
	if len(r.Anexos) == 0 {
		b.WriteString("Nenhum anexo encontrado.\n")
	} else {
		for _, a := range r.Anexos {
			fmt.Fprintf(&b, "- %s | %s | %d bytes | assinatura: %s | sha256: %s\n",
				EscaparTerminal(a.Nome),
				EscaparTerminal(a.ContentType),
				a.TamanhoBytes,
				EscaparTerminal(a.AssinaturaDetect),
				EscaparTerminal(a.SHA256),
			)
		}
	}

	fmt.Fprintf(&b, "\n--- Sinais de Urgência no Texto (%d) ---\n", len(r.TermosUrgencia))
	if len(r.TermosUrgencia) == 0 {
		b.WriteString("Nenhum termo de urgência encontrado.\n")
	} else {
		fmt.Fprintf(&b, "Termos: %s\n", EscaparTerminal(strings.Join(r.TermosUrgencia, ", ")))
	}

	fmt.Fprintf(&b, "\n--- Achados (ordenados por peso) (%d) ---\n", len(r.Achados))
	if len(r.Achados) == 0 {
		b.WriteString("Nenhum sinal suspeito encontrado.\n")
	} else {
		for _, a := range r.Achados {
			mitre := ""
			if a.MITRE != "" {
				mitre = fmt.Sprintf(" [%s]", a.MITRE)
			}
			fmt.Fprintf(&b, "[+%d] %s%s — %s\n", a.Peso, a.Regra, mitre, EscaparTerminal(a.Descricao))
		}
	}

	b.WriteString("\n--- Veredito (triagem heurística offline) ---\n")
	if r.SomaBruta > r.ScoreFinal {
		fmt.Fprintf(&b, "Soma bruta: %d | Score final (teto 100): %d/100\n", r.SomaBruta, r.ScoreFinal)
	} else {
		fmt.Fprintf(&b, "Score final: %d/100\n", r.ScoreFinal)
	}
	fmt.Fprintf(&b, "Classificação: %s\n", r.Classificacao)
	fmt.Fprintf(&b, "Aviso: %s\n", r.AvisoHeuristica)
	return b.String()
}

// FormatarMarkdown gera relatório Markdown seguro para colar em chamado.
func FormatarMarkdown(r RelatorioEML) string {
	var b strings.Builder
	b.WriteString("# Relatório de Triagem de Phishing\n\n")
	fmt.Fprintf(&b, "> **Aviso:** %s\n\n", r.AvisoHeuristica)

	b.WriteString("## Resumo\n\n")
	fmt.Fprintf(&b, "- **Arquivo:** %s (%d bytes)\n", EscaparMarkdown(r.Arquivo), r.TamanhoBytes)
	if r.SomaBruta > r.ScoreFinal {
		fmt.Fprintf(&b, "- **Score final:** %d/100 (soma bruta: %d, teto aplicado: 100)\n", r.ScoreFinal, r.SomaBruta)
	} else {
		fmt.Fprintf(&b, "- **Score final:** %d/100\n", r.ScoreFinal)
	}
	fmt.Fprintf(&b, "- **Classificação:** %s\n\n", EscaparMarkdown(r.Classificacao))

	b.WriteString("## Cabeçalhos Principais\n\n")
	b.WriteString("| Campo | Valor |\n|---|---|\n")
	fmt.Fprintf(&b, "| Assunto | %s |\n", EscaparMarkdown(r.Headers.Assunto))
	fmt.Fprintf(&b, "| Data | %s |\n", EscaparMarkdown(r.Headers.Data))
	fmt.Fprintf(&b, "| Message-ID | %s |\n", EscaparMarkdown(r.Headers.MessageID))
	fmt.Fprintf(&b, "| From | %s |\n", EscaparMarkdown(r.Headers.From))
	fmt.Fprintf(&b, "| Reply-To | %s |\n", EscaparMarkdown(r.Headers.ReplyTo))
	fmt.Fprintf(&b, "| Return-Path | %s |\n", EscaparMarkdown(r.Headers.ReturnPath))
	fmt.Fprintf(&b, "| To | %s |\n\n", EscaparMarkdown(r.Headers.To))

	b.WriteString("## Autenticação (declarada no header)\n\n")
	fmt.Fprintf(&b, "- **SPF:** %s\n", EscaparMarkdown(r.Autenticacao.SPF))
	fmt.Fprintf(&b, "- **DKIM:** %s\n", EscaparMarkdown(r.Autenticacao.DKIM))
	fmt.Fprintf(&b, "- **DMARC:** %s\n", EscaparMarkdown(r.Autenticacao.DMARC))
	if r.Autenticacao.HeaderUsado != "" {
		fmt.Fprintf(&b, "- **Header usado:** %s\n", EscaparMarkdown(r.Autenticacao.HeaderUsado))
	}
	if r.Autenticacao.AuthServID != "" {
		fmt.Fprintf(&b, "- **authserv-id:** %s\n", EscaparMarkdown(r.Autenticacao.AuthServID))
	}
	if r.Autenticacao.AuthServIDConfigurado != "" {
		fmt.Fprintf(&b, "- **authserv-id confiável:** %s\n", EscaparMarkdown(r.Autenticacao.AuthServIDConfigurado))
	}
	if r.Autenticacao.TotalHeaders > 1 {
		fmt.Fprintf(&b, "- **Headers Authentication-Results encontrados:** %d\n", r.Autenticacao.TotalHeaders)
		for _, h := range r.Autenticacao.HeadersAnalisados {
			status := ""
			if r.Autenticacao.AuthServIDConfigurado != "" {
				if h.Confiavel {
					status = " [confiável]"
				} else {
					status = " [não confiável]"
				}
			}
			authServ := h.AuthServ
			if authServ == "" {
				authServ = "não identificado"
			}
			fmt.Fprintf(&b, "  - [%d] %s%s (spf=%s, dkim=%s, dmarc=%s)\n",
				h.Indice,
				EscaparMarkdown(authServ),
				status,
				EscaparMarkdown(valorAuthOuNA(h.SPF)),
				EscaparMarkdown(valorAuthOuNA(h.DKIM)),
				EscaparMarkdown(valorAuthOuNA(h.DMARC)),
			)
		}
	}
	if len(r.Autenticacao.Contradicoes) > 0 {
		b.WriteString("- **Contradições detectadas:**\n")
		for _, c := range r.Autenticacao.Contradicoes {
			fmt.Fprintf(&b, "  - %s\n", EscaparMarkdown(c))
		}
	}
	fmt.Fprintf(&b, "- **Aviso:** %s\n\n", EscaparMarkdown(r.Autenticacao.Aviso))

	fmt.Fprintf(&b, "## URLs Desarmadas (%d)\n\n", len(r.URLs))
	if r.URLsTruncadas {
		fmt.Fprintf(&b, "> Aviso: quantidade de URLs excedeu o limite (%d) e foi truncada.\n\n", analise.MaxURLs)
	}
	if len(r.URLs) == 0 {
		b.WriteString("Nenhuma URL encontrada.\n\n")
	} else {
		for _, u := range r.URLs {
			extra := ""
			if u.TextoLink != "" {
				extra = fmt.Sprintf(" — texto exibido: %s", EscaparMarkdown(u.TextoLink))
			}
			fmt.Fprintf(&b, "- [%s] %s%s\n", EscaparMarkdown(u.Origem), EscaparMarkdown(u.Defanged), extra)
		}
		b.WriteString("\n")
	}

	fmt.Fprintf(&b, "## Anexos (%d)\n\n", len(r.Anexos))
	if r.AnexosTruncados {
		fmt.Fprintf(&b, "> Aviso: quantidade de anexos excedeu o limite (%d) e foi truncada.\n\n", email.MaxAnexos)
	}
	if r.PartesTruncadas {
		b.WriteString("> Aviso: uma ou mais partes MIME/anexos excederam o limite de tamanho/profundidade e foram truncadas.\n\n")
	}
	if len(r.Anexos) == 0 {
		b.WriteString("Nenhum anexo encontrado.\n\n")
	} else {
		b.WriteString("| Nome | Content-Type | Tamanho (bytes) | Assinatura | SHA-256 |\n|---|---|---|---|---|\n")
		for _, a := range r.Anexos {
			fmt.Fprintf(&b, "| %s | %s | %d | %s | %s |\n",
				EscaparMarkdown(a.Nome),
				EscaparMarkdown(a.ContentType),
				a.TamanhoBytes,
				EscaparMarkdown(a.AssinaturaDetect),
				EscaparMarkdown(a.SHA256),
			)
		}
		b.WriteString("\n")
	}

	fmt.Fprintf(&b, "## Sinais de Urgência (%d)\n\n", len(r.TermosUrgencia))
	if len(r.TermosUrgencia) == 0 {
		b.WriteString("Nenhum termo de urgência encontrado.\n\n")
	} else {
		fmt.Fprintf(&b, "Termos: %s\n\n", EscaparMarkdown(strings.Join(r.TermosUrgencia, ", ")))
	}

	fmt.Fprintf(&b, "## Achados (%d)\n\n", len(r.Achados))
	if len(r.Achados) == 0 {
		b.WriteString("Nenhum sinal suspeito encontrado.\n")
	} else {
		b.WriteString("| Peso | Código | MITRE | Motivo |\n|---|---|---|---|\n")
		for _, a := range r.Achados {
			mitre := a.MITRE
			if mitre == "" {
				mitre = "-"
			}
			fmt.Fprintf(&b, "| +%d | %s | %s | %s |\n",
				a.Peso,
				EscaparMarkdown(a.Regra),
				EscaparMarkdown(mitre),
				EscaparMarkdown(a.Descricao),
			)
		}
	}
	return b.String()
}

// FormatarMarkdownPasta gera um relatório Markdown consolidado para análise em lote.
func FormatarMarkdownPasta(p RelatorioPasta) string {
	var b strings.Builder
	b.WriteString("# Relatório Consolidado de Triagem de Phishing (Pasta)\n\n")
	fmt.Fprintf(&b, "> **Aviso:** %s\n\n", analise.AvisoHeuristicaOffline)

	b.WriteString("## Resumo da Pasta\n\n")
	fmt.Fprintf(&b, "- **Pasta:** %s\n", EscaparMarkdown(p.Pasta))
	fmt.Fprintf(&b, "- **Arquivos analisados:** %d\n", p.TotalAnalisados)
	fmt.Fprintf(&b, "- **Erros de leitura:** %d\n", p.TotalErros)
	fmt.Fprintf(&b, "- **Maior score:** %d/100\n", p.MaiorScore)
	if p.Truncado {
		fmt.Fprintf(&b, "- **Aviso:** limite de %d arquivos atingido; demais arquivos foram ignorados.\n", p.LimiteArquivos)
	}
	b.WriteString("\n### Quantidade por Classificação\n\n")
	for _, faixa := range []string{"phishing muito provável", "provável phishing", "suspeito", "sem sinais relevantes"} {
		fmt.Fprintf(&b, "- **%s:** %d\n", faixa, p.ContagemPorClassificacao[faixa])
	}

	b.WriteString("\n## Resultados (ordenados por score)\n\n")
	if len(p.Resultados) == 0 {
		b.WriteString("Nenhum arquivo válido analisado.\n")
	} else {
		b.WriteString("| Arquivo | Score | Classificação | Achados |\n|---|---|---|---|\n")
		for _, r := range p.Resultados {
			fmt.Fprintf(&b, "| %s | %d/100 | %s | %d |\n",
				EscaparMarkdown(r.Arquivo),
				r.ScoreFinal,
				EscaparMarkdown(r.Classificacao),
				len(r.Achados),
			)
		}
	}

	if len(p.Erros) > 0 {
		b.WriteString("\n## Arquivos com Erro\n\n")
		for _, e := range p.Erros {
			fmt.Fprintf(&b, "- %s: %s\n", EscaparMarkdown(e.Arquivo), EscaparMarkdown(e.Erro))
		}
	}
	return b.String()
}

func valorAuthOuNA(s string) string {
	if strings.TrimSpace(s) == "" {
		return "n/a"
	}
	return s
}
