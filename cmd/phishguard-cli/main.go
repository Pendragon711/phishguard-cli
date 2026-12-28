package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Pendragon711/phishguard-cli/internal/analise"
	"github.com/Pendragon711/phishguard-cli/internal/email"
	"github.com/Pendragon711/phishguard-cli/internal/relatorio"
)

const MaxArquivosPasta = 200

func main() {
	os.Exit(executar(os.Args[1:], os.Stdout, os.Stderr))
}

func imprimirAjuda(w io.Writer) {
	fmt.Fprintln(w, "PhishGuard CLI (v0.3.0) — Triagem heurística offline de arquivos .eml")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Uso:")
	fmt.Fprintln(w, "  phishguard-cli analisar [flags] <arquivo.eml|pasta>")
	fmt.Fprintln(w, "  phishguard-cli --help")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Flags:")
	fmt.Fprintln(w, "  --json          Exibe saída estruturada em JSON")
	fmt.Fprintln(w, "  --saida PATH    Grava relatório Markdown no caminho informado (0600, não sobrescreve)")
	fmt.Fprintln(w, "  --authserv-id H Filtra Authentication-Results pelo authserv-id confiável (ex.: mx.empresa.com.br)")
	fmt.Fprintln(w, "  --sem-cor       Desativa cores no terminal (sem efeito: saída já é sem cor)")
	fmt.Fprintln(w, "  --help, -h      Exibe esta ajuda")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Exemplos:")
	fmt.Fprintln(w, "  phishguard-cli analisar testdata/legitimo.eml")
	fmt.Fprintln(w, "  phishguard-cli analisar --json testdata/phishing_url.eml")
	fmt.Fprintln(w, "  phishguard-cli analisar --saida relatorio.md testdata/")
}

func executar(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		imprimirAjuda(stderr)
		return 1
	}

	if args[0] == "--help" || args[0] == "-h" || args[0] == "help" {
		imprimirAjuda(stdout)
		return 0
	}

	if args[0] != "analisar" {
		fmt.Fprintf(stderr, "Erro: comando desconhecido: %s\n\n", args[0])
		imprimirAjuda(stderr)
		return 1
	}

	fs := flag.NewFlagSet("analisar", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { imprimirAjuda(stderr) }
	usarJSON := fs.Bool("json", false, "Exibe saída estruturada em JSON")
	caminhoSaida := fs.String("saida", "", "Grava relatório Markdown no caminho especificado (não sobrescreve existente)")
	authServID := fs.String("authserv-id", "", "authserv-id confiável para filtrar Authentication-Results")
	semCor := fs.Bool("sem-cor", false, "Desativa cores no terminal (sem efeito: saída já é sem cor)")
	_ = semCor // Decisão: nenhuma cor ANSI é emitida nesta versão.

	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 1
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "Erro: informe exatamente um arquivo .eml ou uma pasta.")
		fmt.Fprintln(stderr, "")
		imprimirAjuda(stderr)
		return 1
	}

	alvo := fs.Arg(0)
	info, err := os.Lstat(alvo)
	if err != nil {
		if os.IsNotExist(err) {
			fmt.Fprintf(stderr, "Erro: caminho não encontrado: %s\n", alvo)
		} else {
			fmt.Fprintf(stderr, "Erro ao acessar caminho: %s (%v)\n", alvo, err)
		}
		return 1
	}

	if info.Mode()&os.ModeSymlink != 0 {
		fmt.Fprintf(stderr, "Erro: links simbólicos não são seguidos por segurança: %s\n", alvo)
		return 1
	}

	if info.IsDir() {
		relPasta, err := analisarPasta(alvo, MaxArquivosPasta, *authServID)
		if err != nil {
			fmt.Fprintf(stderr, "Erro ao analisar pasta: %v\n", err)
			return 1
		}

		if *caminhoSaida != "" {
			md := relatorio.FormatarMarkdownPasta(relPasta)
			if err := gravarArquivoSeguro(*caminhoSaida, md); err != nil {
				fmt.Fprintf(stderr, "Erro ao gravar relatório Markdown: %v\n", err)
				return 1
			}
			fmt.Fprintf(stderr, "Relatório Markdown consolidado gravado em: %s (permissão 0600)\n", *caminhoSaida)
		}

		if *usarJSON {
			js, err := relatorio.FormatarJSON(relPasta)
			if err != nil {
				fmt.Fprintf(stderr, "Erro ao gerar JSON: %v\n", err)
				return 1
			}
			fmt.Fprint(stdout, js)
		} else if *caminhoSaida == "" {
			fmt.Fprint(stdout, formatarResumoPastaTerminal(relPasta))
		}
		return 0
	}

	rel, err := analisarArquivoEML(alvo, *authServID)
	if err != nil {
		fmt.Fprintf(stderr, "Erro: %v\n", err)
		return 1
	}

	if *caminhoSaida != "" {
		md := relatorio.FormatarMarkdown(rel)
		if err := gravarArquivoSeguro(*caminhoSaida, md); err != nil {
			fmt.Fprintf(stderr, "Erro ao gravar relatório Markdown: %v\n", err)
			return 1
		}
		fmt.Fprintf(stderr, "Relatório Markdown gravado em: %s (permissão 0600)\n", *caminhoSaida)
	}

	if *usarJSON {
		js, err := relatorio.FormatarJSON(rel)
		if err != nil {
			fmt.Fprintf(stderr, "Erro ao gerar JSON: %v\n", err)
			return 1
		}
		fmt.Fprint(stdout, js)
	} else {
		fmt.Fprint(stdout, relatorio.FormatarTerminal(rel))
	}
	return 0
}

func analisarArquivoEML(caminho, authServID string) (relatorio.RelatorioEML, error) {
	msg, err := email.CarregarEML(caminho)
	if err != nil {
		return relatorio.RelatorioEML{}, err
	}

	conteudo, err := email.CarregarConteudoEML(caminho)
	if err != nil {
		return relatorio.RelatorioEML{}, fmt.Errorf("falha ao ler corpo/anexos: %w", err)
	}

	auth, achadosRem := analise.AnalisarRemetenteComOpcoes(msg, authServID)
	urls, achadosURL, urlsTruncadas := analise.AnalisarURLs(conteudo.TextoPlano, conteudo.HTML)
	achadosAnexo := analise.AnalisarAnexos(conteudo.Anexos)
	termosUrgencia, achadosTexto := analise.AnalisarTexto(msg.Subject, conteudo.TextoPlano, conteudo.HTML)

	todos := make([]analise.Achado, 0, len(achadosRem)+len(achadosURL)+len(achadosAnexo)+len(achadosTexto))
	todos = append(todos, achadosRem...)
	todos = append(todos, achadosURL...)
	todos = append(todos, achadosAnexo...)
	todos = append(todos, achadosTexto...)

	score := analise.AvaliarScore(todos)
	return relatorio.ConstruirRelatorioEML(msg, auth, urls, urlsTruncadas, conteudo, termosUrgencia, score), nil
}

func analisarPasta(pasta string, limite int, authServID string) (relatorio.RelatorioPasta, error) {
	entradas, err := os.ReadDir(pasta)
	if err != nil {
		return relatorio.RelatorioPasta{}, err
	}

	res := relatorio.RelatorioPasta{
		Pasta:          pasta,
		LimiteArquivos: limite,
		ContagemPorClassificacao: map[string]int{
			"phishing muito provável": 0,
			"provável phishing":       0,
			"suspeito":                0,
			"sem sinais relevantes":   0,
		},
		Resultados: []relatorio.RelatorioEML{},
		Erros:      []relatorio.ErroArquivo{},
	}

	processados := 0
	for _, entry := range entradas {
		if entry.IsDir() {
			continue
		}
		if entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		if !strings.EqualFold(filepath.Ext(entry.Name()), ".eml") {
			continue
		}
		if processados >= limite {
			res.Truncado = true
			break
		}
		processados++

		caminho := filepath.Join(pasta, entry.Name())
		rel, err := analisarArquivoEML(caminho, authServID)
		if err != nil {
			res.Erros = append(res.Erros, relatorio.ErroArquivo{
				Arquivo: caminho,
				Erro:    err.Error(),
			})
			continue
		}

		res.Resultados = append(res.Resultados, rel)
		res.ContagemPorClassificacao[rel.Classificacao]++
		if rel.ScoreFinal > res.MaiorScore {
			res.MaiorScore = rel.ScoreFinal
		}
	}

	sort.Slice(res.Resultados, func(i, j int) bool {
		if res.Resultados[i].ScoreFinal != res.Resultados[j].ScoreFinal {
			return res.Resultados[i].ScoreFinal > res.Resultados[j].ScoreFinal
		}
		return res.Resultados[i].Arquivo < res.Resultados[j].Arquivo
	})

	res.TotalAnalisados = len(res.Resultados)
	res.TotalErros = len(res.Erros)
	return res, nil
}

func formatarResumoPastaTerminal(p relatorio.RelatorioPasta) string {
	var b strings.Builder
	b.WriteString("=== PHISHGUARD CLI — RESUMO DA PASTA (v0.3.0) ===\n")
	fmt.Fprintf(&b, "Pasta:       %s\n", relatorio.EscaparTerminal(p.Pasta))
	fmt.Fprintf(&b, "Analisados:  %d | Erros: %d | Maior score: %d/100\n", p.TotalAnalisados, p.TotalErros, p.MaiorScore)
	if p.Truncado {
		fmt.Fprintf(&b, "Aviso: limite de %d arquivos .eml atingido; demais arquivos foram ignorados.\n", p.LimiteArquivos)
	}

	b.WriteString("\n--- Contagem por classificação ---\n")
	for _, faixa := range []string{"phishing muito provável", "provável phishing", "suspeito", "sem sinais relevantes"} {
		fmt.Fprintf(&b, "- %s: %d\n", faixa, p.ContagemPorClassificacao[faixa])
	}

	b.WriteString("\n--- Arquivos (ordenados por score) ---\n")
	if len(p.Resultados) == 0 {
		b.WriteString("Nenhum arquivo válido analisado.\n")
	} else {
		for _, r := range p.Resultados {
			fmt.Fprintf(&b, "- %s -> %d/100 (%s)\n",
				relatorio.EscaparTerminal(r.Arquivo),
				r.ScoreFinal,
				r.Classificacao,
			)
		}
	}

	if len(p.Erros) > 0 {
		fmt.Fprintf(&b, "\n--- Arquivos com erro (%d) ---\n", len(p.Erros))
		for _, e := range p.Erros {
			fmt.Fprintf(&b, "- %s: %s\n", relatorio.EscaparTerminal(e.Arquivo), relatorio.EscaparTerminal(e.Erro))
		}
	}

	fmt.Fprintf(&b, "\nAviso: %s\n", analise.AvisoHeuristicaOffline)
	return b.String()
}

func gravarArquivoSeguro(caminho, conteudo string) error {
	if info, err := os.Lstat(caminho); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("caminho de saída é um link simbólico e não será seguido por segurança: %s", caminho)
		}
		return fmt.Errorf("o arquivo de saída já existe (%s); informe um caminho novo para evitar sobrescrita", caminho)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("não foi possível verificar o caminho de saída (%s): %w", caminho, err)
	}

	f, err := os.OpenFile(caminho, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("o arquivo de saída já existe (%s); informe um caminho novo para evitar sobrescrita", caminho)
		}
		return fmt.Errorf("não foi possível criar o arquivo de saída (%s): %w", caminho, err)
	}

	if _, err := f.WriteString(conteudo); err != nil {
		_ = f.Close()
		return fmt.Errorf("falha ao escrever no arquivo de saída (%s): %w", caminho, err)
	}
	return f.Close()
}
