package relatorio

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Pendragon711/phishguard-cli/internal/analise"
	"github.com/Pendragon711/phishguard-cli/internal/email"
)

func TestFormatarMarkdownEJSONSeguro(t *testing.T) {
	msg, err := email.CarregarEML("../../testdata/phishing_url.eml")
	if err != nil {
		t.Fatalf("erro ao carregar .eml: %v", err)
	}
	conteudo, err := email.CarregarConteudoEML("../../testdata/phishing_url.eml")
	if err != nil {
		t.Fatalf("erro ao carregar conteúdo: %v", err)
	}

	auth, achRem := analise.AnalisarRemetente(msg)
	urls, achURL, urlsTrunc := analise.AnalisarURLs(conteudo.TextoPlano, conteudo.HTML)
	achAnexo := analise.AnalisarAnexos(conteudo.Anexos)
	termos, achTxt := analise.AnalisarTexto(msg.Subject, conteudo.TextoPlano, conteudo.HTML)

	todos := append(append(append(achRem, achURL...), achAnexo...), achTxt...)
	score := analise.AvaliarScore(todos)
	rel := ConstruirRelatorioEML(msg, auth, urls, urlsTrunc, conteudo, termos, score)

	// Verifica Markdown (colchetes da URL desarmada também são escapados)
	md := FormatarMarkdown(rel)
	if !strings.Contains(md, `hxxps://1tau-seguro\[.\]xyz/login`) {
		t.Errorf("Markdown não contém URL desarmada e escapada esperada")
	}
	if strings.Contains(md, "<html>") || strings.Contains(md, "<script>") {
		t.Errorf("Markdown não deveria conter HTML cru")
	}
	if !strings.Contains(md, "T1566.002") {
		t.Errorf("Markdown deveria incluir mapeamento MITRE T1566.002")
	}
	if !strings.Contains(md, "phishing muito provável") {
		t.Errorf("Markdown deveria incluir classificação")
	}

	// Verifica JSON válido e campos principais
	js, err := FormatarJSON(rel)
	if err != nil {
		t.Fatalf("erro ao formatar JSON: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(js), &parsed); err != nil {
		t.Fatalf("JSON inválido: %v", err)
	}
	for _, campo := range []string{"arquivo", "tamanho_bytes", "headers", "autenticacao", "urls", "anexos", "achados", "soma_bruta", "score_final", "classificacao"} {
		if _, ok := parsed[campo]; !ok {
			t.Errorf("campo obrigatório ausente no JSON: %s", campo)
		}
	}
}

func TestTextoLinkComURLNaoFicaVivoEmNenhumaSaida(t *testing.T) {
	msg, err := email.CarregarEML("../../testdata/phishing_url.eml")
	if err != nil {
		t.Fatalf("erro ao carregar .eml: %v", err)
	}
	conteudo, err := email.CarregarConteudoEML("../../testdata/phishing_url.eml")
	if err != nil {
		t.Fatalf("erro ao carregar conteúdo: %v", err)
	}

	auth, achRem := analise.AnalisarRemetente(msg)
	urls, achURL, urlsTrunc := analise.AnalisarURLs(conteudo.TextoPlano, conteudo.HTML)
	achAnexo := analise.AnalisarAnexos(conteudo.Anexos)
	termos, achTxt := analise.AnalisarTexto(msg.Subject, conteudo.TextoPlano, conteudo.HTML)

	todos := append(append(append(achRem, achURL...), achAnexo...), achTxt...)
	score := analise.AvaliarScore(todos)
	rel := ConstruirRelatorioEML(msg, auth, urls, urlsTrunc, conteudo, termos, score)

	term := FormatarTerminal(rel)
	md := FormatarMarkdown(rel)
	js, err := FormatarJSON(rel)
	if err != nil {
		t.Fatalf("erro ao formatar JSON: %v", err)
	}

	urlViva := "https://www.itau.com.br/acesso"
	if strings.Contains(term, urlViva) {
		t.Errorf("terminal expôs URL viva no texto exibido: %s", term)
	}
	if strings.Contains(md, urlViva) {
		t.Errorf("Markdown expôs URL viva no texto exibido: %s", md)
	}
	if strings.Contains(js, urlViva) {
		t.Errorf("JSON expôs URL viva no texto exibido: %s", js)
	}
	if !strings.Contains(md, `hxxps://www\[.\]itau\[.\]com\[.\]br/acesso`) {
		t.Errorf("Markdown não contém texto exibido desarmado e escapado:\n%s", md)
	}
}
