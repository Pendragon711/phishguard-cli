package analise

import (
	"fmt"
	"strings"
	"testing"
)

func TestDefangURL(t *testing.T) {
	got := DefangURL("https://login.exemplo.com/acesso?id=1")
	esperado := "hxxps://login[.]exemplo[.]com/acesso?id=1"
	if got != esperado {
		t.Errorf("esperado %q, obteve %q", esperado, got)
	}
}

func TestAnalisarURLsSemURL(t *testing.T) {
	urls, achados, truncado := AnalisarURLs("Apenas texto normal sem links.", "<p>Sem âncoras</p>")
	if len(urls) != 0 || len(achados) != 0 || truncado {
		t.Errorf("esperado vazio sem truncamento, obteve urls=%d achados=%d truncado=%v", len(urls), len(achados), truncado)
	}
}

func TestAnalisarURLsLegitima(t *testing.T) {
	texto := "Consulte https://www.itau.com.br/seguranca"
	html := `<a href="https://www.itau.com.br/seguranca">https://itau.com.br</a>`
	urls, achados, _ := AnalisarURLs(texto, html)
	if len(urls) == 0 {
		t.Fatalf("esperava extrair URLs legítimas")
	}
	if len(achados) != 0 {
		t.Errorf("URL legítima não deveria gerar achados: %+v", achados)
	}
}

func TestAnalisarURLsPhishingHTML(t *testing.T) {
	html := `<a href="https://1tau-seguro.xyz/login">https://www.itau.com.br</a>`
	urls, achados, _ := AnalisarURLs("", html)
	if len(urls) != 1 {
		t.Fatalf("esperava 1 URL, obteve %d", len(urls))
	}
	if !strings.HasPrefix(urls[0].Defanged, "hxxps://1tau-seguro[.]xyz") {
		t.Errorf("URL não desarmada corretamente: %s", urls[0].Defanged)
	}
	for _, r := range []string{"url_texto_diferente_destino", "url_lookalike"} {
		if !temRegra(achados, r) {
			t.Errorf("regra esperada não disparou: %s (achados: %+v)", r, achados)
		}
	}
}

func TestAnalisarURLsSinaisTecnicos(t *testing.T) {
	texto := strings.Join([]string{
		"Encurtador: https://bit.ly/abc123",
		"IP: http://192.0.2.10:8080/painel",
		"Punycode: https://xn--ita-9oa.com/login",
		"Arroba: https://itau.com.br@evil.test/login",
		"Subdomínios: https://a.b.c.d.evil.test/x",
	}, "\n")

	_, achados, _ := AnalisarURLs(texto, "")
	for _, r := range []string{
		"url_encurtada",
		"url_ip_literal",
		"url_porta_estranha",
		"url_punycode",
		"url_arroba",
		"url_muitos_subdominios",
	} {
		if !temRegra(achados, r) {
			t.Errorf("regra esperada não disparou: %s (achados: %+v)", r, achados)
		}
	}
}

func TestAnalisarURLsTruncamento(t *testing.T) {
	var b strings.Builder
	for i := 0; i < MaxURLs+15; i++ {
		fmt.Fprintf(&b, "https://exemplo.com/p/%d\n", i)
	}
	urls, _, truncado := AnalisarURLs(b.String(), "")
	if len(urls) != MaxURLs {
		t.Errorf("esperava %d URLs, obteve %d", MaxURLs, len(urls))
	}
	if !truncado {
		t.Errorf("esperava truncado=true quando excede MaxURLs")
	}
}
