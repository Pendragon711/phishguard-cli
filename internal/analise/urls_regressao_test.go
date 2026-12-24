package analise

import "testing"

func TestAnalisarURLsSoltasNoHTML(t *testing.T) {
	htmlBody := `<p>Acesse:</p><p>https://nfse.campogrande.ms.gov.br/notafiscal/123</p><p>Ou <a href="https://nfse.campogrande.ms.gov.br/portal">https://nfse.campogrande.ms.gov.br/portal</a></p>`
	infos, achados, _ := AnalisarURLs("", htmlBody)
	if len(infos) != 2 {
		t.Fatalf("esperava 2 URLs, obteve %d", len(infos))
	}
	for _, a := range achados {
		if a.Regra == "url_muitos_subdominios" {
			t.Fatalf("não esperava falso positivo url_muitos_subdominios: %+v", a)
		}
	}
}

func TestContarSubdominios(t *testing.T) {
	casos := []struct {
		host string
		want int
	}{
		{"exemplo.com", 0},
		{"a.b.c.exemplo.com", 3},
		{"portal.banco.com.br", 1},
		{"a.b.c.banco.com.br", 3},
		{"nfse.campogrande.ms.gov.br", 1},
		{"a.b.c.campogrande.ms.gov.br", 3},
	}
	for _, tc := range casos {
		if got := contarSubdominios(tc.host); got != tc.want {
			t.Errorf("contarSubdominios(%q) = %d, esperava %d", tc.host, got, tc.want)
		}
	}
}
