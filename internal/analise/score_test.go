package analise

import "testing"

func TestClassificarScoreFronteiras(t *testing.T) {
	casos := []struct {
		score int
		esp   string
	}{
		{0, "sem sinais relevantes"},
		{19, "sem sinais relevantes"},
		{20, "suspeito"},
		{49, "suspeito"},
		{50, "provável phishing"},
		{79, "provável phishing"},
		{80, "phishing muito provável"},
		{100, "phishing muito provável"},
	}
	for _, c := range casos {
		if got := ClassificarScore(c.score); got != c.esp {
			t.Errorf("score %d: esperado %q, obteve %q", c.score, c.esp, got)
		}
	}
}

func TestAvaliarScoreTetoOrdenacaoMITRE(t *testing.T) {
	entrada := []Achado{
		{Regra: "tld_suspeito", Peso: 10, Descricao: "tld"},
		{Regra: "anexo_dupla_extensao", Peso: 35, Descricao: "anexo"},
		{Regra: "url_texto_diferente_destino", Peso: 30, Descricao: "url"},
		{Regra: "dominio_lookalike", Peso: 25, Descricao: "look"},
		{Regra: "dmarc_fail", Peso: 30, Descricao: "dmarc"},
	}

	res := AvaliarScore(entrada)
	if res.SomaBruta != 130 || res.ScoreFinal != 100 {
		t.Errorf("esperado somaBruta=130 e scoreFinal=100, obteve %d / %d", res.SomaBruta, res.ScoreFinal)
	}
	if res.Classificacao != "phishing muito provável" {
		t.Errorf("classificação inesperada: %s", res.Classificacao)
	}
	if res.Achados[0].Regra != "anexo_dupla_extensao" || res.Achados[0].MITRE != "T1566.001" {
		t.Errorf("primeiro achado inesperado: %+v", res.Achados[0])
	}
	if res.Achados[len(res.Achados)-1].Regra != "tld_suspeito" || res.Achados[len(res.Achados)-1].MITRE != "" {
		t.Errorf("último achado inesperado (não deveria forçar MITRE): %+v", res.Achados[len(res.Achados)-1])
	}
}
