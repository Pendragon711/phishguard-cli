package analise

import "sort"

const AvisoHeuristicaOffline = "Triagem heurística offline: este resultado auxilia a priorização, mas não é prova definitiva de phishing ou legitimidade."

// ResultadoScore consolida soma bruta, score com teto, classificação e achados ordenados.
type ResultadoScore struct {
	SomaBruta       int      `json:"soma_bruta"`
	ScoreFinal      int      `json:"score_final"`
	Classificacao   string   `json:"classificacao"`
	AvisoHeuristica string   `json:"aviso_heuristica"`
	Achados         []Achado `json:"achados"`
}

var mapaMITRE = map[string]string{
	"marca_no_nome_exibido":       "T1566",
	"dominio_lookalike":           "T1566",
	"dominio_punycode":            "T1566",
	"anexo_dupla_extensao":        "T1566.001",
	"anexo_extensao_perigosa":     "T1566.001",
	"anexo_assinatura_suspeita":   "T1566.001",
	"anexo_compactado_isca":       "T1566.001",
	"url_texto_diferente_destino": "T1566.002",
	"url_lookalike":               "T1566.002",
	"url_ip_literal":              "T1566.002",
	"url_punycode":                "T1566.002",
	"url_arroba":                  "T1566.002",
	"url_encurtada":               "T1566.002",
	"url_muitos_subdominios":      "T1566.002",
}

// ClassificarScore traduz o score final (0-100) em faixa de risco em PT-BR.
func ClassificarScore(scoreFinal int) string {
	switch {
	case scoreFinal >= 80:
		return "phishing muito provável"
	case scoreFinal >= 50:
		return "provável phishing"
	case scoreFinal >= 20:
		return "suspeito"
	default:
		return "sem sinais relevantes"
	}
}

// AvaliarScore mapeia MITRE ATT&CK onde faz sentido, ordena os achados do maior
// peso para o menor e calcula soma bruta, score final (teto 100) e classificação.
func AvaliarScore(achados []Achado) ResultadoScore {
	copia := make([]Achado, len(achados))
	copy(copia, achados)

	for i := range copia {
		if copia[i].MITRE == "" {
			if tec, ok := mapaMITRE[copia[i].Regra]; ok {
				copia[i].MITRE = tec
			}
		}
	}

	sort.Slice(copia, func(i, j int) bool {
		if copia[i].Peso != copia[j].Peso {
			return copia[i].Peso > copia[j].Peso
		}
		return copia[i].Regra < copia[j].Regra
	})

	somaBruta, scoreFinal := CalcularScore(copia)
	return ResultadoScore{
		SomaBruta:       somaBruta,
		ScoreFinal:      scoreFinal,
		Classificacao:   ClassificarScore(scoreFinal),
		AvisoHeuristica: AvisoHeuristicaOffline,
		Achados:         copia,
	}
}
