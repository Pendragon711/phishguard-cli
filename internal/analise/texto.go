package analise

import (
	"fmt"
	"strings"

	"github.com/Pendragon711/phishguard-cli/internal/regras"
)

// AnalisarTexto procura termos de urgência/engenharia social no assunto, texto plano e HTML (como texto).
// Retorna os termos únicos encontrados e um achado único com peso moderado (não prova phishing sozinho).
func AnalisarTexto(assunto, textoPlano, htmlBody string) ([]string, []Achado) {
	combinado := normalizarTexto(assunto + "\n" + textoPlano + "\n" + limparTextoHTML(htmlBody))
	if strings.TrimSpace(combinado) == "" {
		return nil, nil
	}

	var encontrados []string
	vistos := make(map[string]bool)

	for _, termo := range regras.TermosUrgencia {
		tNorm := normalizarTexto(termo)
		if tNorm == "" || vistos[tNorm] {
			continue
		}
		if strings.Contains(combinado, tNorm) {
			vistos[tNorm] = true
			encontrados = append(encontrados, termo)
		}
	}

	if len(encontrados) == 0 {
		return nil, nil
	}

	// Peso leve/moderado e limitado para que urgência sozinha nunca classifique como phishing.
	peso := 5
	if len(encontrados) >= 3 {
		peso = 15
	} else if len(encontrados) == 2 {
		peso = 10
	}

	achados := []Achado{
		{
			Regra:     "sinais_urgencia_texto",
			Peso:      peso,
			Descricao: fmt.Sprintf("Termos de urgência/engenharia social encontrados (%d): %s. Sozinhos não provam phishing.", len(encontrados), strings.Join(encontrados, ", ")),
		},
	}

	return encontrados, achados
}
