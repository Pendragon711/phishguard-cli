package analise

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/Pendragon711/phishguard-cli/internal/email"
	"github.com/Pendragon711/phishguard-cli/internal/regras"
)

func temSufixo(nome string, lista []string) (string, bool) {
	nome = strings.ToLower(nome)
	for _, ext := range lista {
		if strings.HasSuffix(nome, ext) {
			return ext, true
		}
	}
	return "", false
}

func notaDivergenciaContentType(a email.Anexo) string {
	ct := strings.ToLower(strings.TrimSpace(a.ContentType))
	if a.AssinaturaDetect == "executavel_pe" && strings.Contains(ct, "pdf") {
		return fmt.Sprintf(" Content-Type declarado (%s) diverge da assinatura detectada (%s).", a.ContentType, a.AssinaturaDetect)
	}
	if a.AssinaturaDetect == "executavel_pe" && (strings.HasPrefix(ct, "text/") || strings.HasPrefix(ct, "image/")) {
		return fmt.Sprintf(" Content-Type declarado (%s) diverge da assinatura detectada (%s).", a.ContentType, a.AssinaturaDetect)
	}
	if strings.Contains(ct, "pdf") && a.AssinaturaDetect != "pdf" && a.AssinaturaDetect != "vazio" {
		return fmt.Sprintf(" Content-Type declarado (%s) diverge da assinatura detectada (%s).", a.ContentType, a.AssinaturaDetect)
	}
	return ""
}

// AnalisarAnexos avalia extensão, dupla extensão, isca em compactados e assinatura dos bytes.
func AnalisarAnexos(anexos []email.Anexo) []Achado {
	var achados []Achado
	registrou := make(map[string]bool)

	addAchado := func(regra, chave string, peso int, desc string) {
		k := regra + ":" + chave
		if registrou[k] {
			return
		}
		registrou[k] = true
		achados = append(achados, Achado{
			Regra:     regra,
			Peso:      peso,
			Descricao: desc,
		})
	}

	for _, a := range anexos {
		nomeLower := strings.ToLower(a.Nome)
		ext := strings.ToLower(filepath.Ext(nomeLower))
		baseSemExt := strings.TrimSuffix(nomeLower, ext)
		notaCT := notaDivergenciaContentType(a)
		jaSinalizou := false

		// 1. Dupla extensão (ex.: boleto.pdf.exe) ou extensão perigosa
		if extPerig, ok := temSufixo(nomeLower, regras.ExtensoesPerigosas); ok {
			if extDoc, temDoc := temSufixo(baseSemExt, regras.ExtensoesDocumento); temDoc {
				addAchado("anexo_dupla_extensao", a.Nome, 35,
					fmt.Sprintf("Anexo \"%s\" usa dupla extensão enganosa (%s%s).%s", a.Nome, extDoc, extPerig, notaCT))
			} else {
				addAchado("anexo_extensao_perigosa", a.Nome, 30,
					fmt.Sprintf("Anexo \"%s\" possui extensão potencialmente perigosa (%s).%s", a.Nome, extPerig, notaCT))
			}
			jaSinalizou = true
		}

		// 2. Compactado (.zip/.rar/.7z) com nome de documento/isca
		if extComp, ok := temSufixo(nomeLower, regras.ExtensoesCompactadas); ok {
			nomeNorm := normalizarTexto(nomeLower)
			for _, kw := range regras.PalavrasIscaDocumento {
				if strings.Contains(nomeNorm, kw) {
					addAchado("anexo_compactado_isca", a.Nome, 20,
						fmt.Sprintf("Anexo compactado (%s) \"%s\" usa nome típico de documento/isca (\"%s\").%s", extComp, a.Nome, kw, notaCT))
					jaSinalizou = true
					break
				}
			}
		}

		// 3. Assinatura real dos bytes contradiz a extensão declarada (só adiciona se ainda não sinalizou o mesmo anexo)
		if !jaSinalizou {
			if ext == ".pdf" && a.AssinaturaDetect == "executavel_pe" {
				addAchado("anexo_assinatura_suspeita", a.Nome, 40,
					fmt.Sprintf("Anexo \"%s\" declara ser PDF, mas os bytes iniciais correspondem a executável PE (Windows).%s", a.Nome, notaCT))
			} else if a.AssinaturaDetect == "executavel_pe" && ext != ".exe" && ext != ".scr" && ext != ".msi" {
				addAchado("anexo_assinatura_suspeita", a.Nome, 35,
					fmt.Sprintf("Anexo \"%s\" tem assinatura de executável PE, incompatível com a extensão \"%s\".%s", a.Nome, ext, notaCT))
			} else if ext == ".pdf" && a.AssinaturaDetect != "pdf" && a.AssinaturaDetect != "vazio" {
				addAchado("anexo_content_type_divergente", a.Nome, 15,
					fmt.Sprintf("Anexo \"%s\" tem extensão .pdf, mas assinatura detectada foi \"%s\".%s", a.Nome, a.AssinaturaDetect, notaCT))
			}
		}
	}

	return achados
}
