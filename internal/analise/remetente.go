package analise

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/Pendragon711/phishguard-cli/internal/email"
	"github.com/Pendragon711/phishguard-cli/internal/regras"
)

type Autenticacao struct {
	SPF         string `json:"spf"`
	DKIM        string `json:"dkim"`
	DMARC       string `json:"dmarc"`
	HeaderUsado string `json:"header_usado,omitempty"`
	Aviso       string `json:"aviso"`
}

type Achado struct {
	Regra     string `json:"regra"`
	Peso      int    `json:"peso"`
	Descricao string `json:"descricao"`
	MITRE     string `json:"mitre,omitempty"`
}

var (
	reSPF   = regexp.MustCompile(`(?i)\bspf=([a-z]+)`)
	reDKIM  = regexp.MustCompile(`(?i)\bdkim=([a-z]+)`)
	reDMARC = regexp.MustCompile(`(?i)\bdmarc=([a-z]+)`)
)

func ExtrairDominio(endereco string) string {
	endereco = strings.ToLower(strings.TrimSpace(endereco))
	partes := strings.Split(endereco, "@")
	if len(partes) != 2 {
		return ""
	}
	return strings.Trim(partes[1], " >\t\r\n")
}

func MesmoDominioOuSubdominio(a, b string) bool {
	a = strings.ToLower(strings.TrimSpace(a))
	b = strings.ToLower(strings.TrimSpace(b))
	if a == "" || b == "" {
		return false
	}
	return a == b || strings.HasSuffix(a, "."+b) || strings.HasSuffix(b, "."+a)
}

func MesmoDominioOrganizacional(a, b string) bool {
	orgA := dominioOrganizacional(a)
	orgB := dominioOrganizacional(b)
	if orgA == "" || orgB == "" {
		return false
	}
	return orgA == orgB
}

func DominioOficial(dominio string, oficiais []string) bool {
	dominio = strings.ToLower(strings.TrimSpace(dominio))
	for _, oficial := range oficiais {
		oficial = strings.ToLower(oficial)
		if dominio == oficial || strings.HasSuffix(dominio, "."+oficial) {
			return true
		}
	}
	return false
}

func normalizarTexto(s string) string {
	s = strings.ToLower(s)
	substituicoes := strings.NewReplacer(
		"á", "a", "à", "a", "ã", "a", "â", "a",
		"é", "e", "ê", "e",
		"í", "i",
		"ó", "o", "ô", "o", "õ", "o",
		"ú", "u", "ü", "u",
		"ç", "c",
	)
	return substituicoes.Replace(s)
}

func variantesHomoglifos(s string) []string {
	base := strings.ToLower(s)
	repComum := strings.NewReplacer("0", "o", "3", "e", "5", "s", "rn", "m")
	v := repComum.Replace(base)

	varI := strings.ReplaceAll(v, "1", "i")
	varL := strings.ReplaceAll(v, "1", "l")

	variantes := []string{
		varI,
		strings.ReplaceAll(varI, "-", ""),
	}
	if varL != varI {
		variantes = append(variantes, varL, strings.ReplaceAll(varL, "-", ""))
	}
	return variantes
}

func CalcularScore(achados []Achado) (somaBruta int, scoreFinal int) {
	for _, a := range achados {
		somaBruta += a.Peso
	}
	scoreFinal = somaBruta
	if scoreFinal > 100 {
		scoreFinal = 100
	}
	return somaBruta, scoreFinal
}

func AnalisarAutenticacao(msg *email.EmailParsed) Autenticacao {
	auth := Autenticacao{
		SPF:   "não informado",
		DKIM:  "não informado",
		DMARC: "não informado",
		Aviso: "Valor declarado no header (não verificado offline; pode ser forjado pelo remetente).",
	}

	if len(msg.AuthenticationResults) == 0 {
		return auth
	}

	maisRecente := strings.TrimSpace(msg.AuthenticationResults[0])
	auth.HeaderUsado = maisRecente

	if m := reSPF.FindStringSubmatch(maisRecente); len(m) == 2 {
		auth.SPF = strings.ToLower(m[1])
	}
	if m := reDKIM.FindStringSubmatch(maisRecente); len(m) == 2 {
		auth.DKIM = strings.ToLower(m[1])
	}
	if m := reDMARC.FindStringSubmatch(maisRecente); len(m) == 2 {
		auth.DMARC = strings.ToLower(m[1])
	}

	return auth
}

func AnalisarRemetente(msg *email.EmailParsed) (Autenticacao, []Achado) {
	auth := AnalisarAutenticacao(msg)
	var achados []Achado

	if auth.DMARC == "fail" {
		achados = append(achados, Achado{
			Regra:     "dmarc_fail",
			Peso:      30,
			Descricao: "DMARC declarado como fail no header (dmarc=fail).",
		})
	}
	if auth.SPF == "fail" {
		achados = append(achados, Achado{
			Regra:     "spf_fail",
			Peso:      20,
			Descricao: "SPF declarado como fail no header (spf=fail).",
		})
	}
	if auth.DKIM == "fail" {
		achados = append(achados, Achado{
			Regra:     "dkim_fail",
			Peso:      20,
			Descricao: "DKIM declarado como fail no header (dkim=fail).",
		})
	}

	domFrom := ExtrairDominio(msg.From.Email)
	if domFrom == "" {
		return auth, achados
	}

	for _, rt := range msg.ReplyTo {
		domRT := ExtrairDominio(rt.Email)
		if domRT != "" && !MesmoDominioOrganizacional(domRT, domFrom) {
			achados = append(achados, Achado{
				Regra:     "reply_to_diferente",
				Peso:      25,
				Descricao: fmt.Sprintf("Reply-To (%s) está em domínio diferente do From (%s).", domRT, domFrom),
			})
			break
		}
	}

	if msg.ReturnPath != "" {
		domRP := ExtrairDominio(msg.ReturnPath)
		if domRP != "" && !MesmoDominioOrganizacional(domRP, domFrom) {
			achados = append(achados, Achado{
				Regra:     "return_path_diferente",
				Peso:      8,
				Descricao: fmt.Sprintf("Return-Path (%s) está em domínio diferente do From (%s).", domRP, domFrom),
			})
		}
	}

	if strings.Contains(domFrom, "xn--") {
		achados = append(achados, Achado{
			Regra:     "dominio_punycode",
			Peso:      25,
			Descricao: fmt.Sprintf("Domínio do remetente usa punycode (%s), técnica comum para imitar letras parecidas.", domFrom),
		})
	}

	for _, tld := range regras.TLDsSuspeitos {
		if strings.HasSuffix(domFrom, tld) {
			achados = append(achados, Achado{
				Regra:     "tld_suspeito",
				Peso:      10,
				Descricao: fmt.Sprintf("Domínio do remetente usa terminação (%s) frequentemente abusada em phishing.", tld),
			})
			break
		}
	}

	nomeNorm := normalizarTexto(msg.From.Nome)
	variantesDom := variantesHomoglifos(domFrom)
	registrou := make(map[string]bool)

	for _, marca := range regras.MarcasConhecidas {
		if DominioOficial(domFrom, marca.DominiosOficiais) {
			continue
		}

		chaveNome := "nome:" + marca.Nome
		if !registrou[chaveNome] && nomeNorm != "" {
			for _, kw := range marca.PalavrasChave {
				if strings.Contains(nomeNorm, kw) {
					registrou[chaveNome] = true
					achados = append(achados, Achado{
						Regra:     "marca_no_nome_exibido",
						Peso:      25,
						Descricao: fmt.Sprintf("Nome exibido imita \"%s\", mas o domínio remetente (%s) não é oficial.", marca.Nome, domFrom),
					})
					break
				}
			}
		}

		chaveDom := "dom:" + marca.Nome
		if !registrou[chaveDom] {
			encontrou := false
			for _, kw := range marca.PalavrasChave {
				kwLimpa := strings.ReplaceAll(kw, " ", "")
				if len(kwLimpa) < 4 {
					continue
				}
				for _, domVar := range variantesDom {
					if strings.Contains(domVar, kwLimpa) {
						encontrou = true
						break
					}
				}
				if encontrou {
					break
				}
			}
			if encontrou {
				registrou[chaveDom] = true
				achados = append(achados, Achado{
					Regra:     "dominio_lookalike",
					Peso:      25,
					Descricao: fmt.Sprintf("Domínio do remetente (%s) parece imitar \"%s\" (lookalike, hífen extra ou subdomínio enganoso).", domFrom, marca.Nome),
				})
			}
		}
	}

	return auth, achados
}
