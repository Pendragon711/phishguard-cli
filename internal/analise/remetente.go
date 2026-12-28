package analise

import (
	"fmt"
	"strings"

	"github.com/Pendragon711/phishguard-cli/internal/email"
	"github.com/Pendragon711/phishguard-cli/internal/regras"
)

type AuthHeaderInfo struct {
	Indice    int    `json:"indice"`
	AuthServ  string `json:"authserv_id,omitempty"`
	SPF       string `json:"spf,omitempty"`
	DKIM      string `json:"dkim,omitempty"`
	DMARC     string `json:"dmarc,omitempty"`
	Bruto     string `json:"bruto"`
	Confiavel bool   `json:"confiavel,omitempty"`
}

type Autenticacao struct {
	SPF                   string           `json:"spf"`
	DKIM                  string           `json:"dkim"`
	DMARC                 string           `json:"dmarc"`
	AuthServID            string           `json:"authserv_id,omitempty"`
	AuthServIDConfigurado string           `json:"authserv_id_configurado,omitempty"`
	TotalHeaders          int              `json:"total_headers,omitempty"`
	HeadersAnalisados     []AuthHeaderInfo `json:"headers_analisados,omitempty"`
	Contradicoes          []string         `json:"contradicoes,omitempty"`
	HeaderUsado           string           `json:"header_usado,omitempty"`
	Aviso                 string           `json:"aviso"`
}

type Achado struct {
	Regra     string `json:"regra"`
	Peso      int    `json:"peso"`
	Descricao string `json:"descricao"`
	MITRE     string `json:"mitre,omitempty"`
}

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

func normalizarAuthServID(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	return strings.TrimSuffix(s, ".")
}

func removerComentariosAuth(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	profundidade := 0
	emAspas := false
	escapado := false

	for i := 0; i < len(s); i++ {
		c := s[i]
		if escapado {
			if profundidade == 0 {
				b.WriteByte(c)
			}
			escapado = false
			continue
		}
		if c == 92 { // backslash
			if profundidade == 0 {
				b.WriteByte(c)
			}
			escapado = true
			continue
		}
		if c == 34 && profundidade == 0 { // aspa dupla
			emAspas = !emAspas
			b.WriteByte(c)
			continue
		}
		if !emAspas {
			if c == 40 { // (
				profundidade++
				b.WriteByte(32)
				continue
			}
			if c == 41 && profundidade > 0 { // )
				profundidade--
				continue
			}
		}
		if profundidade == 0 {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func dividirPorPontoEVirgula(s string) []string {
	var partes []string
	inicio := 0
	emAspas := false
	escapado := false

	for i := 0; i < len(s); i++ {
		c := s[i]
		if escapado {
			escapado = false
			continue
		}
		if c == 92 { // backslash
			escapado = true
			continue
		}
		if c == 34 { // aspa dupla
			emAspas = !emAspas
			continue
		}
		if c == 59 && !emAspas { // ;
			partes = append(partes, s[inicio:i])
			inicio = i + 1
		}
	}
	partes = append(partes, s[inicio:])
	return partes
}

func parseClausulaAuth(clausula string) (string, string, bool) {
	c := strings.TrimSpace(clausula)
	if c == "" {
		return "", "", false
	}
	idxEq := strings.IndexByte(c, 61) // =
	if idxEq <= 0 {
		return "", "", false
	}
	metodo := strings.ToLower(strings.TrimSpace(c[:idxEq]))
	if strings.ContainsAny(metodo, " \t\r\n") {
		return "", "", false
	}
	resto := strings.TrimSpace(c[idxEq+1:])
	if resto == "" {
		return "", "", false
	}
	fim := 0
	for fim < len(resto) {
		ch := resto[fim]
		if (ch >= 97 && ch <= 122) || (ch >= 65 && ch <= 90) {
			fim++
		} else {
			break
		}
	}
	if fim == 0 {
		return "", "", false
	}
	if fim < len(resto) && resto[fim] != 32 && resto[fim] != 9 && resto[fim] != 13 && resto[fim] != 10 {
		return "", "", false
	}
	return metodo, strings.ToLower(resto[:fim]), true
}

func parseAuthHeader(indice int, bruto string) AuthHeaderInfo {
	limpo := strings.Join(strings.Fields(bruto), " ")
	info := AuthHeaderInfo{
		Indice: indice,
		Bruto:  limpo,
	}
	if limpo == "" {
		return info
	}

	semComentarios := removerComentariosAuth(limpo)
	clausulas := dividirPorPontoEVirgula(semComentarios)
	if len(clausulas) == 0 {
		return info
	}

	inicioMetodos := 0
	primeira := strings.TrimSpace(clausulas[0])
	if primeira != "" {
		if _, _, pareceMetodo := parseClausulaAuth(primeira); !pareceMetodo {
			campos := strings.Fields(primeira)
			if len(campos) > 0 && !strings.Contains(campos[0], "=") {
				info.AuthServ = normalizarAuthServID(campos[0])
			}
			inicioMetodos = 1
		}
	}

	for _, cl := range clausulas[inicioMetodos:] {
		metodo, valor, ok := parseClausulaAuth(cl)
		if !ok {
			continue
		}
		switch metodo {
		case "spf":
			if info.SPF == "" {
				info.SPF = valor
			}
		case "dkim":
			if info.DKIM == "" {
				info.DKIM = valor
			}
		case "dmarc":
			if info.DMARC == "" {
				info.DMARC = valor
			}
		}
	}

	return info
}

func polaridadeAuth(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "pass":
		return "pass"
	case "fail", "softfail":
		return "fail"
	default:
		return ""
	}
}

func labelAuthServ(s string) string {
	if s == "" {
		return "não identificado"
	}
	return s
}

func detectarContradicoes(headers []AuthHeaderInfo) []string {
	mecanismos := []struct {
		nome  string
		obter func(AuthHeaderInfo) string
	}{
		{"SPF", func(h AuthHeaderInfo) string { return h.SPF }},
		{"DKIM", func(h AuthHeaderInfo) string { return h.DKIM }},
		{"DMARC", func(h AuthHeaderInfo) string { return h.DMARC }},
	}

	var contradicoes []string
	for _, mec := range mecanismos {
		var pos, neg *AuthHeaderInfo
		for i := range headers {
			h := &headers[i]
			switch polaridadeAuth(mec.obter(*h)) {
			case "pass":
				if pos == nil {
					pos = h
				}
			case "fail":
				if neg == nil {
					neg = h
				}
			}
		}
		if pos != nil && neg != nil {
			contradicoes = append(contradicoes, fmt.Sprintf(
				"%s contraditório entre headers: [%d] %s=%s vs [%d] %s=%s",
				mec.nome,
				pos.Indice, labelAuthServ(pos.AuthServ), mec.obter(*pos),
				neg.Indice, labelAuthServ(neg.AuthServ), mec.obter(*neg),
			))
		}
	}
	return contradicoes
}

func AnalisarAutenticacao(msg *email.EmailParsed) Autenticacao {
	return AnalisarAutenticacaoComOpcoes(msg, "")
}

func AnalisarAutenticacaoComOpcoes(msg *email.EmailParsed, authServIDConfiavel string) Autenticacao {
	esperado := normalizarAuthServID(authServIDConfiavel)
	auth := Autenticacao{
		SPF:                   "não informado",
		DKIM:                  "não informado",
		DMARC:                 "não informado",
		AuthServIDConfigurado: esperado,
		Aviso:                 "Valor declarado no header (não verificado offline; pode ser forjado pelo remetente).",
	}

	if len(msg.AuthenticationResults) == 0 {
		return auth
	}

	auth.HeadersAnalisados = make([]AuthHeaderInfo, 0, len(msg.AuthenticationResults))
	for i, raw := range msg.AuthenticationResults {
		h := parseAuthHeader(i, raw)
		if esperado != "" && h.AuthServ == esperado {
			h.Confiavel = true
		}
		auth.HeadersAnalisados = append(auth.HeadersAnalisados, h)
	}
	auth.TotalHeaders = len(auth.HeadersAnalisados)
	auth.Contradicoes = detectarContradicoes(auth.HeadersAnalisados)

	if esperado == "" {
		sel := auth.HeadersAnalisados[0]
		auth.HeaderUsado = sel.Bruto
		auth.AuthServID = sel.AuthServ
		if sel.SPF != "" {
			auth.SPF = sel.SPF
		}
		if sel.DKIM != "" {
			auth.DKIM = sel.DKIM
		}
		if sel.DMARC != "" {
			auth.DMARC = sel.DMARC
		}
		return auth
	}

	encontrouConfiavel := false
	for _, h := range auth.HeadersAnalisados {
		if !h.Confiavel {
			continue
		}
		if !encontrouConfiavel {
			encontrouConfiavel = true
			auth.HeaderUsado = h.Bruto
			auth.AuthServID = h.AuthServ
		}
		if auth.SPF == "não informado" && h.SPF != "" {
			auth.SPF = h.SPF
		}
		if auth.DKIM == "não informado" && h.DKIM != "" {
			auth.DKIM = h.DKIM
		}
		if auth.DMARC == "não informado" && h.DMARC != "" {
			auth.DMARC = h.DMARC
		}
	}

	if !encontrouConfiavel {
		auth.Aviso = fmt.Sprintf("Nenhum header Authentication-Results corresponde ao authserv-id confiável (%s); valores não confiáveis foram ignorados.", esperado)
	}

	return auth
}

func AnalisarRemetente(msg *email.EmailParsed) (Autenticacao, []Achado) {
	return AnalisarRemetenteComOpcoes(msg, "")
}

func AnalisarRemetenteComOpcoes(msg *email.EmailParsed, authServIDConfiavel string) (Autenticacao, []Achado) {
	auth := AnalisarAutenticacaoComOpcoes(msg, authServIDConfiavel)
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
	if len(auth.Contradicoes) > 0 {
		achados = append(achados, Achado{
			Regra:     "auth_resultados_contraditorios",
			Peso:      15,
			Descricao: fmt.Sprintf("Múltiplos headers Authentication-Results apresentam resultados contraditórios (%s). Pode indicar injeção de header ou encaminhamento entre múltiplos relays.", strings.Join(auth.Contradicoes, "; ")),
		})
	}
	if auth.AuthServIDConfigurado != "" && auth.TotalHeaders > 0 {
		if auth.HeaderUsado == "" {
			achados = append(achados, Achado{
				Regra:     "authserv_nao_encontrado",
				Peso:      10,
				Descricao: fmt.Sprintf("Nenhum header Authentication-Results corresponde ao authserv-id confiável (%s).", auth.AuthServIDConfigurado),
			})
		}
		naoConfiaveis := 0
		for _, h := range auth.HeadersAnalisados {
			if !h.Confiavel {
				naoConfiaveis++
			}
		}
		if naoConfiaveis > 0 {
			achados = append(achados, Achado{
				Regra:     "auth_header_nao_confiavel",
				Peso:      5,
				Descricao: fmt.Sprintf("Encontrados %d header(s) Authentication-Results com authserv-id diferente de %q (ignorados no veredito principal; podem vir de relays anteriores ou injeção).", naoConfiaveis, auth.AuthServIDConfigurado),
			})
		}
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
