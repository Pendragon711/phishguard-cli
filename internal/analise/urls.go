package analise

import (
	"fmt"
	"html"
	"net"
	"net/url"
	"regexp"
	"strings"

	"github.com/Pendragon711/phishguard-cli/internal/regras"
)

const MaxURLs = 100

// URLInfo representa uma URL extraída do corpo texto ou HTML, já desarmada.
type URLInfo struct {
	Defanged  string `json:"defanged"`
	Dominio   string `json:"dominio"`
	TextoLink string `json:"texto_link,omitempty"`
	Origem    string `json:"origem"` // "texto" ou "html"
}

var (
	reURLTexto   = regexp.MustCompile(`(?i)\bhttps?://[^\s<>"'\)\]]+`)
	reAnchorHTML = regexp.MustCompile(`(?is)<a\b[^>]*\bhref\s*=\s*["']([^"']+)["'][^>]*>(.*?)</a>`)
	reTagsHTML   = regexp.MustCompile(`(?s)<[^>]+>`)
	rePareceDom  = regexp.MustCompile(`(?i)(?:https?://)?([a-z0-9-]+(?:\.[a-z0-9-]+)+)`)
)

// DefangURL desarma o esquema (http/https -> hxxp/hxxps) e o domínio (. -> [.]).
func DefangURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		s := strings.ReplaceAll(raw, "https://", "hxxps://")
		s = strings.ReplaceAll(s, "http://", "hxxp://")
		s = strings.ReplaceAll(s, "HTTPS://", "hxxps://")
		s = strings.ReplaceAll(s, "HTTP://", "hxxp://")
		return strings.ReplaceAll(s, ".", "[.]")
	}

	esquema := strings.ToLower(u.Scheme)
	switch esquema {
	case "https":
		esquema = "hxxps"
	case "http":
		esquema = "hxxp"
	}

	host := strings.ReplaceAll(u.Host, ".", "[.]")
	var b strings.Builder
	b.WriteString(esquema)
	b.WriteString("://")
	if u.User != nil {
		b.WriteString(u.User.String())
		b.WriteString("@")
	}
	b.WriteString(host)
	b.WriteString(u.RequestURI())
	if u.Fragment != "" {
		b.WriteString("#")
		b.WriteString(u.Fragment)
	}
	return b.String()
}

// DefangTexto desarma quaisquer URLs http/https embutidas em texto livre (ex.: texto exibido de links HTML).
func DefangTexto(s string) string {
	if s == "" {
		return ""
	}
	return reURLTexto.ReplaceAllStringFunc(s, DefangURL)
}

func extrairHostSeguro(u *url.URL) string {
	return strings.ToLower(strings.TrimSpace(u.Hostname()))
}

func tamanhoSufixoPublico(partes []string) int {
	n := len(partes)
	if n >= 4 && partes[n-1] == "br" && partes[n-2] == "gov" && len(partes[n-3]) == 2 {
		return 3
	}
	if n >= 3 {
		ultimos2 := partes[n-2] + "." + partes[n-1]
		switch ultimos2 {
		case "gov.br", "com.br", "org.br", "net.br", "edu.br", "mil.br",
			"jus.br", "leg.br", "mp.br", "def.br",
			"co.uk", "gov.uk", "org.uk":
			return 2
		}
	}
	return 1
}

func dominioOrganizacional(host string) string {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" {
		return ""
	}
	partes := strings.Split(host, ".")
	n := len(partes)
	if n <= 2 {
		return host
	}
	baseLen := tamanhoSufixoPublico(partes) + 1
	if baseLen >= n {
		return host
	}
	return strings.Join(partes[n-baseLen:], ".")
}

func contarSubdominios(host string) int {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" {
		return 0
	}
	partes := strings.Split(host, ".")
	n := len(partes)
	if n <= 2 {
		return 0
	}
	sub := n - (tamanhoSufixoPublico(partes) + 1)
	if sub < 0 {
		return 0
	}
	return sub
}

func limparTextoHTML(s string) string {
	s = reTagsHTML.ReplaceAllString(s, " ")
	s = html.UnescapeString(s)
	return strings.Join(strings.Fields(s), " ")
}

// AnalisarURLs extrai até MaxURLs únicas do corpo texto e HTML (como texto puro),
// desarma cada URL e o texto exibido, e gera achados deduplicados com código, peso e motivo em PT-BR.
func AnalisarURLs(textoPlano, htmlBody string) ([]URLInfo, []Achado, bool) {
	type candidata struct {
		raw       string
		textoLink string
		origem    string
	}

	var candidatas []candidata
	truncado := false
	indicePorURL := make(map[string]int)

	adicionar := func(raw, textoLink, origem string) {
		raw = strings.TrimRight(strings.TrimSpace(raw), ".,;:")
		if raw == "" {
			return
		}
		lower := strings.ToLower(raw)
		if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
			return
		}
		if idx, existe := indicePorURL[lower]; existe {
			if candidatas[idx].textoLink == "" && textoLink != "" {
				candidatas[idx].textoLink = textoLink
				candidatas[idx].origem = origem
			}
			return
		}
		if len(candidatas) >= MaxURLs {
			truncado = true
			return
		}
		indicePorURL[lower] = len(candidatas)
		candidatas = append(candidatas, candidata{
			raw:       raw,
			textoLink: textoLink,
			origem:    origem,
		})
	}

	// 1. Links HTML <a href="...">texto</a> (apenas regex textual, sem renderizar)
	for _, m := range reAnchorHTML.FindAllStringSubmatch(htmlBody, -1) {
		if len(m) < 3 {
			continue
		}
		href := html.UnescapeString(m[1])
		texto := limparTextoHTML(m[2])
		adicionar(href, texto, "html")
	}

	// 2. URLs em texto plano (se já veio no HTML, não duplica na exibição)
	for _, u := range reURLTexto.FindAllString(textoPlano, -1) {
		adicionar(u, "", "texto")
	}

	// 3. URLs soltas dentro do corpo HTML (ex.: <p>https://...</p> sem tag <a>)
	if htmlBody != "" {
		htmlSemLinks := reAnchorHTML.ReplaceAllString(htmlBody, " ")
		textoDoHTML := limparTextoHTML(htmlSemLinks)
		for _, u := range reURLTexto.FindAllString(textoDoHTML, -1) {
			adicionar(u, "", "html")
		}
	}

	var infos []URLInfo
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

	for _, c := range candidatas {
		u, err := url.Parse(c.raw)
		if err != nil {
			continue
		}
		host := extrairHostSeguro(u)
		defanged := DefangURL(c.raw)

		infos = append(infos, URLInfo{
			Defanged:  defanged,
			Dominio:   host,
			TextoLink: DefangTexto(c.textoLink),
			Origem:    c.origem,
		})

		if host == "" {
			continue
		}

		if u.User != nil || strings.Contains(c.raw, "@") {
			if idx := strings.Index(c.raw, "://"); idx != -1 {
				resto := c.raw[idx+3:]
				if barra := strings.Index(resto, "/"); barra != -1 {
					resto = resto[:barra]
				}
				if strings.Contains(resto, "@") {
					addAchado("url_arroba", host, 25,
						fmt.Sprintf("URL contém '@' na parte do endereço (%s), técnica comum para mascarar o destino real.", defanged))
				}
			}
		}

		if ip := net.ParseIP(host); ip != nil {
			addAchado("url_ip_literal", host, 25,
				fmt.Sprintf("URL usa endereço IP literal (%s) em vez de domínio.", defanged))
		}

		if porta := u.Port(); porta != "" && porta != "80" && porta != "443" {
			addAchado("url_porta_estranha", host+":"+porta, 15,
				fmt.Sprintf("URL usa porta incomum (:%s) em %s.", porta, defanged))
		}

		if strings.Contains(host, "xn--") {
			addAchado("url_punycode", host, 25,
				fmt.Sprintf("Domínio da URL usa punycode (%s), técnica comum para imitar caracteres parecidos.", defanged))
		}

		if net.ParseIP(host) == nil && contarSubdominios(host) >= 3 {
			addAchado("url_muitos_subdominios", host, 15,
				fmt.Sprintf("URL possui excesso de subdomínios (%s), técnica comum para esconder o domínio real.", defanged))
		}

		for _, enc := range regras.EncurtadoresURL {
			if host == enc || strings.HasSuffix(host, "."+enc) {
				addAchado("url_encurtada", enc, 15,
					fmt.Sprintf("URL usa serviço encurtador (%s): %s.", enc, defanged))
				break
			}
		}

		if c.textoLink != "" {
			if m := rePareceDom.FindStringSubmatch(c.textoLink); len(m) == 2 {
				domTexto := strings.ToLower(m[1])
				if !MesmoDominioOuSubdominio(domTexto, host) {
					addAchado("url_texto_diferente_destino", host, 30,
						fmt.Sprintf("Texto do link exibe \"%s\", mas aponta para domínio diferente (%s).", domTexto, defanged))
				}
			}
		}

		variantesDom := variantesHomoglifos(host)
		for _, marca := range regras.MarcasConhecidas {
			if DominioOficial(host, marca.DominiosOficiais) {
				continue
			}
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
				addAchado("url_lookalike", marca.Nome, 25,
					fmt.Sprintf("Domínio da URL (%s) parece imitar \"%s\" (lookalike, hífen extra ou subdomínio enganoso).", defanged, marca.Nome))
			}
		}
	}

	return infos, achados, truncado
}
