package analise

import (
	"strings"
	"testing"

	"github.com/Pendragon711/phishguard-cli/internal/email"
)

func buscarRegraAuth(achados []Achado, regra string) (Achado, bool) {
	for _, a := range achados {
		if a.Regra == regra {
			return a, true
		}
	}
	return Achado{}, false
}

func TestParseAuthHeaderComentariosEArc(t *testing.T) {
	raw := "mx.empresa.com.br;\r\n\tarc=pass (i=1 spf=fail dkim=fail dmarc=fail);\r\n\tdkim=pass header.i=\"user(1);x@exemplo.com.br\";\r\n\tspf=pass (sender IP is 203.0.113.10) smtp.mailfrom=exemplo.com.br;\r\n\tdmarc=pass (p=reject dis=none) header.from=exemplo.com.br"
	h := parseAuthHeader(0, raw)
	if h.AuthServ != "mx.empresa.com.br" {
		t.Errorf("authserv_id = %q; esperado mx.empresa.com.br", h.AuthServ)
	}
	if h.SPF != "pass" || h.DKIM != "pass" || h.DMARC != "pass" {
		t.Errorf("vereditos incorretos: spf=%q dkim=%q dmarc=%q", h.SPF, h.DKIM, h.DMARC)
	}
	if strings.Contains(h.Bruto, "\n") || strings.Contains(h.Bruto, "\r") {
		t.Errorf("header dobrado deveria ser normalizado em uma linha: %q", h.Bruto)
	}
}

func TestParseAuthHeaderSemAuthServID(t *testing.T) {
	h := parseAuthHeader(0, "spf=pass; dkim=fail")
	if h.AuthServ != "" {
		t.Errorf("esperava authserv_id vazio, obteve %q", h.AuthServ)
	}
	if h.SPF != "pass" || h.DKIM != "fail" {
		t.Errorf("vereditos incorretos: spf=%q dkim=%q", h.SPF, h.DKIM)
	}
}

func TestMultiplosHeadersContraditoriosSemAuthServ(t *testing.T) {
	msg := &email.EmailParsed{
		From: email.Endereco{Email: "aviso@empresa.com.br"},
		AuthenticationResults: []string{
			"mx.empresa.com.br; spf=fail; dkim=pass; dmarc=fail",
			"mail.fake-relay.xyz; spf=pass; dkim=pass; dmarc=pass",
		},
	}

	auth, achados := AnalisarRemetente(msg)
	if auth.TotalHeaders != 2 {
		t.Fatalf("TotalHeaders = %d; esperado 2", auth.TotalHeaders)
	}
	if auth.SPF != "fail" || auth.DMARC != "fail" {
		t.Errorf("sem --authserv-id deveria priorizar topo: spf=%q dmarc=%q", auth.SPF, auth.DMARC)
	}
	if len(auth.Contradicoes) != 2 {
		t.Errorf("esperava 2 contradições (SPF e DMARC), obteve %d: %v", len(auth.Contradicoes), auth.Contradicoes)
	}
	if a, ok := buscarRegraAuth(achados, "auth_resultados_contraditorios"); !ok || a.Peso != 15 {
		t.Errorf("esperava auth_resultados_contraditorios com peso 15, obteve ok=%v achado=%+v", ok, a)
	}
}

func TestMultiplosHeadersSplitPorMetodoSemFalsoPositivo(t *testing.T) {
	msg := &email.EmailParsed{
		From: email.Endereco{Email: "aviso@empresa.com.br"},
		AuthenticationResults: []string{
			"mx.empresa.com.br; dmarc=pass header.from=empresa.com.br",
			"mx.empresa.com.br; dkim=pass header.d=empresa.com.br",
			"mx.empresa.com.br; spf=pass smtp.mailfrom=empresa.com.br",
		},
	}

	auth, achados := AnalisarRemetenteComOpcoes(msg, "MX.EMPRESA.COM.BR.")
	if auth.TotalHeaders != 3 {
		t.Fatalf("TotalHeaders = %d; esperado 3", auth.TotalHeaders)
	}
	if auth.SPF != "pass" || auth.DKIM != "pass" || auth.DMARC != "pass" {
		t.Errorf("deveria consolidar headers confiáveis por método: spf=%q dkim=%q dmarc=%q", auth.SPF, auth.DKIM, auth.DMARC)
	}
	if len(auth.Contradicoes) != 0 {
		t.Errorf("não deveria haver contradições: %v", auth.Contradicoes)
	}
	if _, ok := buscarRegraAuth(achados, "auth_resultados_contraditorios"); ok {
		t.Errorf("não deveria disparar auth_resultados_contraditorios")
	}
	if _, ok := buscarRegraAuth(achados, "auth_header_nao_confiavel"); ok {
		t.Errorf("não deveria disparar auth_header_nao_confiavel")
	}
}

func TestAuthServIDIgnoraHeaderForjadoNoTopo(t *testing.T) {
	msg := &email.EmailParsed{
		From: email.Endereco{Email: "financeiro@empresa.com.br"},
		AuthenticationResults: []string{
			"forjado.atacante.xyz; spf=pass; dkim=pass; dmarc=pass",
			"mx.empresa.com.br; spf=softfail; dkim=fail; dmarc=fail",
		},
	}

	auth, achados := AnalisarRemetenteComOpcoes(msg, "mx.empresa.com.br")
	if auth.AuthServID != "mx.empresa.com.br" {
		t.Errorf("deveria usar header de mx.empresa.com.br, obteve %q", auth.AuthServID)
	}
	if auth.DMARC != "fail" || auth.DKIM != "fail" || auth.SPF != "softfail" {
		t.Errorf("vereditos incorretos do header confiável: spf=%q dkim=%q dmarc=%q", auth.SPF, auth.DKIM, auth.DMARC)
	}
	if _, ok := buscarRegraAuth(achados, "dmarc_fail"); !ok {
		t.Errorf("esperava dmarc_fail vindo do header confiável")
	}
	if _, ok := buscarRegraAuth(achados, "auth_resultados_contraditorios"); !ok {
		t.Errorf("esperava auth_resultados_contraditorios")
	}
	if a, ok := buscarRegraAuth(achados, "auth_header_nao_confiavel"); !ok || a.Peso != 5 {
		t.Errorf("esperava auth_header_nao_confiavel com peso 5, obteve ok=%v achado=%+v", ok, a)
	}
}

func TestAuthServIDNaoEncontradoNaoConfiaEmPassExterno(t *testing.T) {
	msg := &email.EmailParsed{
		From: email.Endereco{Email: "aviso@empresa.com.br"},
		AuthenticationResults: []string{
			"externo.desconhecido.net; spf=pass; dkim=pass; dmarc=pass",
		},
	}

	auth, achados := AnalisarRemetenteComOpcoes(msg, "mx.empresa.com.br")
	if auth.SPF != "não informado" || auth.DKIM != "não informado" || auth.DMARC != "não informado" {
		t.Errorf("não deveria confiar em veredito externo: spf=%q dkim=%q dmarc=%q", auth.SPF, auth.DKIM, auth.DMARC)
	}
	if a, ok := buscarRegraAuth(achados, "authserv_nao_encontrado"); !ok || a.Peso != 10 {
		t.Errorf("esperava authserv_nao_encontrado com peso 10, obteve ok=%v achado=%+v", ok, a)
	}
	if _, ok := buscarRegraAuth(achados, "auth_header_nao_confiavel"); !ok {
		t.Errorf("esperava auth_header_nao_confiavel")
	}
}

func TestMultiplosDKIMNoMesmoHeaderSemContradicaoCruzada(t *testing.T) {
	msg := &email.EmailParsed{
		From: email.Endereco{Email: "aviso@empresa.com.br"},
		AuthenticationResults: []string{
			"mx.empresa.com.br; dkim=pass header.d=empresa.com.br; dkim=fail header.d=outro.com",
		},
	}

	auth, achados := AnalisarRemetente(msg)
	if len(auth.Contradicoes) != 0 {
		t.Errorf("múltiplos dkim no mesmo header não deveriam gerar contradição cruzada: %v", auth.Contradicoes)
	}
	if _, ok := buscarRegraAuth(achados, "auth_resultados_contraditorios"); ok {
		t.Errorf("não deveria disparar auth_resultados_contraditorios")
	}
}
