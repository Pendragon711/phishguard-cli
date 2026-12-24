package analise

import (
	"strings"
	"testing"

	"github.com/Pendragon711/phishguard-cli/internal/email"
	"github.com/Pendragon711/phishguard-cli/internal/regras"
)

func temRegra(achados []Achado, regra string) bool {
	for _, a := range achados {
		if a.Regra == regra {
			return true
		}
	}
	return false
}

func TestAnalisarRemetenteLegitimo(t *testing.T) {
	msg, err := email.CarregarEML("../../testdata/legitimo.eml")
	if err != nil {
		t.Fatalf("erro ao carregar: %v", err)
	}
	auth, achados := AnalisarRemetente(msg)
	if auth.SPF != "pass" || auth.DKIM != "pass" || auth.DMARC != "pass" {
		t.Errorf("auth inesperada: %+v", auth)
	}
	if len(achados) != 0 {
		t.Errorf("esperado 0 achados no legítimo, obteve %d: %+v", len(achados), achados)
	}
}

func TestAnalisarRemetenteLookalike(t *testing.T) {
	msg, err := email.CarregarEML("../../testdata/lookalike.eml")
	if err != nil {
		t.Fatalf("erro ao carregar: %v", err)
	}
	_, achados := AnalisarRemetente(msg)
	obrigatorias := []string{
		"dmarc_fail",
		"spf_fail",
		"reply_to_diferente",
		"return_path_diferente",
		"tld_suspeito",
		"marca_no_nome_exibido",
		"dominio_lookalike",
	}
	for _, r := range obrigatorias {
		if !temRegra(achados, r) {
			t.Errorf("regra esperada não disparou: %s (achados: %+v)", r, achados)
		}
	}
	somaBruta, scoreFinal := CalcularScore(achados)
	if somaBruta <= 100 || scoreFinal != 100 {
		t.Errorf("esperado somaBruta > 100 e scoreFinal == 100, obteve %d / %d", somaBruta, scoreFinal)
	}
}

func TestAnalisarRemetenteSemAuth(t *testing.T) {
	msg, err := email.CarregarEML("../../testdata/sem_auth.eml")
	if err != nil {
		t.Fatalf("erro ao carregar: %v", err)
	}
	auth, _ := AnalisarRemetente(msg)
	if auth.SPF != "não informado" || auth.DKIM != "não informado" || auth.DMARC != "não informado" {
		t.Errorf("esperado não informado, obteve: %+v", auth)
	}
	if auth.HeaderUsado != "" {
		t.Errorf("esperado HeaderUsado vazio, obteve: %s", auth.HeaderUsado)
	}
}

func TestAnalisarRemetenteAuthForjado(t *testing.T) {
	msg, err := email.CarregarEML("../../testdata/auth_forjado.eml")
	if err != nil {
		t.Fatalf("erro ao carregar: %v", err)
	}
	auth, achados := AnalisarRemetente(msg)
	if auth.SPF != "pass" || !strings.Contains(auth.HeaderUsado, "mail.1tau-login.xyz") {
		t.Errorf("esperado usar header do topo (mais recente), obteve: %+v", auth)
	}
	if auth.Aviso == "" {
		t.Errorf("esperado aviso de header não verificado")
	}
	if !temRegra(achados, "dominio_lookalike") {
		t.Errorf("dominio_lookalike deveria disparar mesmo com pass forjado")
	}
}

func TestReplyToSubdominioNaoGeraFalsoPositivo(t *testing.T) {
	msg := &email.EmailParsed{
		From:    email.Endereco{Email: "suporte@empresa.com.br"},
		ReplyTo: []email.Endereco{{Email: "atendimento@mail.empresa.com.br"}},
	}
	_, achados := AnalisarRemetente(msg)
	if temRegra(achados, "reply_to_diferente") {
		t.Errorf("Reply-To em subdomínio não deveria disparar reply_to_diferente")
	}
}

func TestGovBrGenericoNaoEOficialReceita(t *testing.T) {
	for _, m := range regras.MarcasConhecidas {
		if m.Nome == "Receita Federal" {
			if DominioOficial("portal.gov.br", m.DominiosOficiais) {
				t.Errorf("gov.br genérico não deveria ser oficial para Receita Federal")
			}
			if !DominioOficial("receita.fazenda.gov.br", m.DominiosOficiais) {
				t.Errorf("receita.fazenda.gov.br deveria ser oficial para Receita Federal")
			}
		}
	}
}

func TestDeduplicacaoMesmaMarca(t *testing.T) {
	msg := &email.EmailParsed{
		From: email.Endereco{
			Nome:  "Mercado Pago e Mercado Livre Oficial",
			Email: "alerta@mercadopago-mercadolivre.com",
		},
	}

	_, achados := AnalisarRemetente(msg)

	contNome := 0
	contDom := 0
	pesoNome := 0
	pesoDom := 0
	for _, a := range achados {
		if a.Regra == "marca_no_nome_exibido" {
			contNome++
			pesoNome += a.Peso
		}
		if a.Regra == "dominio_lookalike" {
			contDom++
			pesoDom += a.Peso
		}
	}

	if contNome != 1 {
		t.Errorf("esperado 1 achado marca_no_nome_exibido para a mesma marca, obteve %d (achados: %+v)", contNome, achados)
	}
	if contDom != 1 {
		t.Errorf("esperado 1 achado dominio_lookalike para a mesma marca, obteve %d (achados: %+v)", contDom, achados)
	}
	if pesoNome != 25 || pesoDom != 25 {
		t.Errorf("peso duplicado: marca_no_nome_exibido=%d, dominio_lookalike=%d", pesoNome, pesoDom)
	}
}
