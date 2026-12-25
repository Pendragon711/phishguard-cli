package analise

import (
	"testing"

	"github.com/Pendragon711/phishguard-cli/internal/email"
)

func TestDominioOrganizacional(t *testing.T) {
	casos := []struct {
		host     string
		esperado string
	}{
		{"mail.empresa.com.br", "empresa.com.br"},
		{"bounce.mta.empresa.com.br", "empresa.com.br"},
		{"nfse.campogrande.ms.gov.br", "campogrande.ms.gov.br"},
		{"portal.campogrande.ms.gov.br", "campogrande.ms.gov.br"},
		{"alerts.service.co.uk", "service.co.uk"},
		{"bounce.sendgrid.net", "sendgrid.net"},
	}

	for _, c := range casos {
		if got := dominioOrganizacional(c.host); got != c.esperado {
			t.Errorf("dominioOrganizacional(%q) = %q; esperado %q", c.host, got, c.esperado)
		}
	}
}

func TestAnalisarRemetenteSubdominiosIrmaos(t *testing.T) {
	msg := &email.EmailParsed{
		From:       email.Endereco{Email: "contato@mail.empresa.com.br"},
		ReplyTo:    []email.Endereco{{Email: "atendimento@suporte.empresa.com.br"}},
		ReturnPath: "<bounce@mta.empresa.com.br>",
	}

	_, achados := AnalisarRemetente(msg)
	for _, a := range achados {
		if a.Regra == "reply_to_diferente" || a.Regra == "return_path_diferente" {
			t.Errorf("não deveria disparar %s para subdomínios irmãos do mesmo domínio organizacional", a.Regra)
		}
	}
}

func TestAnalisarRemetentePesoReturnPath(t *testing.T) {
	msg := &email.EmailParsed{
		From:       email.Endereco{Email: "aviso@empresa.com.br"},
		ReturnPath: "<bounces@em123.sendgrid.net>",
	}

	_, achados := AnalisarRemetente(msg)
	encontrou := false
	for _, a := range achados {
		if a.Regra == "return_path_diferente" {
			encontrou = true
			if a.Peso != 8 {
				t.Errorf("peso de return_path_diferente = %d; esperado 8", a.Peso)
			}
		}
	}
	if !encontrou {
		t.Errorf("esperava achar return_path_diferente para domínio distinto")
	}
}
