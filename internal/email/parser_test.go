package email

import (
	"strings"
	"testing"
)

func TestCarregarEMLLegitimo(t *testing.T) {
	msg, err := CarregarEML("../../testdata/legitimo.eml")
	if err != nil {
		t.Fatalf("erro inesperado: %v", err)
	}
	if msg.From.Email != "suporte@empresa-exemplo.com.br" {
		t.Errorf("From inesperado: %s", msg.From.Email)
	}
	if !strings.Contains(msg.Subject, "Manutenção") {
		t.Errorf("Subject não decodificado: %s", msg.Subject)
	}
	if len(msg.AuthenticationResults) != 1 {
		t.Errorf("esperado 1 Authentication-Results, obteve %d", len(msg.AuthenticationResults))
	}
}

func TestCarregarEMLSemAuth(t *testing.T) {
	msg, err := CarregarEML("../../testdata/sem_auth.eml")
	if err != nil {
		t.Fatalf("erro inesperado: %v", err)
	}
	if len(msg.AuthenticationResults) != 0 {
		t.Errorf("esperado 0 Authentication-Results, obteve %d", len(msg.AuthenticationResults))
	}
}

func TestCarregarEMLAuthMultiplo(t *testing.T) {
	msg, err := CarregarEML("../../testdata/auth_forjado.eml")
	if err != nil {
		t.Fatalf("erro inesperado: %v", err)
	}
	if len(msg.AuthenticationResults) != 2 {
		t.Fatalf("esperado 2 Authentication-Results, obteve %d", len(msg.AuthenticationResults))
	}
	if !strings.Contains(msg.AuthenticationResults[0], "mail.1tau-login.xyz") {
		t.Errorf("primeiro header deveria ser o do topo (mais recente), obteve: %s", msg.AuthenticationResults[0])
	}
}
