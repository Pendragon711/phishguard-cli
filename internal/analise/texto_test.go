package analise

import (
	"testing"
)

func TestAnalisarTextoSemSinais(t *testing.T) {
	termos, achados := AnalisarTexto("Reunião semanal", "Oi, podemos revisar o relatório amanhã às 10h?", "")
	if len(termos) != 0 || len(achados) != 0 {
		t.Errorf("texto normal não deveria gerar achados: termos=%v achados=%+v", termos, achados)
	}
}

func TestAnalisarTextoComUrgenciaDeduplicado(t *testing.T) {
	assunto := "URGENTE: Último aviso"
	corpo := "Sua conta bloqueada! Clique aqui em até 24 horas e confirme sua senha. URGENTE!"
	termos, achados := AnalisarTexto(assunto, corpo, "")
	if len(termos) < 4 {
		t.Errorf("esperava ao menos 4 termos únicos, obteve %d: %v", len(termos), termos)
	}
	if len(achados) != 1 || achados[0].Regra != "sinais_urgencia_texto" {
		t.Errorf("esperado 1 achado consolidado sinais_urgencia_texto, obteve %+v", achados)
	}
	if achados[0].Peso != 15 {
		t.Errorf("esperado peso máximo de urgência 15, obteve %d", achados[0].Peso)
	}
}
