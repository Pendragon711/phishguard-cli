package analise

import (
	"testing"

	"github.com/Pendragon711/phishguard-cli/internal/email"
)

func TestAnalisarAnexosVazio(t *testing.T) {
	if achados := AnalisarAnexos(nil); len(achados) != 0 {
		t.Errorf("esperado 0 achados sem anexos, obteve %+v", achados)
	}
}

func TestAnalisarAnexoPDFLegitimo(t *testing.T) {
	anexos := []email.Anexo{
		{
			Nome:             "relatorio_mensal.pdf",
			ContentType:      "application/pdf",
			TamanhoBytes:     1024,
			SHA256:           "abc",
			AssinaturaDetect: "pdf",
		},
	}
	if achados := AnalisarAnexos(anexos); len(achados) != 0 {
		t.Errorf("PDF legítimo não deveria gerar achados: %+v", achados)
	}
}

func TestAnalisarAnexosPerigosos(t *testing.T) {
	anexos := []email.Anexo{
		{Nome: "boleto.pdf.exe", ContentType: "application/pdf", TamanhoBytes: 512, AssinaturaDetect: "executavel_pe"},
		{Nome: "fatura_aberta.zip", ContentType: "application/zip", TamanhoBytes: 256, AssinaturaDetect: "zip"},
		{Nome: "comprovante.pdf", ContentType: "application/pdf", TamanhoBytes: 256, AssinaturaDetect: "executavel_pe"},
	}

	achados := AnalisarAnexos(anexos)
	for _, r := range []string{"anexo_dupla_extensao", "anexo_compactado_isca", "anexo_assinatura_suspeita"} {
		if !temRegra(achados, r) {
			t.Errorf("regra esperada não disparou: %s (achados: %+v)", r, achados)
		}
	}
}
