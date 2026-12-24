package email

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
)

func TestTruncamentoMaxAnexos(t *testing.T) {
	var b strings.Builder
	b.WriteString("MIME-Version: 1.0\r\n")
	b.WriteString("Content-Type: multipart/mixed; boundary=\"bnd\"\r\n\r\n")

	for i := 0; i < MaxAnexos+3; i++ {
		fmt.Fprintf(&b, "--bnd\r\n")
		fmt.Fprintf(&b, "Content-Type: application/octet-stream; name=\"a%d.bin\"\r\n", i)
		fmt.Fprintf(&b, "Content-Disposition: attachment; filename=\"a%d.bin\"\r\n\r\n", i)
		fmt.Fprintf(&b, "dados-%d\r\n", i)
	}
	b.WriteString("--bnd--\r\n")

	out := &ConteudoEML{}
	processarParte("multipart/mixed; boundary=\"bnd\"", "", "", strings.NewReader(b.String()[strings.Index(b.String(), "--bnd"):]), 0, out)
	if len(out.Anexos) != MaxAnexos {
		t.Errorf("esperado %d anexos, obteve %d", MaxAnexos, len(out.Anexos))
	}
	if !out.AnexosTruncados {
		t.Errorf("esperado AnexosTruncados=true")
	}
}

func TestTruncamentoTamanhoParteMIME(t *testing.T) {
	payload := bytes.Repeat([]byte("A"), MaxTamanhoParte+1024)
	out := &ConteudoEML{}
	processarParte(
		"application/octet-stream; name=\"grande.bin\"",
		"",
		"attachment; filename=\"grande.bin\"",
		bytes.NewReader(payload),
		0,
		out,
	)
	if len(out.Anexos) != 1 {
		t.Fatalf("esperado 1 anexo, obteve %d", len(out.Anexos))
	}
	if !out.Anexos[0].Truncado || !out.PartesTruncadas {
		t.Errorf("esperado anexo/parte marcados como truncados")
	}
	if out.Anexos[0].TamanhoBytes != MaxTamanhoParte {
		t.Errorf("esperado tamanho truncado em %d, obteve %d", MaxTamanhoParte, out.Anexos[0].TamanhoBytes)
	}
}
