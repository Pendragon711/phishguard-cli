package relatorio

import (
	"strings"
	"testing"
)

func TestEscaparTerminal(t *testing.T) {
	entrada := "Oi\x1b[31mVermelho\x1b[0m\r\nLinha\rForjada\x00\x07\x08Fim\x1b]0;titulo\x07"
	saida := EscaparTerminal(entrada)

	if strings.Contains(saida, "\x1b") {
		t.Errorf("sequência ANSI/ESC não foi removida: %q", saida)
	}
	if strings.Contains(saida, "\r") || strings.Contains(saida, "\n") {
		t.Errorf("CR/LF não foi neutralizado: %q", saida)
	}
	for _, ctrl := range []string{"\x00", "\x07", "\x08"} {
		if strings.Contains(saida, ctrl) {
			t.Errorf("caractere de controle %q não foi removido: %q", ctrl, saida)
		}
	}
	if !strings.Contains(saida, "Vermelho") || !strings.Contains(saida, "Fim") {
		t.Errorf("texto legítimo foi perdido: %q", saida)
	}
}

func TestEscaparMarkdown(t *testing.T) {
	entrada := "Teste *negrito* _italico_ `cmd` [link](https://evil.test) <script>|col|\\"
	saida := EscaparMarkdown(entrada)

	proibidos := []string{"<script>", "\x1b", "\r", "\n"}
	for _, p := range proibidos {
		if strings.Contains(saida, p) {
			t.Errorf("sequência insegura %q permaneceu em: %q", p, saida)
		}
	}

	esperados := []string{`\*`, `\_`, "\\`", `\[`, `\]`, `&lt;`, `&gt;`, `\|`, `\\`}
	for _, e := range esperados {
		if !strings.Contains(saida, e) {
			t.Errorf("escape esperado %q não encontrado em: %q", e, saida)
		}
	}
}

func TestEscaparURLENomeAnexo(t *testing.T) {
	urlMal := "hxxps://evil[.]test/\x1b[31mpath\r\n[click](x)"
	anexoMal := "boleto\x1b[32m|falso\r.pdf.exe"

	urlEsc := EscaparMarkdown(urlMal)
	anexoEsc := EscaparMarkdown(anexoMal)

	if strings.Contains(urlEsc, "\x1b") || strings.Contains(urlEsc, "\r") || strings.Contains(urlEsc, "\n") {
		t.Errorf("URL não foi escapada corretamente: %q", urlEsc)
	}
	if !strings.Contains(urlEsc, `\[click\]`) {
		t.Errorf("sintaxe Markdown na URL não foi escapada: %q", urlEsc)
	}
	if strings.Contains(anexoEsc, "\x1b") || strings.Contains(anexoEsc, "\r") || !strings.Contains(anexoEsc, `\|`) {
		t.Errorf("nome de anexo não foi escapado corretamente: %q", anexoEsc)
	}
}
