package relatorio

import (
	"regexp"
	"strings"
	"unicode"
)

var reANSI = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07]*(\x07|\x1b\x5c)`)

func EscaparTerminal(s string) string {
	s = reANSI.ReplaceAllString(s, "")
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")

	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if unicode.IsControl(r) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func EscaparMarkdown(s string) string {
	s = EscaparTerminal(s)
	substituicoes := strings.NewReplacer(
		"\x5c", "\x5c\x5c",
		"\x60", "\x5c\x60",
		"*", "\x5c*",
		"_", "\x5c_",
		"[", "\x5c[",
		"]", "\x5c]",
		"<", "&lt;",
		">", "&gt;",
		"|", "\x5c|",
	)
	return substituicoes.Replace(s)
}
