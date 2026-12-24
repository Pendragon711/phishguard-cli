package regras

// EncurtadoresURL lista domínios conhecidos de encurtamento de link.
var EncurtadoresURL = []string{
	"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
	"buff.ly", "rb.gy", "cutt.ly", "shorturl.at", "encurtador.com.br", "migre.me",
}

// ExtensoesPerigosas lista extensões executáveis, scripts, imagens de disco ou HTML.
var ExtensoesPerigosas = []string{
	".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js",
	".jar", ".msi", ".iso", ".img", ".html", ".htm",
}

// ExtensoesCompactadas lista arquivos compactados que merecem atenção com nome de documento.
var ExtensoesCompactadas = []string{".zip", ".rar", ".7z"}

// ExtensoesDocumento lista extensões usadas como isca em dupla extensão (ex.: boleto.pdf.exe).
var ExtensoesDocumento = []string{".pdf", ".doc", ".docx", ".xls", ".xlsx", ".txt", ".rtf"}

// PalavrasIscaDocumento indica nomes típicos de isca em anexos compactados.
var PalavrasIscaDocumento = []string{
	"boleto", "fatura", "nota", "nfe", "nf-e", "comprovante",
	"recibo", "contrato", "extrato", "danfe", "pedido", "holerite", "pix",
}

// TermosUrgencia lista expressões comuns de engenharia social em português.
// Sozinhas não provam phishing, mas adicionam contexto de risco.
var TermosUrgencia = []string{
	"urgente",
	"conta bloqueada",
	"conta suspensa",
	"clique aqui",
	"atualize seus dados",
	"confirme sua senha",
	"boleto vencido",
	"premio",
	"voce ganhou",
	"pix",
	"transferencia",
	"prazo curto",
	"ultimo aviso",
	"acao imediata",
	"24 horas",
}
