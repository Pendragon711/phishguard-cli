package regras

// Marca define uma empresa/serviço conhecido e seus domínios oficiais.
// Para adicionar novas marcas, basta incluir um item nesta lista.
type Marca struct {
	Nome             string
	PalavrasChave    []string // Termos em minúsculo e sem acento para buscar no nome exibido/domínio
	DominiosOficiais []string // Domínios legítimos conhecidos (incluindo subdomínios)
}

// MarcasConhecidas reúne bancos e serviços comuns no Brasil e no mundo.
var MarcasConhecidas = []Marca{
	{Nome: "Itaú", PalavrasChave: []string{"itau"}, DominiosOficiais: []string{"itau.com.br", "itau-unibanco.com.br"}},
	{Nome: "Bradesco", PalavrasChave: []string{"bradesco"}, DominiosOficiais: []string{"bradesco.com.br", "banco.bradesco"}},
	{Nome: "Banco do Brasil", PalavrasChave: []string{"banco do brasil", "bb.com.br"}, DominiosOficiais: []string{"bb.com.br"}},
	{Nome: "Caixa", PalavrasChave: []string{"caixa economica", "caixa.gov"}, DominiosOficiais: []string{"caixa.gov.br"}},
	{Nome: "Nubank", PalavrasChave: []string{"nubank", "nu pagamentos"}, DominiosOficiais: []string{"nubank.com.br", "nu.com.br"}},
	{Nome: "Mercado Pago", PalavrasChave: []string{"mercado pago", "mercadopago", "mercado livre", "mercadolivre"}, DominiosOficiais: []string{"mercadopago.com.br", "mercadolivre.com.br", "mercadopago.com", "mercadolivre.com"}},
	{Nome: "Correios", PalavrasChave: []string{"correios"}, DominiosOficiais: []string{"correios.com.br"}},
	{Nome: "Receita Federal", PalavrasChave: []string{"receita federal"}, DominiosOficiais: []string{"receita.fazenda.gov.br", "rfb.gov.br"}},
	{Nome: "Microsoft", PalavrasChave: []string{"microsoft", "office 365", "outlook"}, DominiosOficiais: []string{"microsoft.com", "microsoftonline.com", "office.com", "outlook.com", "live.com"}},
	{Nome: "Google", PalavrasChave: []string{"google", "gmail"}, DominiosOficiais: []string{"google.com", "gmail.com", "google.com.br"}},
	{Nome: "Amazon", PalavrasChave: []string{"amazon"}, DominiosOficiais: []string{"amazon.com", "amazon.com.br", "aws.amazon.com"}},
	{Nome: "Netflix", PalavrasChave: []string{"netflix"}, DominiosOficiais: []string{"netflix.com"}},
	{Nome: "PayPal", PalavrasChave: []string{"paypal"}, DominiosOficiais: []string{"paypal.com", "paypal.com.br"}},
}

// TLDsSuspeitos lista terminações frequentemente abusadas em campanhas de phishing.
// Removidos ".info" e ".support" por aparecerem com frequência em serviços legítimos.
var TLDsSuspeitos = []string{
	".xyz", ".top", ".click", ".zip", ".mov", ".gq", ".tk", ".ml", ".cf", ".ga", ".rest", ".buzz",
}
