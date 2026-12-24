package email

import (
	"fmt"
	"io"
	"mime"
	"net/mail"
	"os"
	"strings"
)

// LimitePadraoBytes define o tamanho máximo aceito para um arquivo .eml (25 MB).
// Evita consumo excessivo de memória diante de arquivos maliciosos.
const LimitePadraoBytes = 25 * 1024 * 1024

// Endereco representa um remetente ou destinatário com nome exibido e e-mail separados.
type Endereco struct {
	Nome  string `json:"nome,omitempty"`
	Email string `json:"email"`
	Bruto string `json:"bruto"`
}

// EmailParsed reúne os headers essenciais e os dados brutos para as próximas etapas.
type EmailParsed struct {
	Arquivo               string      `json:"arquivo"`
	TamanhoBytes          int64       `json:"tamanho_bytes"`
	From                  Endereco    `json:"from"`
	ReplyTo               []Endereco  `json:"reply_to,omitempty"`
	ReturnPath            string      `json:"return_path,omitempty"`
	To                    []Endereco  `json:"to,omitempty"`
	Subject               string      `json:"subject"`
	Date                  string      `json:"date"`
	MessageID             string      `json:"message_id,omitempty"`
	AuthenticationResults []string    `json:"authentication_results,omitempty"`
	Headers               mail.Header `json:"-"`
	CorpoBruto            []byte      `json:"-"`
}

// decodificarMIME traduz headers codificados (ex.: =?UTF-8?B?...?=) para texto legível.
func decodificarMIME(valor string) string {
	valor = strings.TrimSpace(valor)
	if valor == "" {
		return ""
	}
	dec := new(mime.WordDecoder)
	texto, err := dec.DecodeHeader(valor)
	if err != nil {
		return valor
	}
	return texto
}

// parseEndereco converte uma string de header em Endereco (nome + email).
func parseEndereco(valor string) Endereco {
	valor = strings.TrimSpace(valor)
	if valor == "" {
		return Endereco{}
	}
	addr, err := mail.ParseAddress(valor)
	if err != nil {
		return Endereco{Bruto: decodificarMIME(valor), Email: decodificarMIME(valor)}
	}
	return Endereco{
		Nome:  decodificarMIME(addr.Name),
		Email: strings.ToLower(strings.TrimSpace(addr.Address)),
		Bruto: decodificarMIME(valor),
	}
}

// parseListaEnderecos converte headers com múltiplos e-mails (ex.: To, Reply-To).
func parseListaEnderecos(valor string) []Endereco {
	valor = strings.TrimSpace(valor)
	if valor == "" {
		return nil
	}
	addrs, err := mail.ParseAddressList(valor)
	if err != nil {
		return []Endereco{parseEndereco(valor)}
	}
	resultado := make([]Endereco, 0, len(addrs))
	for _, a := range addrs {
		resultado = append(resultado, Endereco{
			Nome:  decodificarMIME(a.Name),
			Email: strings.ToLower(strings.TrimSpace(a.Address)),
			Bruto: a.String(),
		})
	}
	return resultado
}

// CarregarEML lê e faz o parse inicial de um arquivo .eml de forma segura.
func CarregarEML(caminho string) (*EmailParsed, error) {
	info, err := os.Stat(caminho)
	if err != nil {
		return nil, fmt.Errorf("não foi possível acessar o arquivo: %w", err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("o caminho informado é uma pasta, não um arquivo .eml")
	}
	if info.Size() > LimitePadraoBytes {
		return nil, fmt.Errorf("arquivo excede o limite de segurança (%d MB)", LimitePadraoBytes/(1024*1024))
	}

	f, err := os.Open(caminho)
	if err != nil {
		return nil, fmt.Errorf("erro ao abrir arquivo: %w", err)
	}
	defer f.Close()

	// Leitura limitada (+1 byte para garantir que não ultrapassou o teto).
	dados, err := io.ReadAll(io.LimitReader(f, LimitePadraoBytes+1))
	if err != nil {
		return nil, fmt.Errorf("erro ao ler arquivo: %w", err)
	}
	if int64(len(dados)) > LimitePadraoBytes {
		return nil, fmt.Errorf("conteúdo excede o limite de segurança (%d MB)", LimitePadraoBytes/(1024*1024))
	}

	msg, err := mail.ReadMessage(strings.NewReader(string(dados)))
	if err != nil {
		return nil, fmt.Errorf("formato .eml inválido: %w", err)
	}

	corpo, err := io.ReadAll(io.LimitReader(msg.Body, LimitePadraoBytes))
	if err != nil {
		return nil, fmt.Errorf("erro ao ler corpo do e-mail: %w", err)
	}

	returnPath := strings.Trim(strings.TrimSpace(msg.Header.Get("Return-Path")), "<>")

	parsed := &EmailParsed{
		Arquivo:               caminho,
		TamanhoBytes:          int64(len(dados)),
		From:                  parseEndereco(msg.Header.Get("From")),
		ReplyTo:               parseListaEnderecos(msg.Header.Get("Reply-To")),
		ReturnPath:            strings.ToLower(returnPath),
		To:                    parseListaEnderecos(msg.Header.Get("To")),
		Subject:               decodificarMIME(msg.Header.Get("Subject")),
		Date:                  strings.TrimSpace(msg.Header.Get("Date")),
		MessageID:             strings.TrimSpace(msg.Header.Get("Message-ID")),
		AuthenticationResults: msg.Header["Authentication-Results"],
		Headers:               msg.Header,
		CorpoBruto:            corpo,
	}

	return parsed, nil
}
