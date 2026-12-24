package email

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"os"
	"path/filepath"
	"strings"
)

const (
	MaxTamanhoParte     = 10 << 20 // 10 MB por parte MIME/anexo
	MaxAnexos           = 20
	MaxProfundidadeMIME = 5
)

// Anexo representa metadados e assinatura segura de um anexo lido em memória.
type Anexo struct {
	Nome             string `json:"nome"`
	ContentType      string `json:"content_type"`
	TamanhoBytes     int64  `json:"tamanho_bytes"`
	SHA256           string `json:"sha256"`
	AssinaturaDetect string `json:"assinatura_detectada"`
	Truncado         bool   `json:"truncado,omitempty"`
}

// ConteudoEML guarda texto plano, HTML bruto (nunca renderizado) e anexos em memória.
type ConteudoEML struct {
	TextoPlano      string  `json:"texto_plano"`
	HTML            string  `json:"html"`
	Anexos          []Anexo `json:"anexos"`
	AnexosTruncados bool    `json:"anexos_truncados,omitempty"`
	PartesTruncadas bool    `json:"partes_truncadas,omitempty"`
}

// DetectarAssinaturaBytes identifica formatos básicos pelos primeiros bytes (magic bytes).
func DetectarAssinaturaBytes(cabecalho []byte) string {
	if len(cabecalho) == 0 {
		return "vazio"
	}
	if len(cabecalho) >= 2 && cabecalho[0] == 'M' && cabecalho[1] == 'Z' {
		return "executavel_pe"
	}
	if bytes.HasPrefix(cabecalho, []byte("%PDF-")) {
		return "pdf"
	}
	if bytes.HasPrefix(cabecalho, []byte{0x50, 0x4B, 0x03, 0x04}) || bytes.HasPrefix(cabecalho, []byte{0x50, 0x4B, 0x05, 0x06}) {
		return "zip"
	}
	if bytes.HasPrefix(cabecalho, []byte("Rar!\x1a\x07")) {
		return "rar"
	}
	if bytes.HasPrefix(cabecalho, []byte{0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C}) {
		return "7z"
	}
	lower := bytes.ToLower(bytes.TrimSpace(cabecalho))
	if bytes.HasPrefix(lower, []byte("<!doctype html")) || bytes.HasPrefix(lower, []byte("<html")) || bytes.HasPrefix(lower, []byte("<script")) {
		return "html"
	}
	return "desconhecida"
}

// CarregarConteudoEML extrai corpo texto/HTML e anexos em memória sem gravar nada em disco.
func CarregarConteudoEML(caminho string) (*ConteudoEML, error) {
	f, err := os.Open(caminho)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	// Mesmo limite conservador de leitura total (25 MB) para evitar abuso de memória.
	dados, err := io.ReadAll(io.LimitReader(f, 25<<20))
	if err != nil {
		return nil, err
	}

	msg, err := mail.ReadMessage(bytes.NewReader(dados))
	if err != nil {
		return nil, fmt.Errorf("formato .eml inválido: %w", err)
	}

	conteudo := &ConteudoEML{}
	ct := msg.Header.Get("Content-Type")
	cte := msg.Header.Get("Content-Transfer-Encoding")
	cd := msg.Header.Get("Content-Disposition")

	processarParte(ct, cte, cd, msg.Body, 0, conteudo)
	return conteudo, nil
}

func decodificarTransfer(cte string, r io.Reader) io.Reader {
	switch strings.ToLower(strings.TrimSpace(cte)) {
	case "base64":
		return base64.NewDecoder(base64.StdEncoding, r)
	case "quoted-printable":
		return quotedprintable.NewReader(r)
	default:
		return r
	}
}

func sanitizarNomeAnexo(nome string) string {
	nome = strings.ReplaceAll(nome, `\`, "/")
	nome = filepath.Base(strings.TrimSpace(nome))
	if nome == "." || nome == "/" || nome == "" {
		return "anexo_sem_nome"
	}
	return nome
}

func processarParte(ctHeader, cteHeader, cdHeader string, body io.Reader, depth int, out *ConteudoEML) {
	if depth > MaxProfundidadeMIME {
		out.PartesTruncadas = true
		return
	}

	mediaType := "text/plain"
	params := map[string]string{}
	if strings.TrimSpace(ctHeader) != "" {
		if mt, p, err := mime.ParseMediaType(ctHeader); err == nil {
			mediaType = strings.ToLower(mt)
			params = p
		}
	}

	if strings.HasPrefix(mediaType, "multipart/") {
		boundary := params["boundary"]
		if boundary == "" {
			return
		}
		mr := multipart.NewReader(body, boundary)
		for {
			part, err := mr.NextPart()
			if err == io.EOF {
				break
			}
			if err != nil {
				break
			}
			processarParte(
				part.Header.Get("Content-Type"),
				part.Header.Get("Content-Transfer-Encoding"),
				part.Header.Get("Content-Disposition"),
				part,
				depth+1,
				out,
			)
			_ = part.Close()
		}
		return
	}

	disp := ""
	dispParams := map[string]string{}
	if strings.TrimSpace(cdHeader) != "" {
		if d, p, err := mime.ParseMediaType(cdHeader); err == nil {
			disp = strings.ToLower(d)
			dispParams = p
		}
	}

	nomeArquivo := dispParams["filename"]
	if nomeArquivo == "" {
		nomeArquivo = params["name"]
	}

	dec := decodificarTransfer(cteHeader, body)
	lr := io.LimitReader(dec, MaxTamanhoParte+1)

	ehAnexo := disp == "attachment" || nomeArquivo != "" || (mediaType != "text/plain" && mediaType != "text/html")
	if ehAnexo {
		if len(out.Anexos) >= MaxAnexos {
			out.AnexosTruncados = true
			return
		}
		h := sha256.New()
		var cabecalho bytes.Buffer
		var total int64
		buf := make([]byte, 32*1024)
		truncado := false

		for {
			n, err := lr.Read(buf)
			if n > 0 {
				restante := int64(MaxTamanhoParte) - total
				if int64(n) > restante {
					truncado = true
					out.PartesTruncadas = true
					n = int(restante)
				}
				if n > 0 {
					chunk := buf[:n]
					_, _ = h.Write(chunk)
					if cabecalho.Len() < 64 {
						falta := 64 - cabecalho.Len()
						if falta > len(chunk) {
							falta = len(chunk)
						}
						_, _ = cabecalho.Write(chunk[:falta])
					}
					total += int64(n)
				}
			}
			if truncado || err == io.EOF {
				break
			}
			if err != nil {
				break
			}
		}

		out.Anexos = append(out.Anexos, Anexo{
			Nome:             sanitizarNomeAnexo(nomeArquivo),
			ContentType:      mediaType,
			TamanhoBytes:     total,
			SHA256:           hex.EncodeToString(h.Sum(nil)),
			AssinaturaDetect: DetectarAssinaturaBytes(cabecalho.Bytes()),
			Truncado:         truncado,
		})
		return
	}

	dados, err := io.ReadAll(lr)
	if err != nil && len(dados) == 0 {
		return
	}
	if len(dados) > MaxTamanhoParte {
		dados = dados[:MaxTamanhoParte]
		out.PartesTruncadas = true
	}

	texto := string(dados)
	if mediaType == "text/html" {
		if out.HTML != "" {
			out.HTML += "\n"
		}
		out.HTML += texto
	} else {
		if out.TextoPlano != "" {
			out.TextoPlano += "\n"
		}
		out.TextoPlano += texto
	}
}
