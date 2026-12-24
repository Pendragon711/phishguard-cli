package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Pendragon711/phishguard-cli/internal/relatorio"
)

func copiarArquivoTeste(t *testing.T, origem, destino string) {
	t.Helper()
	dados, err := os.ReadFile(origem)
	if err != nil {
		t.Fatalf("erro ao ler %s: %v", origem, err)
	}
	if err := os.WriteFile(destino, dados, 0644); err != nil {
		t.Fatalf("erro ao gravar %s: %v", destino, err)
	}
}

func TestAnalisarPastaComInvalidoEOrdenacao(t *testing.T) {
	dir := t.TempDir()
	copiarArquivoTeste(t, "../../testdata/legitimo.eml", filepath.Join(dir, "01_legitimo.eml"))
	copiarArquivoTeste(t, "../../testdata/phishing_url.eml", filepath.Join(dir, "02_phishing.eml"))
	copiarArquivoTeste(t, "../../testdata/anexo_perigoso.eml", filepath.Join(dir, "03_anexo.eml"))
	if err := os.WriteFile(filepath.Join(dir, "04_invalido.eml"), []byte("isto nao e um eml valido"), 0644); err != nil {
		t.Fatalf("erro ao criar arquivo inválido: %v", err)
	}
	// Symlink deve ser ignorado
	_ = os.Symlink(filepath.Join(dir, "01_legitimo.eml"), filepath.Join(dir, "05_link.eml"))

	var out, errBuf bytes.Buffer
	code := executar([]string{"analisar", "--json", dir}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("esperado exit code 0, obteve %d (stderr: %s)", code, errBuf.String())
	}

	var res relatorio.RelatorioPasta
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatalf("JSON inválido: %v", err)
	}
	if res.TotalAnalisados != 3 {
		t.Errorf("esperado 3 válidos (ignorando symlink e inválido), obteve %d", res.TotalAnalisados)
	}
	if res.TotalErros != 1 {
		t.Errorf("esperado 1 erro isolado, obteve %d", res.TotalErros)
	}
	if res.Resultados[0].ScoreFinal < res.Resultados[1].ScoreFinal || res.Resultados[1].ScoreFinal < res.Resultados[2].ScoreFinal {
		t.Errorf("resultados não estão ordenados do maior score para o menor: %d, %d, %d",
			res.Resultados[0].ScoreFinal, res.Resultados[1].ScoreFinal, res.Resultados[2].ScoreFinal)
	}
	if !strings.Contains(res.Erros[0].Arquivo, "04_invalido.eml") {
		t.Errorf("arquivo inválido inesperado na lista de erros: %+v", res.Erros)
	}
}

func TestErroArquivoInexistente(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := executar([]string{"analisar", "nao_existe.eml"}, &out, &errBuf)
	if code == 0 {
		t.Errorf("esperado exit code diferente de zero")
	}
	if !strings.Contains(errBuf.String(), "não encontrado") {
		t.Errorf("mensagem de erro inesperada: %s", errBuf.String())
	}
}

func TestSaidaRecusaSobrescritaESymlink(t *testing.T) {
	dir := t.TempDir()

	// 1. Arquivo já existente não deve ser sobrescrito
	existente := filepath.Join(dir, "ja_existe.md")
	original := "CONTEUDO_ORIGINAL"
	if err := os.WriteFile(existente, []byte(original), 0600); err != nil {
		t.Fatalf("erro ao criar arquivo existente: %v", err)
	}
	var out, errBuf bytes.Buffer
	code := executar([]string{"analisar", "--saida", existente, "../../testdata/legitimo.eml"}, &out, &errBuf)
	if code == 0 {
		t.Errorf("esperava exit code != 0 ao tentar sobrescrever arquivo existente")
	}
	if !strings.Contains(errBuf.String(), "já existe") {
		t.Errorf("mensagem de erro inesperada para arquivo existente: %s", errBuf.String())
	}
	depois, _ := os.ReadFile(existente)
	if string(depois) != original {
		t.Errorf("arquivo existente foi alterado!")
	}

	// 2. Symlink de saída não deve ser seguido
	alvo := filepath.Join(dir, "alvo.md")
	if err := os.WriteFile(alvo, []byte(original), 0600); err != nil {
		t.Fatalf("erro ao criar alvo do symlink: %v", err)
	}
	link := filepath.Join(dir, "link.md")
	if err := os.Symlink(alvo, link); err != nil {
		t.Fatalf("erro ao criar symlink: %v", err)
	}
	out.Reset()
	errBuf.Reset()
	code = executar([]string{"analisar", "--saida", link, "../../testdata/legitimo.eml"}, &out, &errBuf)
	if code == 0 {
		t.Errorf("esperava exit code != 0 ao usar symlink em --saida")
	}
	if !strings.Contains(errBuf.String(), "link simbólico") {
		t.Errorf("mensagem de erro inesperada para symlink: %s", errBuf.String())
	}
	depoisAlvo, _ := os.ReadFile(alvo)
	if string(depoisAlvo) != original {
		t.Errorf("alvo do symlink foi alterado!")
	}

	// 3. Novo arquivo deve ser gravado com permissão 0600
	novo := filepath.Join(dir, "novo_relatorio.md")
	out.Reset()
	errBuf.Reset()
	code = executar([]string{"analisar", "--saida", novo, "../../testdata/legitimo.eml"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("esperava exit code 0 para novo arquivo, obteve %d (%s)", code, errBuf.String())
	}
	info, err := os.Stat(novo)
	if err != nil {
		t.Fatalf("arquivo novo não foi criado: %v", err)
	}
	if info.Mode().Perm() != 0600 {
		t.Errorf("permissão esperada 0600, obteve %o", info.Mode().Perm())
	}
}
