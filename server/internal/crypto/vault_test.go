package crypto

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVaultSealOpen(t *testing.T) {
	gen := filepath.Join(t.TempDir(), "keys", "master.key")
	v, err := OpenVault(VaultOptions{GeneratedFile: gen})
	if err != nil {
		t.Fatal(err)
	}
	if v.Source != VaultSourceGenerated {
		t.Fatalf("source = %s", v.Source)
	}
	st, err := os.Stat(gen)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("arquivo gerado: %v %v", st, err)
	}
	sealed, err := v.Seal("ai.key", []byte("sk-ant-segredo"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(sealed, "v1:") || strings.Contains(sealed, "segredo") {
		t.Fatalf("valor cifrado: %s", sealed)
	}
	if again, _ := v.Seal("ai.key", []byte("sk-ant-segredo")); again == sealed {
		t.Fatal("nonce repetido")
	}
	plain, err := v.Open("ai.key", sealed)
	if err != nil || string(plain) != "sk-ant-segredo" {
		t.Fatalf("open: %q %v", plain, err)
	}
	// Outro uso (dado associado) ou valor adulterado não abrem.
	if _, err := v.Open("outra.coisa", sealed); !errors.Is(err, ErrVaultDecrypt) {
		t.Fatalf("purpose trocado: %v", err)
	}
	if _, err := v.Open("ai.key", sealed[:len(sealed)-4]+"AAAA"); !errors.Is(err, ErrVaultDecrypt) {
		t.Fatalf("adulterado: %v", err)
	}
	// Reabrir lê a mesma chave gerada.
	v2, err := OpenVault(VaultOptions{GeneratedFile: gen})
	if err != nil {
		t.Fatal(err)
	}
	if plain, err := v2.Open("ai.key", sealed); err != nil || string(plain) != "sk-ant-segredo" {
		t.Fatalf("reaberto: %v", err)
	}
	// Outra chave mestra não abre.
	v3, err := OpenVault(VaultOptions{Key: strings.Repeat("x", 40), GeneratedFile: gen})
	if err != nil || v3.Source != VaultSourceEnv {
		t.Fatalf("env: %v %v", v3, err)
	}
	if _, err := v3.Open("ai.key", sealed); !errors.Is(err, ErrVaultDecrypt) {
		t.Fatalf("outra chave: %v", err)
	}
}

func TestVaultSources(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "secret")
	if err := os.WriteFile(f, []byte(strings.Repeat("k", 44)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// O arquivo vence a variável.
	v, err := OpenVault(VaultOptions{KeyFile: f, Key: strings.Repeat("y", 40)})
	if err != nil || v.Source != VaultSourceFile {
		t.Fatalf("file: %v %v", v, err)
	}
	if _, err := OpenVault(VaultOptions{Key: "curta"}); err == nil {
		t.Fatal("frase curta aceita")
	}
	if _, err := OpenVault(VaultOptions{KeyFile: filepath.Join(dir, "nao-existe")}); err == nil {
		t.Fatal("arquivo ausente aceito")
	}
	if _, err := OpenVault(VaultOptions{}); err == nil {
		t.Fatal("sem chave aceito")
	}
}
