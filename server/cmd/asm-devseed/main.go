// Comando asm-devseed: prepara um banco de demonstração para desenvolvimento
// e para o teste E2E (Playwright). Cria o administrador (se ainda não existe)
// e grava a rede de demonstração do pacote devseed. Não vai para a imagem.
//
//	asm-devseed --data-dir /tmp/asm-e2e --username admin --password-stdin < senha.txt
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/a190468/asm-discovery-docker/server/internal/authz"
	"github.com/a190468/asm-discovery-docker/server/internal/devseed"
	"github.com/a190468/asm-discovery-docker/server/internal/inventory"
	"github.com/a190468/asm-discovery-docker/server/internal/store"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "asm-devseed:", err)
		os.Exit(1)
	}
}

func run() error {
	dataDir := flag.String("data-dir", os.Getenv("ASM_DATA_DIR"), "diretório do banco (asm.db)")
	username := flag.String("username", "admin", "administrador a criar")
	flag.Parse()
	if *dataDir == "" {
		return errors.New("informe --data-dir ou ASM_DATA_DIR")
	}
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	password := strings.TrimRight(line, "\r\n")

	ctx := context.Background()
	db, err := store.Open(filepath.Join(*dataDir, store.FileName))
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	if _, err := db.Migrate(ctx); err != nil {
		return err
	}
	auth, err := authz.New(db, nil)
	if err != nil {
		return err
	}
	if _, err := auth.CreateAdmin(ctx, *username, password); err != nil && !errors.Is(err, authz.ErrUserExists) {
		return err
	}
	e := inventory.New(db, inventory.Options{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err := devseed.Seed(ctx, e, time.Now()); err != nil {
		return err
	}
	fmt.Printf("banco de demonstração pronto em %s (usuário %q)\n", db.Path(), *username)
	return nil
}
