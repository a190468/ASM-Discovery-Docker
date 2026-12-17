package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/term"

	"github.com/a190468/asm-discovery-docker/server/internal/authz"
	"github.com/a190468/asm-discovery-docker/server/internal/store"
)

const adminUsage = `uso:
  asm-server admin create --username <nome> [--password-stdin]
      cria o administrador (owner + admin em todas as redes). Primeiro acesso.
  asm-server admin reset-password --username <nome> [--password-stdin]
      troca a senha e encerra as sessões abertas do usuário.

Sem --password-stdin, a senha é pedida no terminal, sem eco, duas vezes.
`

// runAdmin implementa `asm-server admin create|reset-password`. Roda com o
// servidor no ar ou parado: o banco é SQLite em WAL.
func runAdmin(args []string, ac agentConfig, stdin io.Reader, stdout, stderr io.Writer) int {
	sub, rest := "", []string(nil)
	if len(args) > 0 {
		sub, rest = args[0], args[1:]
	}
	if sub != "create" && sub != "reset-password" {
		_, _ = fmt.Fprint(stderr, adminUsage)
		return 2
	}
	fs := flag.NewFlagSet("admin "+sub, flag.ContinueOnError)
	fs.SetOutput(stderr)
	username := fs.String("username", "", "nome de usuário")
	fromStdin := fs.Bool("password-stdin", false, "ler a senha da entrada padrão (1ª linha)")
	if err := fs.Parse(rest); err != nil {
		return 2
	}
	if err := authz.ValidateUsername(*username); err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 2
	}

	password, err := readPassword(stdin, stderr, *fromStdin)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 1
	}
	if err := authz.ValidatePassword(password); err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 2
	}

	ctx := context.Background()
	db, err := store.Open(filepath.Join(ac.DataDir, store.FileName))
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 1
	}
	defer func() { _ = db.Close() }()
	if _, err := db.Migrate(ctx); err != nil {
		_, _ = fmt.Fprintln(stderr, "migrar banco:", err)
		return 1
	}
	svc, err := authz.New(db, nil)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 1
	}
	switch sub {
	case "create":
		u, err := svc.CreateAdmin(ctx, *username, password)
		if errors.Is(err, authz.ErrUserExists) {
			_, _ = fmt.Fprintf(stderr, "o usuário %q já existe (use reset-password para trocar a senha)\n", *username)
			return 1
		}
		if err != nil {
			_, _ = fmt.Fprintln(stderr, err)
			return 1
		}
		_, _ = fmt.Fprintf(stdout, "administrador %q criado (%s), com papel admin em todas as redes\n", u.Username, u.ID)
	case "reset-password":
		if err := svc.SetPassword(ctx, *username, password); err != nil {
			_, _ = fmt.Fprintln(stderr, err)
			return 1
		}
		_, _ = fmt.Fprintf(stdout, "senha de %q trocada; sessões abertas encerradas\n", *username)
	}
	return 0
}

func readPassword(stdin io.Reader, stderr io.Writer, fromStdin bool) (string, error) {
	if f, ok := stdin.(*os.File); ok && !fromStdin && term.IsTerminal(int(f.Fd())) { //nolint:gosec // G115: fd cabe em int
		_, _ = fmt.Fprintf(stderr, "Senha (mínimo %d caracteres): ", authz.MinPasswordLen)
		p1, err := term.ReadPassword(int(f.Fd())) //nolint:gosec // G115
		_, _ = fmt.Fprintln(stderr)
		if err != nil {
			return "", err
		}
		_, _ = fmt.Fprint(stderr, "Repita a senha: ")
		p2, err := term.ReadPassword(int(f.Fd())) //nolint:gosec // G115
		_, _ = fmt.Fprintln(stderr)
		if err != nil {
			return "", err
		}
		if string(p1) != string(p2) {
			return "", errors.New("as senhas não conferem")
		}
		return string(p1), nil
	}
	line, err := bufio.NewReader(stdin).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	line = strings.TrimRight(line, "\r\n")
	if line == "" {
		return "", errors.New("senha vazia na entrada padrão")
	}
	return line, nil
}
