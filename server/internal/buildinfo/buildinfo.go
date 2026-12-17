// Package buildinfo expõe a versão e o commit gravados no binário em tempo de build.
//
// Os valores são injetados com:
//
//	go build -ldflags "-X <módulo>/internal/buildinfo.Version=v0.1.0 -X <módulo>/internal/buildinfo.Commit=abc123"
package buildinfo

// Version é a versão semântica do binário. "dev" em builds locais.
var Version = "dev"

// Commit é o hash curto do commit de origem. "unknown" em builds locais.
var Commit = "unknown"
