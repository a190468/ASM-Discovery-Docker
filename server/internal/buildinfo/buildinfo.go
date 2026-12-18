// Package buildinfo expõe a versão e o commit gravados no binário em tempo de build.
//
// As imagens Docker recebem os valores por -ldflags (make up/images, a partir de
// scripts/versao.sh):
//
//	go build -ldflags "-X <módulo>/internal/buildinfo.Version=v0.1.0 -X <módulo>/internal/buildinfo.Commit=abc123"
//
// Sem -ldflags (go build/go run num checkout git), o commit vem do carimbo de
// VCS que o próprio Go grava no binário.
package buildinfo

import "runtime/debug"

// Version é a versão semântica do binário. "dev" sem -ldflags.
var Version = "dev"

// Commit é o hash curto do commit de origem, com "-dirty" quando havia
// alteração não commitada. "unknown" quando não há como saber.
var Commit = "unknown"

func init() {
	if Commit != "unknown" {
		return
	}
	if bi, ok := debug.ReadBuildInfo(); ok {
		Commit = fromSettings(bi.Settings)
	}
}

// fromSettings monta o commit a partir de vcs.revision e vcs.modified.
func fromSettings(settings []debug.BuildSetting) string {
	rev, dirty := "", false
	for _, s := range settings {
		switch s.Key {
		case "vcs.revision":
			rev = s.Value
		case "vcs.modified":
			dirty = s.Value == "true"
		}
	}
	if rev == "" {
		return "unknown"
	}
	if len(rev) > 7 {
		rev = rev[:7]
	}
	if dirty {
		rev += "-dirty"
	}
	return rev
}
