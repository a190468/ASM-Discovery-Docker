// Package webui embute a SPA compilada (web/dist) no binário do asm-server.
//
// O diretório dist/ é preenchido no build da imagem Docker (ver server/Dockerfile)
// ou localmente com `make web-embed`. No repositório ele só contém .gitkeep, então
// um `go build` sem a SPA compilada continua funcionando e o servidor responde 503
// nas rotas da interface.
package webui

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var dist embed.FS

// FS devolve o sistema de arquivos com a raiz em dist/.
func FS() fs.FS {
	sub, err := fs.Sub(dist, "dist")
	if err != nil {
		// fs.Sub só falha com caminho inválido, o que é um erro de programação.
		panic(err)
	}
	return sub
}
