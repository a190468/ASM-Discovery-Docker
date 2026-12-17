module github.com/a190468/asm-discovery-docker/server

go 1.24

require github.com/a190468/asm-discovery-docker/proto v0.0.0

require github.com/coder/websocket v1.8.15

// O contrato do protocolo vive no mesmo repositório (proto/).
replace github.com/a190468/asm-discovery-docker/proto => ../proto
