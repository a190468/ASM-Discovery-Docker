module github.com/a190468/asm-discovery-docker/agent

go 1.24

require (
	github.com/a190468/asm-discovery-docker/proto v0.0.0
	github.com/coder/websocket v1.8.15
	go.yaml.in/yaml/v3 v3.0.6
)

// O contrato do protocolo vive no mesmo repositório (proto/).
replace github.com/a190468/asm-discovery-docker/proto => ../proto
