// Package ai é a análise com o Claude (Marco 5): chave da API guardada
// cifrada, níveis e preços, cliente da Anthropic e o Consumo da API. Regras da
// v0.8.5 (ClaudeAnalysis.xojo_code, extração em xojo-v085/ia-claude.md).
package ai

import "strings"

// Text é um texto nos dois idiomas da interface.
type Text struct {
	PT string `json:"pt"`
	EN string `json:"en"`
}

// Level é um nível de profundidade da análise (Rápida, Padrão, Profunda).
type Level struct {
	ID string `json:"id"` // rapida | padrao | profunda
	// Model: modelo da Anthropic usado no nível.
	Model string `json:"model"`
	// MaxCVEs: quantas CVEs candidatas (as mais graves) vão no texto.
	MaxCVEs int `json:"max_cves"`
	// DescLen: quantos caracteres da descrição de cada CVE.
	DescLen int `json:"desc_len"`
	// Effort: output_config.effort (sempre explícito: no Opus 5.5 o padrão
	// da API é medium, não high).
	Effort string `json:"effort"`
	// MaxTokens: teto da resposta (resposta + raciocínio).
	MaxTokens int `json:"max_tokens"`
	// OutGuess: tokens de saída esperados, só para a estimativa de custo.
	OutGuess int `json:"out_guess"`
	// Fallback: usa o modelo reserva no servidor quando o filtro de segurança
	// recusa. O Haiku não tem reserva.
	Fallback bool `json:"fallback"`
	Title    Text `json:"title"`
	Summary  Text `json:"summary"`
}

// Níveis, na ordem dos cartões da tela (LevelModel, LevelMaxCVEs etc. do original).
var Levels = []Level{
	{ID: "rapida", Model: "claude-haiku-5-5", MaxCVEs: 10, DescLen: 300, Effort: "low", MaxTokens: 8000, OutGuess: 3000,
		Title:   Text{"Rápida", "Quick"},
		Summary: Text{"Haiku · até 10 CVEs mais graves · respostas curtas", "Haiku · up to the 10 most severe CVEs · short answers"}},
	{ID: "padrao", Model: "claude-sonnet-5-5", MaxCVEs: 20, DescLen: 500, Effort: "medium", MaxTokens: 12000, OutGuess: 5000, Fallback: true,
		Title:   Text{"Padrão", "Standard"},
		Summary: Text{"Sonnet · até 20 CVEs · equilíbrio", "Sonnet · up to 20 CVEs · balanced"}},
	{ID: "profunda", Model: "claude-opus-5-5", MaxCVEs: 30, DescLen: 700, Effort: "high", MaxTokens: 16000, OutGuess: 6000, Fallback: true,
		Title:   Text{"Profunda", "Deep"},
		Summary: Text{"Opus · até 30 CVEs · raciocínio mais longo", "Opus · up to 30 CVEs · longer reasoning"}},
}

// ScanModel é o modelo do Scan ativo (ClaudeAnalysis.ClaudeModel).
const ScanModel = "claude-opus-5-5"

// LevelByID devolve o nível. Qualquer outro valor vira "profunda", como o
// LevelNorm do original.
func LevelByID(id string) Level {
	for _, l := range Levels {
		if l.ID == id {
			return l
		}
	}
	return Levels[len(Levels)-1]
}

// Price é o preço de um modelo em US$ por milhão de tokens.
type Price struct {
	In  float64 `json:"in"`
	Out float64 `json:"out"`
}

// PricesDate é a data da tabela de preços (Anthropic, conferida em 2026-12-19).
const PricesDate = "2026-12-19"

// prices: preços dos modelos usados e dos modelos reserva que o servidor da
// Anthropic pode escolher (fallbacks "default").
var prices = map[string]Price{
	"claude-haiku-5-5":  {0.10, 0.50},
	"claude-sonnet-5-5": {2, 10},
	"claude-sonnet-5":   {2, 10},
	"claude-opus-5-5":   {4, 20},
	"claude-opus-5":     {5, 25},
	"claude-opus-4-8":   {5, 25},
	"claude-fable-5-2":  {8, 40},
}

// PriceOf devolve o preço do modelo. Modelo desconhecido cai na família pelo
// nome (como o PriceIn do original) e, por fim, no preço mais alto do Opus.
func PriceOf(model string) Price {
	m := strings.ToLower(model)
	if p, ok := prices[m]; ok {
		return p
	}
	switch {
	case strings.Contains(m, "haiku"):
		return prices["claude-haiku-5-5"]
	case strings.Contains(m, "sonnet"):
		return prices["claude-sonnet-5-5"]
	}
	return Price{5, 25}
}

// Cost é o custo em US$ de uma resposta, pelos tokens e pelo modelo que
// respondeu (pode ser o reserva).
func Cost(model string, in, out int64) float64 {
	p := PriceOf(model)
	return float64(in)*p.In/1e6 + float64(out)*p.Out/1e6
}

// EstimateUSD estima o custo de enviar promptBytes bytes no nível (texto do
// usuário + instruções fixas + esquema, cerca de 3,5 bytes por token) mais a
// saída esperada do nível.
func EstimateUSD(l Level, promptBytes int) float64 {
	p := PriceOf(l.Model)
	in := float64(promptBytes) / 3.5
	return in*p.In/1e6 + float64(l.OutGuess)*p.Out/1e6
}
