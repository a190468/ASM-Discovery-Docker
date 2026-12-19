// Package vendors é a base de fabricantes (OUI) do servidor e o "Atualizar
// fabricantes" da interface (LoadOUIManual da v0.8.5, que só abria um arquivo).
//
// A base começa pela embutida (proto/oui, a mesma do agente, atualizada toda
// semana pelo workflow oui-update) e pode ser trocada em tempo de execução:
//
//   - Download, só quando um administrador clica "Baixar agora": os três CSVs
//     oficiais da IEEE; se a IEEE falhar, a base já validada que o workflow
//     publica no repositório do projeto (Sources).
//   - Importar arquivo (rede sem internet): CSVs ou oui.txt da IEEE, ou o
//     ieee-oui.txt do arp-scan. Arquivo com as três faixas substitui a base;
//     arquivo parcial (ex.: só mam.csv) é somado à base atual.
//
// Toda base nova passa pelas validações do workflow (oui.Validate) e fica em
// <dados>/oui/ (oui.tsv.gz + info.json), sobrevivendo a reinícios. Se uma
// imagem nova trouxer embutida uma base mais nova que a salva, vale a embutida.
package vendors

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/a190468/asm-discovery-docker/proto/oui"
)

// Regras do workflow oui-update.
const (
	MinPrefixes = 40000
	MaxDrop     = 0.02
	// maxDownload limita cada arquivo baixado (o oui.csv tem ~4 MB).
	maxDownload = 32 << 20
)

// Origens da base atual.
const (
	OriginEmbedded = "embedded" // a que veio na imagem
	OriginIEEE     = "ieee"     // baixada da IEEE
	OriginProject  = "project"  // baixada do repositório do projeto (reserva)
	OriginFile     = "file"     // importada de arquivo
)

// Source é um endereço de onde a base é baixada. A interface mostra a lista
// antes de baixar (pedido do André: dizer de onde e pedir permissão).
type Source struct {
	URL  string `json:"url"`
	What string `json:"what"` // ma_l | ma_m | ma_s | project
}

// IEEESources são os CSVs oficiais (os mesmos do workflow oui-update).
var IEEESources = []Source{
	{URL: "https://standards-oui.ieee.org/oui/oui.csv", What: "ma_l"},
	{URL: "https://standards-oui.ieee.org/oui28/mam.csv", What: "ma_m"},
	{URL: "https://standards-oui.ieee.org/oui36/oui36.csv", What: "ma_s"},
}

// ProjectSource é a reserva: a base validada que o workflow semanal publica.
var ProjectSource = Source{
	URL:  "https://raw.githubusercontent.com/a190468/ASM-Discovery-Docker/main/proto/oui/data/oui.tsv.gz",
	What: "project",
}

// Info descreve a base em uso.
type Info struct {
	Origin string `json:"origin"`
	// Source: de onde veio (URL, nome do arquivo ou o SOURCE da embutida).
	Source string `json:"source"`
	// Date: data dos dados (AAAA-MM-DD): geração da embutida ou dia do download.
	Date      string `json:"date"`
	UpdatedAt string `json:"updated_at,omitempty"` // RFC 3339, só quando trocada pela interface
	By        string `json:"by,omitempty"`
	oui.Stats
}

// Result é o que a interface mostra depois de atualizar.
type Result struct {
	Info Info `json:"info"`
	// Previous: quantos prefixos a base tinha antes.
	Previous int `json:"previous"`
	// Merged: o arquivo era parcial e foi somado à base atual.
	Merged bool `json:"merged,omitempty"`
	// IEEEError: por que a IEEE falhou quando a reserva foi usada.
	IEEEError string `json:"ieee_error,omitempty"`
	// Changed: aparelhos cujo fabricante mudou (preenchido por quem recalcula).
	Changed int `json:"changed"`
}

// File é um arquivo importado pela interface.
type File struct {
	Name string
	Data []byte
}

// ErrInvalid é uma base recusada pela validação (mensagem em português, para a tela).
type ErrInvalid struct{ Msg string }

func (e *ErrInvalid) Error() string { return e.Msg }

// Store guarda a base em uso. Seguro para uso concorrente.
type Store struct {
	dir    string
	client *http.Client
	now    func() time.Time

	mu   sync.RWMutex
	db   *oui.DB
	info Info
	auto AutoState

	// Um download ou importação por vez.
	busy sync.Mutex

	ieee    []Source
	project Source
}

// Options configura o Store.
type Options struct {
	// Dir é onde a base atualizada fica (<dados>/oui). Vazio = só memória.
	Dir    string
	Client *http.Client
	Now    func() time.Time
	// IEEE e Project trocam os endereços (testes).
	IEEE    []Source
	Project *Source
}

// Open carrega a base embutida e, se houver, a salva em Dir (a mais nova vence).
func Open(o Options) (*Store, error) {
	s := &Store{dir: o.Dir, client: o.Client, now: o.Now, ieee: o.IEEE, project: ProjectSource}
	if s.client == nil {
		// Usa HTTPS_PROXY/HTTP_PROXY do ambiente, como o resto do sistema.
		s.client = &http.Client{Timeout: 2 * time.Minute}
	}
	if s.now == nil {
		s.now = time.Now
	}
	if s.ieee == nil {
		s.ieee = IEEESources
	}
	if o.Project != nil {
		s.project = *o.Project
	}
	db, err := oui.Default()
	if err != nil {
		return nil, err
	}
	e := oui.Embedded()
	s.db = db
	s.info = Info{Origin: OriginEmbedded, Source: e.Source, Date: e.GeneratedAt, Stats: db.Stats()}
	s.auto = s.loadAuto()
	if s.dir != "" {
		if sdb, sinfo, err := s.loadSaved(); err == nil && sinfo.Date >= s.info.Date {
			s.db, s.info = sdb, sinfo
		}
	}
	return s, nil
}

func (s *Store) loadSaved() (*oui.DB, Info, error) {
	var info Info
	raw, err := os.ReadFile(filepath.Join(s.dir, "info.json"))
	if err != nil {
		return nil, info, err
	}
	if err := json.Unmarshal(raw, &info); err != nil {
		return nil, info, err
	}
	f, err := os.Open(filepath.Join(s.dir, "oui.tsv.gz"))
	if err != nil {
		return nil, info, err
	}
	defer func() { _ = f.Close() }()
	db, err := oui.ParseTSVGz(f)
	if err != nil {
		return nil, info, err
	}
	info.Stats = db.Stats()
	return db, info, nil
}

// Info devolve a descrição da base em uso.
func (s *Store) Info() Info {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.info
}

// Sources devolve os endereços de download, na ordem em que são tentados.
func (s *Store) Sources() []Source {
	return append(append([]Source{}, s.ieee...), s.project)
}

// Lookup devolve o fabricante do MAC ("" para MAC privado ou desconhecido).
func (s *Store) Lookup(mac string) string {
	s.mu.RLock()
	db := s.db
	s.mu.RUnlock()
	return db.LookupString(mac)
}

// ErrBusy: já há uma atualização em andamento.
var ErrBusy = errors.New("atualização de fabricantes em andamento")

// Download baixa a base da IEEE (ou, se ela falhar, do projeto), valida e troca.
func (s *Store) Download(ctx context.Context, by string) (*Result, error) {
	if !s.busy.TryLock() {
		return nil, ErrBusy
	}
	defer s.busy.Unlock()
	cur := s.current()
	db, src, ieeeErr := s.fromIEEE(ctx, cur)
	origin := OriginIEEE
	if ieeeErr != nil {
		pdb, err := s.fromProject(ctx, cur)
		if err != nil {
			return nil, fmt.Errorf("IEEE: %w; projeto: %w", ieeeErr, err)
		}
		db, src, origin = pdb, s.project.URL, OriginProject
	}
	res, err := s.apply(db, Info{Origin: origin, Source: src, By: by}, cur.Len(), false)
	if err != nil {
		return nil, err
	}
	if ieeeErr != nil {
		res.IEEEError = ieeeErr.Error()
	}
	return res, nil
}

func (s *Store) current() *oui.DB {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.db
}

func (s *Store) fromIEEE(ctx context.Context, cur *oui.DB) (*oui.DB, string, error) {
	var all *oui.DB
	urls := make([]string, 0, len(s.ieee))
	for _, src := range s.ieee {
		raw, err := s.fetch(ctx, src.URL)
		if err != nil {
			return nil, "", err
		}
		if !bytes.HasPrefix(bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf")), []byte("Registry,Assignment,Organization Name")) {
			return nil, "", fmt.Errorf("%s não veio no formato da IEEE (página de erro ou bloqueio?)", src.URL)
		}
		db, err := oui.Parse(bytes.NewReader(raw))
		if err != nil {
			return nil, "", fmt.Errorf("%s: %w", src.URL, err)
		}
		all = all.Merge(db)
		urls = append(urls, src.URL)
	}
	all = all.Normalize()
	if err := oui.Validate(all, cur, MinPrefixes, MaxDrop); err != nil {
		return nil, "", err
	}
	return all, strings.Join(urls, " "), nil
}

func (s *Store) fromProject(ctx context.Context, cur *oui.DB) (*oui.DB, error) {
	raw, err := s.fetch(ctx, s.project.URL)
	if err != nil {
		return nil, err
	}
	db, err := oui.ParseTSVGz(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	if err := oui.Validate(db, cur, MinPrefixes, MaxDrop); err != nil {
		return nil, err
	}
	return db, nil
}

func (s *Store) fetch(ctx context.Context, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	// A IEEE recusa clientes sem User-Agent; não mandamos nada do usuário.
	req.Header.Set("User-Agent", "asm-discovery-oui-update (+https://github.com/a190468/ASM-Discovery-Docker)")
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s respondeu HTTP %d", url, resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxDownload+1))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", url, err)
	}
	if len(raw) > maxDownload {
		return nil, fmt.Errorf("%s: arquivo maior que %d MB", url, maxDownload>>20)
	}
	return raw, nil
}

// Import lê os arquivos enviados. Com as três faixas e o mínimo de prefixos,
// substitui a base; senão, soma à atual.
func (s *Store) Import(files []File, by string) (*Result, error) {
	if !s.busy.TryLock() {
		return nil, ErrBusy
	}
	defer s.busy.Unlock()
	if len(files) == 0 {
		return nil, &ErrInvalid{Msg: "nenhum arquivo"}
	}
	var all *oui.DB
	names := make([]string, 0, len(files))
	for _, f := range files {
		db, err := oui.Parse(bytes.NewReader(f.Data))
		if err != nil {
			return nil, &ErrInvalid{Msg: fmt.Sprintf("%s: arquivo não reconhecido (use oui.csv, mam.csv, oui36.csv ou oui.txt da IEEE, ou o ieee-oui.txt do arp-scan)", f.Name)}
		}
		all = all.Merge(db)
		names = append(names, f.Name)
	}
	all = all.Normalize()
	cur := s.current()
	merged := !all.Stats().Complete(MinPrefixes)
	if merged {
		all = cur.Merge(all)
	}
	return s.apply(all, Info{Origin: OriginFile, Source: strings.Join(names, ", "), By: by}, cur.Len(), merged)
}

func (s *Store) apply(db *oui.DB, info Info, previous int, merged bool) (*Result, error) {
	if !merged {
		if err := oui.Validate(db, s.current(), MinPrefixes, MaxDrop); err != nil {
			return nil, &ErrInvalid{Msg: err.Error()}
		}
	}
	now := s.now().UTC()
	info.Date = now.Format("2006-01-02")
	info.UpdatedAt = now.Format(time.RFC3339)
	info.Stats = db.Stats()
	if err := s.save(db, info); err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.db, s.info = db, info
	s.mu.Unlock()
	return &Result{Info: info, Previous: previous, Merged: merged}, nil
}

func (s *Store) save(db *oui.DB, info Info) error {
	if s.dir == "" {
		return nil
	}
	if err := os.MkdirAll(s.dir, 0o750); err != nil {
		return err
	}
	var buf bytes.Buffer
	if err := db.WriteTSVGz(&buf); err != nil {
		return err
	}
	meta, err := json.MarshalIndent(info, "", "  ")
	if err != nil {
		return err
	}
	// Grava os dois por arquivo temporário + rename: um reinício no meio não
	// deixa base pela metade.
	for name, data := range map[string][]byte{"oui.tsv.gz": buf.Bytes(), "info.json": meta} {
		tmp := filepath.Join(s.dir, name+".tmp")
		if err := os.WriteFile(tmp, data, 0o600); err != nil {
			return err
		}
		if err := os.Rename(tmp, filepath.Join(s.dir, name)); err != nil {
			return err
		}
	}
	return nil
}
