package inventory

import (
	"context"
	"path/filepath"
	"slices"
	"testing"

	"github.com/a190468/asm-discovery-docker/server/internal/store"
)

// Toda tabela e toda coluna do banco ou vai no arquivo de Exportar rede ou
// está marcada como fora dele. Se este teste falhou depois de uma migration,
// decida em xferTables ou xferSkipped o que fazer com a novidade.
func TestTransferCoversSchema(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), store.FileName))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if _, err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	rows, err := db.QueryContext(ctx, `SELECT m.name, c.name FROM sqlite_master m, pragma_table_info(m.name) c
		WHERE m.type = 'table' AND m.name NOT LIKE 'sqlite_%' ORDER BY m.name, c.cid`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	schema := map[string][]string{}
	for rows.Next() {
		var table, col string
		if err := rows.Scan(&table, &col); err != nil {
			t.Fatal(err)
		}
		schema[table] = append(schema[table], col)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	for table, cols := range schema {
		i := slices.IndexFunc(xferTables, func(x xferTable) bool { return x.name == table })
		if i < 0 {
			if xferSkipped[table] == "" {
				t.Errorf("tabela %s: nem em xferTables nem em xferSkipped", table)
			}
			continue
		}
		x := xferTables[i]
		for _, c := range cols {
			if slices.Contains(x.cols, c) == slices.Contains(x.omit, c) {
				t.Errorf("coluna %s.%s: tem de estar em cols ou em omit", table, c)
			}
		}
		for _, c := range slices.Concat(x.cols, x.omit) {
			if !slices.Contains(cols, c) {
				t.Errorf("coluna %s.%s não existe", table, c)
			}
		}
		for _, c := range slices.Concat(x.ids, x.text) {
			if !slices.Contains(x.cols, c) {
				t.Errorf("coluna %s.%s em ids/text e fora de cols", table, c)
			}
		}
	}
}
