package inventory

import (
	"context"
	"fmt"
)

// RecomputeVendors reaplica a base de fabricantes a todos os aparelhos
// gravados, depois de um "Atualizar fabricantes". Só troca quando a base
// conhece o prefixo: o que ela não conhece (MAC privado, fabricante vindo do
// UPnP) fica como está. Devolve quantos aparelhos mudaram.
func (e *Engine) RecomputeVendors(ctx context.Context, lookup VendorLookup) (int, error) {
	rows, err := e.db.QueryContext(ctx, `SELECT d.id, d.current_mac, COALESCE(d.vendor,'') FROM devices d
		WHERE d.merged_into IS NULL AND COALESCE(d.current_mac,'') <> ''
		AND NOT EXISTS (SELECT 1 FROM device_macs m WHERE m.device_id = d.id AND m.mac = d.current_mac AND m.is_private_mac = 1)`)
	if err != nil {
		return 0, err
	}
	type change struct{ id, vendor string }
	var changes []change
	for rows.Next() {
		var id, mac, old string
		if err := rows.Scan(&id, &mac, &old); err != nil {
			_ = rows.Close()
			return 0, err
		}
		if v := lookup.Lookup(mac); v != "" && v != old {
			changes = append(changes, change{id, v})
		}
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	if len(changes) == 0 {
		return 0, nil
	}
	tx, err := e.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	for _, c := range changes {
		if _, err := tx.ExecContext(ctx, `UPDATE devices SET vendor = ? WHERE id = ?`, c.vendor, c.id); err != nil {
			return 0, fmt.Errorf("fabricante de %s: %w", c.id, err)
		}
	}
	return len(changes), tx.Commit()
}
