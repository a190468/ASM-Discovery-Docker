package inventory

import (
	"context"
	"time"

	"github.com/a190468/asm-discovery-docker/server/internal/store"
	"github.com/a190468/asm-discovery-docker/server/internal/timeline"
)

// Timeline monta a linha do tempo de um aparelho desde since (24 h ou 7 dias
// na UI), com o flapping agrupado na exibição.
func (e *Engine) Timeline(ctx context.Context, deviceID string, since time.Time) ([]timeline.Line, error) {
	// O histórico dos registros juntados neste aparelho aparece junto (MergeAssets do original).
	rows, err := e.db.QueryContext(ctx, `SELECT observed_at, kind, COALESCE(field,''), COALESCE(old_value,''), COALESCE(new_value,''),
		COALESCE(ref,'') FROM device_history
		WHERE (device_id = ? OR device_id IN (SELECT id FROM devices WHERE merged_into = ?)) AND observed_at >= ?
		ORDER BY observed_at, id`, deviceID, deviceID, store.FormatTime(since))
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var evs []timeline.Event
	for rows.Next() {
		var ev timeline.Event
		var at string
		if err := rows.Scan(&at, &ev.Kind, &ev.Field, &ev.Old, &ev.New, &ev.Ref); err != nil {
			return nil, err
		}
		if ev.At, err = store.ParseTime(at); err != nil {
			return nil, err
		}
		evs = append(evs, ev)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return timeline.Build(evs), nil
}
