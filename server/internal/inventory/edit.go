package inventory

import (
	"context"
	"database/sql"
	"errors"
	"strings"
)

// EditInput traz os campos que o usuário pode mudar na janela "Editar" do
// aparelho (EditDeviceWindow do original). nil = não mexe; "" = apaga o valor
// do usuário e a lista volta a mostrar o que a varredura detectou.
type EditInput struct {
	Name     *string
	Type     *string
	Room     *string
	Owner    *string
	Purchase *string // AAAA-MM
	Notes    *string
	// Criticality: uma das Criticality*; "" = não informada.
	Criticality *string
	// Impact: o que para na empresa se o aparelho parar. Sem criticidade, é
	// apagado.
	Impact *string
}

// Criticidade do aparelho para a empresa (devices.criticality).
const (
	CriticalityHigh   = "high"
	CriticalityMedium = "medium"
	CriticalityLow    = "low"
)

// ValidCriticality diz se v pode ser gravado; "" = não informada.
func ValidCriticality(v string) bool {
	return v == "" || v == CriticalityHigh || v == CriticalityMedium || v == CriticalityLow
}

// FieldChange é um campo que mudou de fato (para a auditoria).
type FieldChange struct {
	From string `json:"from"`
	To   string `json:"to"`
}

// EditDevice grava os campos do usuário. Cada campo que muda vira um evento
// "edited" no histórico do aparelho (a linha do tempo não mostra edições) e a
// função devolve só o que mudou, com a chave pública do campo.
func (e *Engine) EditDevice(ctx context.Context, deviceID string, in EditInput) (map[string]FieldChange, error) {
	now := e.nowStr()
	changes := map[string]FieldChange{}
	err := e.db.Tx(ctx, func(tx *sql.Tx) error {
		var name, typ, room, owner, purchase, notes, crit, impact string
		err := tx.QueryRowContext(ctx, `SELECT COALESCE(custom_name,''), COALESCE(custom_type,''), COALESCE(room,''),
			COALESCE(owner,''), COALESCE(purchase_ym,''), COALESCE(notes,''), COALESCE(criticality,''), COALESCE(impact,'')
			FROM devices WHERE id = ? AND merged_into IS NULL`, deviceID).Scan(&name, &typ, &room, &owner, &purchase, &notes, &crit, &impact)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if in.Criticality != nil && *in.Criticality == "" || in.Criticality == nil && crit == "" {
			in.Impact = new(string)
		}
		for _, f := range []struct {
			key, col, old string
			v             *string
		}{
			{"name", "custom_name", name, in.Name},
			{"type", "custom_type", typ, in.Type},
			{"room", "room", room, in.Room},
			{"owner", "owner", owner, in.Owner},
			{"purchase", "purchase_ym", purchase, in.Purchase},
			{"notes", "notes", notes, in.Notes},
			{"criticality", "criticality", crit, in.Criticality},
			{"impact", "impact", impact, in.Impact},
		} {
			if f.v == nil || strings.TrimSpace(*f.v) == f.old {
				continue
			}
			if err := setUserField(ctx, tx, deviceID, f.col, f.old, f.v, now); err != nil {
				return err
			}
			changes[f.key] = FieldChange{From: f.old, To: strings.TrimSpace(*f.v)}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return changes, nil
}
