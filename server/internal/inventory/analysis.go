package inventory

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/a190468/asm-discovery-docker/proto"
)

// SSDPServer devolve o cabeçalho SERVER do SSDP mais recente do aparelho
// (LatestObservation "ssdp_server" do original), lido dos resultados brutos
// das últimas varreduras. "" se o aparelho não respondeu SSDP nelas.
// Casa pelos MACs do aparelho; sem MAC, pelo IP atual.
func (e *Engine) SSDPServer(ctx context.Context, deviceID string) (string, error) {
	macs := map[string]bool{}
	rows, err := e.db.QueryContext(ctx, `SELECT mac FROM device_macs WHERE device_id = ?`, deviceID)
	if err != nil {
		return "", err
	}
	for rows.Next() {
		var m string
		if err := rows.Scan(&m); err != nil {
			_ = rows.Close()
			return "", err
		}
		macs[strings.ToLower(m)] = true
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return "", err
	}
	var ip string
	if len(macs) == 0 {
		if err := e.db.QueryRowContext(ctx, `SELECT COALESCE(current_ip,'') FROM devices WHERE id = ?`, deviceID).Scan(&ip); err != nil {
			return "", err
		}
		if ip == "" {
			return "", nil
		}
	}
	rs, err := e.db.QueryContext(ctx, `SELECT data FROM results WHERE kind = ? AND data IS NOT NULL
		ORDER BY observed_at DESC LIMIT 30`, proto.KindScan)
	if err != nil {
		return "", err
	}
	defer func() { _ = rs.Close() }()
	for rs.Next() {
		var data string
		if err := rs.Scan(&data); err != nil {
			return "", err
		}
		var sr proto.ScanResult
		if json.Unmarshal([]byte(data), &sr) != nil {
			continue
		}
		for _, sc := range sr.Scopes {
			for _, d := range sc.Devices {
				if d.SSDP == nil || d.SSDP.Server == "" {
					continue
				}
				if (d.MAC != "" && macs[strings.ToLower(d.MAC)]) || (len(macs) == 0 && d.IP == ip) {
					return d.SSDP.Server, nil
				}
			}
		}
	}
	return "", rs.Err()
}
