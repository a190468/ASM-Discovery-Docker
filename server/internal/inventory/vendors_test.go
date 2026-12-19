package inventory

import "testing"

type fakeVendors map[string]string

func (f fakeVendors) Lookup(mac string) string { return f[mac] }

func TestVendorDoServidor(t *testing.T) {
	te := newTest(t)
	te.e.vendors = fakeVendors{"aa:aa:aa:aa:aa:60": "Base do Servidor"}
	d := dev("192.168.0.60", "aa:aa:aa:aa:aa:60")
	d.Vendor = "Base do Agente"
	te.scan(d)
	o := dev("192.168.0.61", "aa:aa:aa:aa:aa:61")
	o.Vendor = "Só o Agente Sabe"
	te.scan(d, o)
	got := map[string]string{}
	rows, _ := te.db.QueryContext(ctx, `SELECT current_mac, vendor FROM devices`)
	for rows.Next() {
		var m, v string
		_ = rows.Scan(&m, &v)
		got[m] = v
	}
	_ = rows.Close()
	if got["aa:aa:aa:aa:aa:60"] != "Base do Servidor" || got["aa:aa:aa:aa:aa:61"] != "Só o Agente Sabe" {
		t.Fatalf("fabricantes: %+v", got)
	}
	n, err := te.e.RecomputeVendors(ctx, fakeVendors{"aa:aa:aa:aa:aa:61": "Corrigido"})
	if err != nil || n != 1 {
		t.Fatalf("recalcular: %d %v", n, err)
	}
}
