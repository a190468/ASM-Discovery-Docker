package inventory

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/a190468/asm-discovery-docker/proto"
)

func (te *tenv) approvalOf(id string) string {
	te.t.Helper()
	a, err := te.e.Approvals(ctx, DefaultNetwork)
	if err != nil {
		te.t.Fatal(err)
	}
	for _, d := range a.Devices {
		if d.DeviceID == id {
			return d.Status
		}
	}
	return ""
}

// finding devolve "severity status" do achado not_approved do aparelho ("" se não há).
func (te *tenv) finding(id string) string {
	te.t.Helper()
	list, err := te.e.Findings(ctx, DefaultNetwork)
	if err != nil {
		te.t.Fatal(err)
	}
	for _, f := range list {
		if f.DeviceID == id && f.RuleKey == RuleNotApproved {
			return f.Severity + " " + f.Status
		}
	}
	return ""
}

func ptr(s string) *string { return &s }

func TestApprovalBaselineAndSync(t *testing.T) {
	te := newTest(t)
	te.scan(dev("192.168.0.10", "00:aa:00:00:00:10"), dev("192.168.0.11", "00:aa:00:00:00:11"),
		dev("192.168.0.2", "00:aa:00:00:00:02")) // .2 é o próprio agente
	tv, phone, self := te.deviceByMAC("00:aa:00:00:00:10"), te.deviceByMAC("00:aa:00:00:00:11"), te.deviceByMAC("00:aa:00:00:00:02")

	// Sem aprovação, nada vira "fora da lista".
	te.scan(dev("192.168.0.10", "00:aa:00:00:00:10"), dev("192.168.0.12", "00:aa:00:00:00:12"))
	if s := te.approvalOf(te.deviceByMAC("00:aa:00:00:00:12")); s != "" {
		t.Fatalf("sem baseline, aparelho novo = %q", s)
	}

	// "Não reconheço" antes da aprovação geral: fica de fora dela.
	if _, err := te.e.SetApproval(ctx, phone, SetApprovalInput{Status: ApprovalUnrecognized, DecidedBy: "Ana"}); err != nil {
		t.Fatal(err)
	}
	n, err := te.e.ApproveAll(ctx, DefaultNetwork, ApproveInput{ApprovedBy: "Cliente", Technician: "Téc"})
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 { // tv e .12; o não reconhecido e o agente ficam de fora
		var total int
		_ = te.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM devices`).Scan(&total)
		t.Fatalf("aprovados = %d (aparelhos no banco: %d)", n, total)
	}
	if te.approvalOf(self) != "" {
		t.Fatal("o próprio agente entrou na lista")
	}
	if te.approvalOf(tv) != ApprovalAuthorized || te.approvalOf(phone) != ApprovalUnrecognized {
		t.Fatalf("tv=%s phone=%s", te.approvalOf(tv), te.approvalOf(phone))
	}
	if f := te.finding(phone); f != "high open" {
		t.Fatalf("achado do não reconhecido = %q", f)
	}

	// Depois da aprovação, aparelho novo vira pendente com evento e achado médio.
	te.scan(dev("192.168.0.10", "00:aa:00:00:00:10"), dev("192.168.0.20", "02:bb:00:00:00:20"))
	guest := te.deviceByMAC("02:bb:00:00:00:20")
	if te.approvalOf(guest) != ApprovalPending || te.finding(guest) != "medium open" {
		t.Fatalf("convidado: %s / %s", te.approvalOf(guest), te.finding(guest))
	}
	if h := te.history(guest); !slices.Contains(h, "approval approval →pending") {
		t.Fatalf("histórico do convidado: %v", h)
	}
	c, err := te.e.ApprovalCounts(ctx, DefaultNetwork)
	if err != nil {
		t.Fatal(err)
	}
	if c.Authorized != 2 || c.Pending != 1 || c.Unrecognized != 1 {
		t.Fatalf("contagens = %+v", c)
	}
	// Nova rodada não duplica evento nem achado.
	te.scan(dev("192.168.0.10", "00:aa:00:00:00:10"), dev("192.168.0.20", "02:bb:00:00:00:20"))
	if h := te.history(guest); len(h) != 2 { // new + approval
		t.Fatalf("histórico repetiu: %v", h)
	}

	// Autorizar grava nome e responsável, resolve o achado e entra na linha do tempo.
	if _, err := te.e.SetApproval(ctx, guest, SetApprovalInput{Status: ApprovalAuthorized, DecidedBy: "Bia",
		Name: ptr("Celular da Bia"), Owner: ptr("Bia")}); err != nil {
		t.Fatal(err)
	}
	var name, owner string
	_ = te.db.QueryRowContext(ctx, `SELECT custom_name, owner FROM devices WHERE id = ?`, guest).Scan(&name, &owner)
	if name != "Celular da Bia" || owner != "Bia" || te.finding(guest) != "medium resolved" {
		t.Fatalf("autorizar: %q %q %q", name, owner, te.finding(guest))
	}
	lines, err := te.e.Timeline(ctx, guest, te.now.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	var texts []string
	for _, l := range lines {
		texts = append(texts, l.Text)
	}
	if !slices.Contains(texts, "Fora da lista aprovada") || !slices.Contains(texts, "Autorizado por Bia") {
		t.Fatalf("linha do tempo: %v", texts)
	}

	// Retirar resolve o achado do não reconhecido.
	if _, err := te.e.SetApproval(ctx, phone, SetApprovalInput{Status: ApprovalRemoved}); err != nil {
		t.Fatal(err)
	}
	if te.finding(phone) != "high resolved" {
		t.Fatalf("retirar não resolveu: %q", te.finding(phone))
	}
	if _, err := te.e.SetApproval(ctx, phone, SetApprovalInput{Status: "pending"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("status inválido: %v", err)
	}
	if _, err := te.e.SetApproval(ctx, "dev_x", SetApprovalInput{Status: ApprovalRemoved}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("aparelho inexistente: %v", err)
	}
}

func TestApprovalAbsentNotFlagged(t *testing.T) {
	te := newTest(t)
	te.scan(dev("192.168.0.10", "00:aa:00:00:00:10"))
	if _, err := te.e.ApproveAll(ctx, DefaultNetwork, ApproveInput{}); err != nil {
		t.Fatal(err)
	}
	te.scan(dev("192.168.0.10", "00:aa:00:00:00:10"), dev("192.168.0.30", "00:aa:00:00:00:30"))
	late := te.deviceByMAC("00:aa:00:00:00:30")
	if te.approvalOf(late) != ApprovalPending {
		t.Fatal("novo não ficou pendente")
	}
	// Autorizado ausente há 7+ dias conta em Absent.
	te.scan()
	te.scan()
	te.now = te.now.Add(8 * 24 * time.Hour)
	c, _ := te.e.ApprovalCounts(ctx, DefaultNetwork)
	if c.Absent != 1 || c.Pending != 0 {
		t.Fatalf("contagens = %+v", c)
	}
}

func private(ip, mac, netbios string) proto.ScanDevice {
	d := dev(ip, mac)
	d.PrivateMAC = true
	if netbios != "" {
		d.NetBIOS = &proto.NetBIOSInfo{Name: netbios}
	}
	return d
}

func TestMergeSuggestionAndMerge(t *testing.T) {
	te := newTest(t)
	te.scan(private("192.168.0.40", "02:00:00:00:00:40", "PC-ANA"), dev("192.168.0.10", "00:aa:00:00:00:10"))
	old := te.deviceByMAC("02:00:00:00:00:40")
	if _, err := te.e.SetApproval(ctx, old, SetApprovalInput{Status: ApprovalAuthorized, DecidedBy: "Ana",
		Name: ptr("Notebook da Ana"), Owner: ptr("Ana")}); err != nil {
		t.Fatal(err)
	}
	if _, err := te.e.ApproveAll(ctx, DefaultNetwork, ApproveInput{}); err != nil {
		t.Fatal(err)
	}
	if _, err := te.db.ExecContext(ctx, `INSERT INTO port_states (device_id, proto, port, state, last_checked_at) VALUES (?, 'tcp', 22, 'open', ?)`,
		old, te.e.nowStr()); err != nil {
		t.Fatal(err)
	}
	// O notebook some (2 rodadas) e volta com outro MAC privado e o mesmo nome NetBIOS.
	te.scan(dev("192.168.0.10", "00:aa:00:00:00:10"))
	te.scan(dev("192.168.0.10", "00:aa:00:00:00:10"))
	te.scan(dev("192.168.0.10", "00:aa:00:00:00:10"), private("192.168.0.40", "02:00:00:00:00:41", "PC-ANA"))
	nw := te.deviceByMAC("02:00:00:00:00:41")
	if nw == old {
		t.Fatal("o motor juntou sozinho; o teste precisa de dois registros")
	}
	if te.approvalOf(nw) != ApprovalPending {
		t.Fatalf("registro novo = %q", te.approvalOf(nw))
	}
	sugg, err := te.e.MergeSuggestions(ctx, DefaultNetwork)
	if err != nil {
		t.Fatal(err)
	}
	if len(sugg) != 1 || sugg[0].OldID != old || sugg[0].NewID != nw || sugg[0].Confidence != "high" ||
		!slices.Equal(sugg[0].Why, []string{"hostname", "type", "ip"}) {
		t.Fatalf("sugestões = %+v", sugg)
	}

	// Aparelho de outra rede ou ele mesmo: recusa.
	if err := te.e.MergeDevices(ctx, DefaultNetwork, MergeInput{From: nw, To: nw}); !errors.Is(err, ErrConflict) {
		t.Fatalf("mesclar consigo: %v", err)
	}
	if err := te.e.MergeDevices(ctx, "net_outra", MergeInput{From: nw, To: old}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("outra rede: %v", err)
	}
	// O antigo não tem criticidade: vem do novo, junto com o impacto.
	crit, impact, leak, data := CriticalityHigh, "a contabilidade", CriticalityMedium, "notas fiscais"
	if _, err := te.e.EditDevice(ctx, nw, EditInput{Criticality: &crit, Impact: &impact, Leak: &leak, LeakData: &data}); err != nil {
		t.Fatal(err)
	}
	if err := te.e.MergeDevices(ctx, DefaultNetwork, MergeInput{From: nw, To: old, Why: sugg[0].Why}); err != nil {
		t.Fatal(err)
	}
	var gotCrit, gotImpact, gotLeak, gotData string
	if err := te.db.QueryRowContext(ctx, `SELECT criticality, impact, leak, leak_data FROM devices WHERE id = ?`, old).
		Scan(&gotCrit, &gotImpact, &gotLeak, &gotData); err != nil || gotCrit != crit || gotImpact != impact || gotLeak != leak || gotData != data {
		t.Fatalf("criticidade depois da mesclagem: %q %q %q %q (%v)", gotCrit, gotImpact, gotLeak, gotData, err)
	}
	var ip, mac, name, state string
	_ = te.db.QueryRowContext(ctx, `SELECT current_ip, current_mac, custom_name, presence_state FROM devices WHERE id = ?`, old).
		Scan(&ip, &mac, &name, &state)
	if mac != "02:00:00:00:00:41" || name != "Notebook da Ana" || state == StateAbsent {
		t.Fatalf("antigo depois da mesclagem: %s %s %q %s", ip, mac, name, state)
	}
	if te.approvalOf(old) != ApprovalAuthorized || te.approvalOf(nw) != "" || te.finding(nw) != "medium resolved" {
		t.Fatalf("aprovação: old=%q new=%q achado=%q", te.approvalOf(old), te.approvalOf(nw), te.finding(nw))
	}
	// A próxima varredura acha o antigo pelo MAC novo.
	te.scan(dev("192.168.0.10", "00:aa:00:00:00:10"), private("192.168.0.40", "02:00:00:00:00:41", "PC-ANA"))
	var count int
	_ = te.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM devices WHERE merged_into IS NULL AND current_mac = '02:00:00:00:00:41'`).Scan(&count)
	if count != 1 || te.deviceByMACActive("02:00:00:00:00:41") != old {
		t.Fatalf("varredura depois da mesclagem criou outro registro (%d)", count)
	}
	lines, _ := te.e.Timeline(ctx, old, te.now.Add(-24*time.Hour))
	var texts []string
	for _, l := range lines {
		texts = append(texts, l.Text)
	}
	if !slices.Contains(texts, "Registros juntados (MAC privado: hostname, tipo, IP)") || !slices.Contains(texts, "Fora da lista aprovada") {
		t.Fatalf("linha do tempo do antigo: %v", texts)
	}
	if s, _ := te.e.MergeSuggestions(ctx, DefaultNetwork); len(s) != 0 {
		t.Fatalf("sugestão continuou: %+v", s)
	}
}

func (te *tenv) deviceByMACActive(mac string) string {
	te.t.Helper()
	var id string
	if err := te.db.QueryRowContext(ctx, `SELECT d.id FROM device_macs m JOIN devices d ON d.id = m.device_id
		WHERE m.mac = ? AND d.merged_into IS NULL`, mac).Scan(&id); err != nil {
		te.t.Fatal(err)
	}
	return id
}

func TestRejectMerge(t *testing.T) {
	te := newTest(t)
	te.scan(private("192.168.0.40", "02:00:00:00:00:40", "PC-ANA"))
	old := te.deviceByMAC("02:00:00:00:00:40")
	te.scan()
	te.scan()
	te.scan(private("192.168.0.41", "02:00:00:00:00:41", "PC-ANA"))
	nw := te.deviceByMAC("02:00:00:00:00:41")
	if s, _ := te.e.MergeSuggestions(ctx, DefaultNetwork); len(s) != 1 || s[0].OldID != old || s[0].NewID != nw {
		t.Fatalf("sugestões = %+v", s)
	}
	if err := te.e.RejectMerge(ctx, DefaultNetwork, nw, old, ""); err != nil {
		t.Fatal(err)
	}
	if s, _ := te.e.MergeSuggestions(ctx, DefaultNetwork); len(s) != 0 {
		t.Fatalf("sugestão recusada voltou: %+v", s)
	}
	if err := te.e.RejectMerge(ctx, DefaultNetwork, nw, nw, ""); !errors.Is(err, ErrConflict) {
		t.Fatalf("par igual: %v", err)
	}
}
