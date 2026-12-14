package store

import (
	"context"
	"fmt"
	"github.com/only-hydrat/hydrat/internal/sources"
	"testing"
)

func TestIncrementalRefresh(t *testing.T) {
	ctx := context.Background()
	inputs := []CandidateInput{
		{Kind: sources.KindVLESS, Fingerprint: "a", Label: "a", Payload: "vless://a@example.net:443"},
		{Kind: sources.KindVLESS, Fingerprint: "b", Label: "b", Payload: "vless://b@example.net:443"},
	}
	db, cs := candidateStateTestStore(t, inputs)
	source := cs["a"].SourceID
	encrypted := func(key string) string {
		var blob []byte
		if err := db.db.QueryRow("SELECT encrypted_payload FROM candidates WHERE id=?", cs[key].ID).Scan(&blob); err != nil {
			t.Fatal(err)
		}
		return string(blob)
	}
	epoch := func() int64 {
		v, err := db.InventoryEpoch(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	refresh := func(in []CandidateInput) {
		if err := db.ReplaceCandidates(ctx, source, in); err != nil {
			t.Fatal(err)
		}
	}
	a, b, before := encrypted("a"), encrypted("b"), epoch()
	if err := db.RecordRefreshFailure(ctx, source, "offline"); err != nil {
		t.Fatal(err)
	}
	refresh(inputs)
	if epoch() != before || encrypted("a") != a || encrypted("b") != b {
		t.Fatal("identical refresh rewrote inventory")
	}
	feed, err := db.ListSources(ctx)
	if err != nil || len(feed) != 1 || feed[0].LastRefreshError != "" || feed[0].LastRefreshAt == nil {
		t.Fatal("refresh status not updated")
	}
	inputs[1].Payload += "?security=tls"
	refresh(inputs)
	if epoch() != before+1 || encrypted("a") != a || encrypted("b") == b {
		t.Fatal("payload-only change not isolated")
	}
	inputs[1].Label = "updated"
	refresh(inputs)
	if epoch() != before+2 {
		t.Fatal("metadata update missed")
	}
	refresh(inputs[:1])
	if epoch() != before+3 {
		t.Fatal("removal missed")
	}
	refresh(inputs)
	rows, err := db.ListCandidates(ctx, source)
	if err != nil || len(rows) != 2 || rows[1].Label != "updated" || epoch() != before+4 {
		t.Fatal("reactivation missed")
	}
	a, b = encrypted("a"), encrypted("b")
	refresh([]CandidateInput{inputs[1], inputs[0]})
	rows, err = db.ListCandidates(ctx, source)
	if err != nil || len(rows) != 2 || rows[0].Fingerprint != "b" || epoch() != before+5 || a != encrypted("a") || b != encrypted("b") {
		t.Fatal("candidate order or encrypted data changed unexpectedly", err)
	}
}

func BenchmarkRefreshUnchanged(b *testing.B) {
	inputs := make([]CandidateInput, 1284)
	for i := range inputs {
		key := fmt.Sprint(i)
		inputs[i] = CandidateInput{Kind: sources.KindVLESS, Label: key, Fingerprint: key, Payload: "vless://" + key + "@example.net:443"}
	}
	db, cs := candidateStateTestStore(b, inputs)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := db.ReplaceCandidates(context.Background(), cs["0"].SourceID, inputs); err != nil {
			b.Fatal(err)
		}
	}
}

func TestProbeInventoryIsolatesCorruptPayload(t *testing.T) {
	ctx := t.Context()
	inputs := []CandidateInput{
		{Kind: sources.KindVLESS, Fingerprint: "good", Payload: "vless://good@example.net:443"},
		{Kind: sources.KindTorBridge, Fingerprint: "bad", Payload: "bridge"},
	}
	db, cs := candidateStateTestStore(t, inputs)
	good, bad := cs["good"], cs["bad"]
	if _, err := db.db.Exec("UPDATE candidates SET encrypted_payload=x'01' WHERE id=?", bad.ID); err != nil {
		t.Fatal(err)
	}
	index, err := db.ProbeEgressIndex(ctx, true)
	if err != nil || !index.Allows(good.ID) || index.Allows(bad.ID) {
		t.Fatal("corrupt Tor row affected VLESS eligibility", err)
	}
	for _, excludeRU := range []bool{false, true} {
		payloads, unreadable, err := db.ProbePayloads(ctx, []string{good.ID, bad.ID}, excludeRU)
		if err != nil || len(payloads) != 1 || !unreadable[bad.ID] || payloads[good.ID] != inputs[0].Payload {
			t.Fatal("batch did not isolate corrupt row", err)
		}
	}
	if err := db.ReplaceCandidates(ctx, good.SourceID, inputs); err != nil {
		t.Fatal(err)
	}
	repaired, err := db.ProbeEgressIndex(ctx, true)
	if err != nil || !repaired.Allows(bad.ID) {
		t.Fatal("reimport did not repair candidate", err)
	}
}

func TestProbePolicyRefreshRechecksPayloadAndEpoch(t *testing.T) {
	ctx := context.Background()
	inputs := []CandidateInput{{Kind: sources.KindVLESS, Fingerprint: "node", Label: "DE", Payload: "vless://node@example.net:443"}}
	db, cs := candidateStateTestStore(t, inputs)
	c := cs["node"]
	initial, err := db.ProbeEgressIndex(ctx, true)
	if err != nil || !initial.Allows(c.ID) || initial.Allows("absent") {
		t.Fatal("initial policy", err)
	}
	same, err := db.ProbeEgressIndex(ctx, true)
	if err != nil || same != initial {
		t.Fatal("unchanged inventory cache miss")
	}
	inputs[0].Label = "🇷🇺 Russia"
	if err := db.ReplaceCandidates(ctx, c.SourceID, inputs); err != nil {
		t.Fatal(err)
	}
	updated, err := db.ProbeEgressIndex(ctx, true)
	if err != nil || updated.Allows(c.ID) {
		t.Fatal("stale policy", err)
	}
	payloads, _, err := db.ProbePayloads(ctx, []string{c.ID}, true)
	if err != nil || len(payloads) > 0 {
		t.Fatal("probe received excluded node", err)
	}
	payloads, _, err = db.ProbePayloads(ctx, []string{c.ID}, false)
	if err != nil || len(payloads) != 1 {
		t.Fatal("policy unexpectedly applied", err)
	}
}

func TestInventoryBudgetStillCountsDuplicateFromAnotherSource(t *testing.T) {
	ctx := context.Background()
	inputs := []CandidateInput{{Kind: sources.KindVLESS, Fingerprint: "same", Payload: "vless://a@example.net:443"}}
	db, cs := candidateStateTestStore(t, inputs)
	if _, err := db.ImportSources(ctx, sources.PreviewInput("https://example.net/another").Items); err != nil {
		t.Fatal(err)
	}
	feeds, err := db.ListSources(ctx)
	if err != nil || len(feeds) != 2 {
		t.Fatal(err)
	}
	for _, feed := range feeds {
		if err := db.ReplaceCandidates(ctx, feed.ID, inputs); err != nil {
			t.Fatal(err)
		}
	}
	other, err := db.OtherCandidateFingerprints(ctx, cs["same"].SourceID)
	if err != nil || len(other) != 1 || other["same"] == "" || other["same"] == cs["same"].SourceID {
		t.Fatal("hidden duplicate not counted", err)
	}
}
