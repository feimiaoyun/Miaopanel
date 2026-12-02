package panel

import (
	"testing"

	"relayd/internal/meter"
)

func TestDailyTrafficSurvivesRestart(t *testing.T) {
	if counterDelta(false, 0, 100, false) != 0 {
		t.Fatal("first reading must not count")
	}
	if counterDelta(true, 100, 140, false) != 40 {
		t.Fatal("delta")
	}
	if counterDelta(true, 140, 15, false) != 15 {
		t.Fatal("restart should count the new total")
	}
	if counterDelta(true, 140, 200, true) != 0 {
		t.Fatal("gap")
	}

	store, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	gid, err := store.CreateGroup("香港")
	if err != nil {
		t.Fatal(err)
	}
	fid, _, err := store.CreateForward(ForwardIn{
		Name: "站点", GroupID: gid, Port: 24080, Proto: "tcp", Target: "127.0.0.1:9",
	})
	if err != nil {
		t.Fatal(err)
	}
	nid, _, err := store.CreateNode("入口")
	if err != nil {
		t.Fatal(err)
	}
	route := "rt_" + fid + "_" + nid + "_t"
	report := func(up, down int64) {
		t.Helper()
		err := store.IngestReport(nid, 1, "h", false, []meter.Row{{
			ID: route, Epoch: 1, ResetID: 1, Up: up, Down: down,
		}}, 0, 0, 0, 0, 0, 0, nil, 0, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
	}
	report(1000, 5000)
	report(1500, 5600)
	report(80, 100)
	view, err := store.Traffic("", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(view.Rules) != 1 || view.Rules[0].ID != fid {
		t.Fatalf("rules %+v", view.Rules)
	}
	if view.Rules[0].Upload != 580 || view.Rules[0].Download != 700 {
		t.Fatalf("totals %+v", view.Rules[0])
	}
	if view.Rules[0].Name != "站点" || view.Rules[0].GroupName != "香港" {
		t.Fatalf("names %+v", view.Rules[0])
	}
	if len(view.Groups) != 1 || view.Groups[0].Total != 1280 || view.Today.Total != 1280 {
		t.Fatalf("group %+v today %+v", view.Groups, view.Today)
	}
	if len(view.Days) != 7 {
		t.Fatalf("days %d", len(view.Days))
	}
	if _, err := store.Traffic("2026-13-01", "2026-12-01"); err == nil {
		t.Fatal("bad date")
	}
}
