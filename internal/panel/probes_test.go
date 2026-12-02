package panel

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestBoardAndExternalProbe(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"cpu":12.5,"mem_used":100,"mem_total":200,"disk_used":5,"disk_total":10,"rx_bps":1000,"tx_bps":2000,"uptime_sec":90000}`))
	}))
	defer srv.Close()

	store, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	id, _, err := store.CreateNode("入口")
	if err != nil {
		t.Fatal(err)
	}
	gid, err := store.CreateGroup("香港")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddMember(gid, id); err != nil {
		t.Fatal(err)
	}
	if err := store.IngestReport(id, 1, "h", false, nil, 3, 10, 100, 0.1, 50, 80, nil, 7, 70, 86400*2); err != nil {
		t.Fatal(err)
	}
	pid, err := store.AddProbe("落地", "JP", "外部", srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	store.PullProbe(context.Background(), srv.Client(), pid, srv.URL)
	groups, err := store.Board()
	if err != nil {
		t.Fatal(err)
	}
	if len(groups) != 2 {
		t.Fatalf("groups %+v", groups)
	}
	if groups[0].Name != "香港" || len(groups[0].Rows) != 1 || groups[0].Rows[0].DiskTotal != 70 || groups[0].TxBps != 80 {
		t.Fatalf("node group %+v", groups[0])
	}
	if groups[1].Name != "外部" || groups[1].Rows[0].Status != "online" || groups[1].Rows[0].Region != "JP" || groups[1].TxBps != 2000 {
		t.Fatalf("ext group %+v", groups[1])
	}
	if _, err := store.AddProbe("坏", "", "", "ftp://example.com/x"); err == nil {
		t.Fatal("expected bad url")
	}
}
