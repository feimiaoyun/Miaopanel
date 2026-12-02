package panel

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"relayd/internal/agentlink"
	"relayd/internal/engine"
)

func TestEnrollPushAndReport(t *testing.T) {
	dir := t.TempDir()
	store, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.EnsureAdmin("admin"); err != nil {
		t.Fatal(err)
	}
	id, token, err := store.CreateNode("lab")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddListener(id, ListenerIn{
		Bind: "127.0.0.1", Port: 0, Protocol: "tcp",
		Route: RouteIn{MatchType: "any", TargetHost: "127.0.0.1", TargetPort: 9, TargetIP: "v4"},
	}); err == nil {
		t.Fatal("port 0 should be rejected")
	}
	if _, err := store.AddListener(id, ListenerIn{
		Bind: "127.0.0.1", Port: 19111, Protocol: "udp",
		Route: RouteIn{MatchType: "sni_exact", MatchValue: "a.example", TargetHost: "127.0.0.1", TargetPort: 9, TargetIP: "v4"},
	}); err == nil {
		t.Fatal("udp sni should be rejected")
	}

	ps := New(store, "")
	srv := httptest.NewServer(ps.Handler())
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	data := filepath.Join(dir, "node")
	eng := engine.New(data)
	if err := eng.LoadAndStart(); err != nil {
		t.Fatal(err)
	}
	defer eng.Close()
	go agentlink.Run(ctx, eng, agentlink.Options{
		Panel:   srv.URL,
		Token:   token,
		DataDir: data,
		Version: "test",
	})

	deadline := time.Now().Add(8 * time.Second)
	var applied int64
	for time.Now().Before(deadline) {
		n, err := store.loadNode(id)
		if err == nil && n.Enrolled && n.Status == "online" && n.AppliedVersion >= 1 {
			applied = n.AppliedVersion
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if applied == 0 {
		n, _ := store.loadNode(id)
		t.Fatalf("node did not come online: %+v", n)
	}

	snap, err := store.AddListener(id, ListenerIn{
		Bind: "127.0.0.1", Port: 19123, Protocol: "tcp",
		Route: RouteIn{MatchType: "sni_exact", MatchValue: "Good.Example.", TargetHost: "127.0.0.1", TargetPort: 9, TargetIP: "v4"},
	})
	if err != nil {
		t.Fatal(err)
	}
	ps.Hub().PushSnapshot(id, snap)

	deadline = time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		n, err := store.loadNode(id)
		if err == nil && n.AppliedVersion == snap.Version && n.InSync && n.MemTotal > 0 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	n, _ := store.loadNode(id)
	t.Fatalf("push not applied: want %d got %+v", snap.Version, n)
}

func TestLoginGate(t *testing.T) {
	store, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.EnsureAdmin(""); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(New(store, "").Handler())
	defer srv.Close()
	res, err := http.Get(srv.URL + "/api/nodes")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status %d", res.StatusCode)
	}
	page, err := http.Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer page.Body.Close()
	if page.StatusCode != 200 {
		t.Fatalf("page %d", page.StatusCode)
	}
}

func TestForwardGroupFansOut(t *testing.T) {
	store, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	a, _, err := store.CreateNode("甲")
	if err != nil {
		t.Fatal(err)
	}
	b, _, err := store.CreateNode("乙")
	if err != nil {
		t.Fatal(err)
	}
	gid, err := store.CreateGroup("香港")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddMember(gid, a); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddMember(gid, b); err != nil {
		t.Fatal(err)
	}
	_, pushes, err := store.CreateForward(ForwardIn{
		Name: "站点", GroupID: gid, Port: 443, Proto: "both", Target: "1.2.3.4:8443",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(pushes) != 2 {
		t.Fatalf("pushes %d", len(pushes))
	}
	for _, id := range []string{a, b} {
		d, err := store.GetDetail(id)
		if err != nil {
			t.Fatal(err)
		}
		if len(d.Listeners) != 2 {
			t.Fatalf("%s listeners %+v", id, d.Listeners)
		}
		got := map[string]bool{}
		for _, l := range d.Listeners {
			got[l.Protocol] = true
			if l.Port != 443 || l.Bind != "0.0.0.0" {
				t.Fatalf("listen %+v", l)
			}
			if len(l.Routes) != 1 || l.Routes[0].TargetHost != "1.2.3.4" || l.Routes[0].TargetPort != 8443 {
				t.Fatalf("route %+v", l.Routes)
			}
		}
		if !got["tcp"] || !got["udp"] {
			t.Fatalf("protos %v", got)
		}
	}
	if _, _, err := store.CreateForward(ForwardIn{
		Name: "冲突", GroupID: gid, Port: 443, Proto: "tcp", Target: "9.9.9.9:1",
	}); err == nil {
		t.Fatal("same port should be rejected")
	}
	d, err := store.GetDetail(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Listeners) != 2 {
		t.Fatalf("conflict wiped listeners: %d", len(d.Listeners))
	}
	if _, err := store.RemoveMember(gid, b); err != nil {
		t.Fatal(err)
	}
	d, err = store.GetDetail(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Listeners) != 0 {
		t.Fatalf("removed member still listening: %+v", d.Listeners)
	}
	d, err = store.GetDetail(a)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Listeners) != 2 {
		t.Fatal("other member lost rules")
	}
	board, err := store.RulesBoard()
	if err != nil {
		t.Fatal(err)
	}
	if len(board.Forwards) != 1 || board.Forwards[0].Proto != "both" || board.Forwards[0].Members != 1 {
		t.Fatalf("board %+v", board.Forwards)
	}
}

func TestSNIMultiplex(t *testing.T) {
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
	rules := []ForwardIn{
		{Name: "精确", GroupID: gid, Port: 443, Proto: "both", Target: "10.0.0.1:443", SNI: "Example.COM."},
		{Name: "后缀", GroupID: gid, Port: 443, Proto: "tcp", Target: "10.0.0.2:443", SNI: "*.example.com"},
		{Name: "默认", GroupID: gid, Port: 443, Proto: "tcp", Target: "10.0.0.3:443", SNI: "*"},
	}
	for _, in := range rules {
		if _, _, err := store.CreateForward(in); err != nil {
			t.Fatal(in.Name, err)
		}
	}
	d, err := store.GetDetail(id)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Listeners) != 1 {
		t.Fatalf("listeners %+v", d.Listeners)
	}
	l := d.Listeners[0]
	if l.Protocol != "tcp" || l.Port != 443 || l.Bind != "0.0.0.0" || len(l.Routes) != 3 {
		t.Fatalf("listener %+v", l)
	}
	want := [][2]string{{"sni_exact", "example.com"}, {"sni_suffix", "example.com"}, {"fallback", ""}}
	for i, r := range l.Routes {
		if r.MatchType != want[i][0] || r.MatchValue != want[i][1] {
			t.Fatalf("route %d %+v", i, r)
		}
	}
	if _, _, err := store.CreateForward(ForwardIn{
		Name: "整口", GroupID: gid, Port: 443, Proto: "tcp", Target: "9.9.9.9:1",
	}); err == nil {
		t.Fatal("any on a multiplexed port should fail")
	}
	if _, _, err := store.CreateForward(ForwardIn{
		Name: "再默认", GroupID: gid, Port: 443, Proto: "tcp", Target: "9.9.9.9:2", SNI: "*",
	}); err == nil {
		t.Fatal("second fallback should fail")
	}
	if _, _, err := store.CreateForward(ForwardIn{
		Name: "报文", GroupID: gid, Port: 443, Proto: "udp", Target: "10.0.0.9:443",
	}); err != nil {
		t.Fatal(err)
	}
	d, err = store.GetDetail(id)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Listeners) != 2 {
		t.Fatalf("udp should share the port number: %+v", d.Listeners)
	}
	got := map[string]int{}
	for _, ln := range d.Listeners {
		got[ln.Protocol] = len(ln.Routes)
		if ln.Protocol == "udp" && (len(ln.Routes) != 1 || ln.Routes[0].MatchType != "any") {
			t.Fatalf("udp %+v", ln)
		}
	}
	if got["tcp"] != 3 || got["udp"] != 1 {
		t.Fatalf("counts %v", got)
	}
	board, err := store.RulesBoard()
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]ForwardView{}
	for _, f := range board.Forwards {
		byName[f.Name] = f
	}
	if byName["精确"].SNI != "example.com" || byName["精确"].Proto != "tcp" {
		t.Fatalf("exact %+v", byName["精确"])
	}
	if byName["后缀"].SNI != "*.example.com" || byName["默认"].SNI != "*" {
		t.Fatalf("board %+v", board.Forwards)
	}
}

func TestGetDetail(t *testing.T) {
	store, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	id, _, err := store.CreateNode("lab")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddListener(id, ListenerIn{
		Bind: "127.0.0.1", Port: 19081, Protocol: "tcp",
		Route: RouteIn{MatchType: "any", TargetHost: "10.0.0.8", TargetPort: 443, TargetIP: "v4", UpBps: 2048, QuotaBytes: 99},
	}); err != nil {
		t.Fatal(err)
	}
	done := make(chan Detail, 1)
	errc := make(chan error, 1)
	go func() {
		d, err := store.GetDetail(id)
		if err != nil {
			errc <- err
			return
		}
		done <- d
	}()
	select {
	case err := <-errc:
		t.Fatal(err)
	case d := <-done:
		if len(d.Listeners) != 1 || len(d.Listeners[0].Routes) != 1 {
			t.Fatalf("listeners %+v", d.Listeners)
		}
		r := d.Listeners[0].Routes[0]
		if r.UpBps != 2048 || r.QuotaBytes != 99 || r.TargetHost != "10.0.0.8" {
			t.Fatalf("route %+v", r)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("GetDetail blocked")
	}
}
