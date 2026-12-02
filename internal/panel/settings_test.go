package panel

import "testing"

func TestSiteName(t *testing.T) {
	store, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if store.SiteName() != "Miao面板" {
		t.Fatal(store.SiteName())
	}
	if err := store.SetSiteName("  云玖入口  "); err != nil {
		t.Fatal(err)
	}
	if store.SiteName() != "云玖入口" {
		t.Fatal(store.SiteName())
	}
	if err := store.SetSiteName(""); err == nil {
		t.Fatal("empty")
	}
}
