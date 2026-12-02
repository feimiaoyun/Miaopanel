package panel

import "testing"

func TestImportNyanLines(t *testing.T) {
	store, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	gid, err := store.CreateGroup("自用HK")
	if err != nil {
		t.Fatal(err)
	}
	nid, _, err := store.CreateNode("入口")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddMember(gid, nid); err != nil {
		t.Fatal(err)
	}
	text := `
{"dest":["www.samsung.com:80"],"listen_port":80,"name":"三星","tls":{"sni":"www.samsung.com","origin_fetch":3}}
{"dest":["89.185.24.5:44526"],"listen_port":443,"name":"三星","tls":{"sni":"www.samsung.com","origin_fetch":3}}
{"dest":["83.147.61.143:44523"],"listen_port":35013,"name":"b香港03"}

{"dest":["ph3.deeprush.ai:20121"],"listen_port":40462,"name":"菲律宾"}
`
	res, _, err := store.ImportForwards(gid, text)
	if err != nil {
		t.Fatal(err)
	}
	if res.Created != 4 || len(res.Errors) != 0 {
		t.Fatalf("%+v", res)
	}
	board, err := store.RulesBoard()
	if err != nil {
		t.Fatal(err)
	}
	if len(board.Forwards) != 4 {
		t.Fatalf("rules %+v", board.Forwards)
	}
	byName := map[string]ForwardView{}
	for _, f := range board.Forwards {
		byName[f.Name+"@"+itoa(f.Port)] = f
	}
	if byName["三星@80"].SNI != "www.samsung.com" || byName["三星@80"].Proto != "tcp" || byName["三星@80"].Target != "www.samsung.com:80" {
		t.Fatalf("sni row %+v", byName["三星@80"])
	}
	if byName["b香港03@35013"].SNI != "" || byName["b香港03@35013"].Proto != "both" || byName["b香港03@35013"].Target != "83.147.61.143:44523" {
		t.Fatalf("plain row %+v", byName["b香港03@35013"])
	}
	again, _, err := store.ImportForwards(gid, `{"dest":["1.1.1.1:1"],"listen_port":80,"name":"撞车","tls":{"sni":"www.samsung.com"}}`)
	if err == nil || again.Created != 0 || len(again.Errors) != 1 {
		t.Fatalf("conflict %+v %v", again, err)
	}
	ids := make([]string, 0, len(board.Forwards))
	for _, f := range board.Forwards {
		ids = append(ids, f.ID)
	}
	if _, err := store.BatchForwards(ids[:2], "disable"); err != nil {
		t.Fatal(err)
	}
	board, err = store.RulesBoard()
	if err != nil {
		t.Fatal(err)
	}
	off := 0
	for _, f := range board.Forwards {
		if !f.Enabled {
			off++
		}
	}
	if off != 2 {
		t.Fatalf("disabled %d", off)
	}
	if _, err := store.BatchForwards(ids[:2], "enable"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.BatchForwards(ids, "delete"); err != nil {
		t.Fatal(err)
	}
	board, err = store.RulesBoard()
	if err != nil {
		t.Fatal(err)
	}
	if len(board.Forwards) != 0 {
		t.Fatalf("left %d", len(board.Forwards))
	}
	if err := store.RenameGroup(gid, "香港改名"); err != nil {
		t.Fatal(err)
	}
	if err := store.RenameNode(nid, "入口改名"); err != nil {
		t.Fatal(err)
	}
	board, err = store.RulesBoard()
	if err != nil {
		t.Fatal(err)
	}
	if board.Groups[0].Name != "香港改名" || board.Nodes[0].Name != "入口改名" {
		t.Fatalf("%+v %+v", board.Groups, board.Nodes)
	}
}

func itoa(n int) string {
	return fmtInt(n)
}

func fmtInt(n int) string {
	if n == 0 {
		return "0"
	}
	var b [16]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
