package panel

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"relayd/internal/config"
	"relayd/internal/meter"

	"golang.org/x/crypto/bcrypt"
	_ "modernc.org/sqlite"
)

// Store is the panel database. One process owns the file.
type Store struct {
	db  *sql.DB
	box *box
}

const schema = `
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY,
  username TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'admin',
  disabled INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL,
  expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS nodes (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  secret_enc BLOB,
  hostname TEXT NOT NULL DEFAULT '',
  version TEXT NOT NULL DEFAULT '',
  desired_version INTEGER NOT NULL DEFAULT 0,
  desired_hash TEXT NOT NULL DEFAULT '',
  applied_version INTEGER NOT NULL DEFAULT 0,
  applied_hash TEXT NOT NULL DEFAULT '',
  last_seen INTEGER NOT NULL DEFAULT 0,
  last_error TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS enroll_tokens (
  id INTEGER PRIMARY KEY,
  node_id TEXT NOT NULL,
  token_hash TEXT NOT NULL,
  token_enc BLOB,
  expires_at INTEGER NOT NULL,
  used_at INTEGER
);
CREATE TABLE IF NOT EXISTS listeners (
  id TEXT PRIMARY KEY,
  node_id TEXT NOT NULL,
  bind TEXT NOT NULL,
  port INTEGER NOT NULL,
  protocol TEXT NOT NULL,
  sort INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS routes (
  id TEXT PRIMARY KEY,
  listener_id TEXT NOT NULL,
  node_id TEXT NOT NULL,
  match_type TEXT NOT NULL,
  match_value TEXT NOT NULL DEFAULT '',
  target_host TEXT NOT NULL,
  target_port INTEGER NOT NULL,
  target_ip TEXT NOT NULL DEFAULT 'auto',
  up_bps INTEGER NOT NULL DEFAULT 0,
  down_bps INTEGER NOT NULL DEFAULT 0,
  quota_bytes INTEGER NOT NULL DEFAULT 0,
  reset_id INTEGER NOT NULL DEFAULT 0,
  max_conns INTEGER NOT NULL DEFAULT 0,
  proxy_protocol INTEGER NOT NULL DEFAULT 0,
  sort INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS revisions (
  id INTEGER PRIMARY KEY,
  node_id TEXT NOT NULL,
  version INTEGER NOT NULL,
  hash TEXT NOT NULL,
  snapshot TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS cursors (
  node_id TEXT NOT NULL,
  rule_id TEXT NOT NULL,
  epoch INTEGER NOT NULL,
  reset_id INTEGER NOT NULL,
  up INTEGER NOT NULL,
  down INTEGER NOT NULL,
  at INTEGER NOT NULL,
  PRIMARY KEY (node_id, rule_id)
);
CREATE TABLE IF NOT EXISTS rule_live (
  node_id TEXT NOT NULL,
  rule_id TEXT NOT NULL,
  up INTEGER NOT NULL,
  down INTEGER NOT NULL,
  up_bps INTEGER NOT NULL,
  down_bps INTEGER NOT NULL,
  conns INTEGER NOT NULL,
  reset_id INTEGER NOT NULL,
  epoch INTEGER NOT NULL,
  PRIMARY KEY (node_id, rule_id)
);
CREATE TABLE IF NOT EXISTS traffic_minutes (
  node_id TEXT NOT NULL,
  rule_id TEXT NOT NULL,
  bucket INTEGER NOT NULL,
  up INTEGER NOT NULL,
  down INTEGER NOT NULL,
  PRIMARY KEY (node_id, rule_id, bucket)
);
CREATE TABLE IF NOT EXISTS metric_latest (
  node_id TEXT PRIMARY KEY,
  cpu REAL NOT NULL DEFAULT 0,
  mem_used INTEGER NOT NULL DEFAULT 0,
  mem_total INTEGER NOT NULL DEFAULT 0,
  load1 REAL NOT NULL DEFAULT 0,
  rx_bps INTEGER NOT NULL DEFAULT 0,
  tx_bps INTEGER NOT NULL DEFAULT 0,
  up_bps INTEGER NOT NULL DEFAULT 0,
  down_bps INTEGER NOT NULL DEFAULT 0,
  net_json TEXT NOT NULL DEFAULT '[]',
  at INTEGER NOT NULL DEFAULT 0,
  disk_used INTEGER NOT NULL DEFAULT 0,
  disk_total INTEGER NOT NULL DEFAULT 0,
  uptime_sec INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS metric_samples (
  node_id TEXT NOT NULL,
  at INTEGER NOT NULL,
  cpu REAL NOT NULL,
  mem REAL NOT NULL,
  load1 REAL NOT NULL,
  rx_bps INTEGER NOT NULL,
  tx_bps INTEGER NOT NULL,
  up_bps INTEGER NOT NULL,
  down_bps INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_samples ON metric_samples(node_id, at);
CREATE TABLE IF NOT EXISTS daily_traffic_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  date TEXT NOT NULL,
  rule_id TEXT NOT NULL,
  group_id TEXT NOT NULL DEFAULT '',
  upload_bytes INTEGER NOT NULL DEFAULT 0,
  download_bytes INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL,
  UNIQUE(date, rule_id)
);
CREATE INDEX IF NOT EXISTS idx_daily_group ON daily_traffic_logs(date, group_id);
CREATE TABLE IF NOT EXISTS entry_groups (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS group_members (
  group_id TEXT NOT NULL,
  node_id TEXT NOT NULL,
  PRIMARY KEY (group_id, node_id)
);
CREATE TABLE IF NOT EXISTS forwards (
  id TEXT PRIMARY KEY,
  group_id TEXT NOT NULL,
  name TEXT NOT NULL,
  bind TEXT NOT NULL,
  port INTEGER NOT NULL,
  proto TEXT NOT NULL,
  target_host TEXT NOT NULL,
  target_port INTEGER NOT NULL,
  target_ip TEXT NOT NULL DEFAULT 'auto',
  up_bps INTEGER NOT NULL DEFAULT 0,
  down_bps INTEGER NOT NULL DEFAULT 0,
  quota_bytes INTEGER NOT NULL DEFAULT 0,
  reset_id INTEGER NOT NULL DEFAULT 0,
  max_conns INTEGER NOT NULL DEFAULT 0,
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL,
  match_type TEXT NOT NULL DEFAULT 'any',
  match_value TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS ext_probes (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  region TEXT NOT NULL DEFAULT '',
  group_name TEXT NOT NULL DEFAULT '',
  url TEXT NOT NULL,
  cpu REAL NOT NULL DEFAULT 0,
  mem_used INTEGER NOT NULL DEFAULT 0,
  mem_total INTEGER NOT NULL DEFAULT 0,
  disk_used INTEGER NOT NULL DEFAULT 0,
  disk_total INTEGER NOT NULL DEFAULT 0,
  rx_bps INTEGER NOT NULL DEFAULT 0,
  tx_bps INTEGER NOT NULL DEFAULT 0,
  uptime_sec INTEGER NOT NULL DEFAULT 0,
  last_ok INTEGER NOT NULL DEFAULT 0,
  last_err TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL
);
`

// Open creates or opens the sqlite file and a master key beside it.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	key, err := loadMaster(filepath.Join(dir, "master.key"))
	if err != nil {
		return nil, err
	}
	bx, err := newBox(key)
	if err != nil {
		return nil, err
	}
	dsn := "file:" + filepath.Join(dir, "panel.db") + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(ON)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	s := &Store{db: db, box: bx}
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, err
	}
	if err := ensureForwardColumns(db); err != nil {
		db.Close()
		return nil, err
	}
	if err := ensureMetricColumns(db); err != nil {
		db.Close()
		return nil, err
	}
	if err := ensureUserColumns(db); err != nil {
		db.Close()
		return nil, err
	}
	if _, err := db.Exec(`UPDATE settings SET value='Miao面板' WHERE key='site_name' AND value='转发面板'`); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error { return s.db.Close() }

// ensureForwardColumns adds SNI fields on databases created before multiplexing.
// CREATE TABLE IF NOT EXISTS does not alter an existing forwards table.
func ensureForwardColumns(db *sql.DB) error {
	rows, err := db.Query(`PRAGMA table_info(forwards)`)
	if err != nil {
		return err
	}
	have := map[string]bool{}
	for rows.Next() {
		var cid, notnull, pk int
		var name, typ string
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &typ, &notnull, &dflt, &pk); err != nil {
			rows.Close()
			return err
		}
		have[name] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if !have["match_type"] {
		if _, err := db.Exec(`ALTER TABLE forwards ADD COLUMN match_type TEXT NOT NULL DEFAULT 'any'`); err != nil {
			return err
		}
	}
	if !have["match_value"] {
		if _, err := db.Exec(`ALTER TABLE forwards ADD COLUMN match_value TEXT NOT NULL DEFAULT ''`); err != nil {
			return err
		}
	}
	return nil
}

func ensureMetricColumns(db *sql.DB) error {
	rows, err := db.Query(`PRAGMA table_info(metric_latest)`)
	if err != nil {
		return err
	}
	have := map[string]bool{}
	for rows.Next() {
		var cid, notnull, pk int
		var name, typ string
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &typ, &notnull, &dflt, &pk); err != nil {
			rows.Close()
			return err
		}
		have[name] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, col := range []string{"disk_used", "disk_total", "uptime_sec"} {
		if have[col] {
			continue
		}
		if _, err := db.Exec(`ALTER TABLE metric_latest ADD COLUMN ` + col + ` INTEGER NOT NULL DEFAULT 0`); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) EnsureAdmin(password string) error {
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	if password == "" {
		password = "admin"
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT INTO users(username, password_hash, role, created_at) VALUES(?,?,?,?)`, "admin", string(hash), "admin", time.Now().Unix())
	return err
}

func (s *Store) DefaultPassword() bool {
	var hash string
	if err := s.db.QueryRow(`SELECT password_hash FROM users WHERE username=?`, "admin").Scan(&hash); err != nil {
		return false
	}
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte("admin")) == nil
}

func (s *Store) Login(username, password string) (string, error) {
	var id int64
	var hash, role string
	var disabled int
	err := s.db.QueryRow(`SELECT id, password_hash, IFNULL(role,'admin'), disabled FROM users WHERE username=?`, username).Scan(&id, &hash, &role, &disabled)
	if err != nil {
		return "", fmt.Errorf("账号或口令不对")
	}
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) != nil {
		return "", fmt.Errorf("账号或口令不对")
	}
	if disabled != 0 {
		return "", fmt.Errorf("账号已停用")
	}
	sid := newID("s_")
	exp := time.Now().Add(7 * 24 * time.Hour).Unix()
	_, err = s.db.Exec(`INSERT INTO sessions(id, user_id, expires) VALUES(?,?,?)`, sid, id, exp)
	return sid, err
}

func (s *Store) UserID(sid string) (int64, bool) {
	id, _, _, ok := s.Who(sid)
	return id, ok
}

// Who returns the account behind a session. Disabled accounts are logged out.
func (s *Store) Who(sid string) (id int64, username, role string, ok bool) {
	var exp int64
	var disabled int
	err := s.db.QueryRow(`SELECT u.id, u.username, IFNULL(u.role,'admin'), u.disabled, s.expires
		FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id=?`, sid).Scan(&id, &username, &role, &disabled, &exp)
	if err != nil || exp < time.Now().Unix() || disabled != 0 || username == "" {
		return 0, "", "", false
	}
	if role != "admin" && role != "staff" {
		role = "staff"
	}
	return id, username, role, true
}

func (s *Store) Logout(sid string) {
	_, _ = s.db.Exec(`DELETE FROM sessions WHERE id=?`, sid)
}

func (s *Store) ChangePassword(userID int64, old, next string) error {
	if len(next) < 8 {
		return fmt.Errorf("新口令至少 8 位")
	}
	var hash string
	if err := s.db.QueryRow(`SELECT password_hash FROM users WHERE id=?`, userID).Scan(&hash); err != nil {
		return err
	}
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(old)) != nil {
		return fmt.Errorf("原口令不对")
	}
	nh, err := bcrypt.GenerateFromPassword([]byte(next), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`UPDATE users SET password_hash=? WHERE id=?`, string(nh), userID)
	if err != nil {
		return err
	}
	_, _ = s.db.Exec(`DELETE FROM sessions WHERE user_id=?`, userID)
	return nil
}

// Node is the list/detail header.
type Node struct {
	ID             string  `json:"id"`
	Name           string  `json:"name"`
	Hostname       string  `json:"hostname"`
	Version        string  `json:"version"`
	Status         string  `json:"status"`
	Enrolled       bool    `json:"enrolled"`
	InSync         bool    `json:"in_sync"`
	DesiredVersion int64   `json:"desired_version"`
	AppliedVersion int64   `json:"applied_version"`
	LastSeen       int64   `json:"last_seen"`
	LastError      string  `json:"last_error"`
	Token          string  `json:"token,omitempty"`
	TokenExpires   int64   `json:"token_expires,omitempty"`
	CPU            float64 `json:"cpu_pct"`
	MemUsed        int64   `json:"mem_used"`
	MemTotal       int64   `json:"mem_total"`
	Load           float64 `json:"load1"`
	RxBps          int64   `json:"rx_bps"`
	TxBps          int64   `json:"tx_bps"`
	Up             int64   `json:"up"`
	Down           int64   `json:"down"`
	UpBps          int64   `json:"up_bps"`
	DownBps        int64   `json:"down_bps"`
	RuleCount      int     `json:"rule_count"`
}

type RouteIn struct {
	MatchType     string `json:"match_type"`
	MatchValue    string `json:"match_value"`
	TargetHost    string `json:"target_host"`
	TargetPort    int    `json:"target_port"`
	TargetIP      string `json:"target_ip"`
	UpBps         int64  `json:"up_bps"`
	DownBps       int64  `json:"down_bps"`
	QuotaBytes    int64  `json:"quota_bytes"`
	MaxConns      int    `json:"max_conns"`
	ProxyProtocol int    `json:"proxy_protocol"`
}

type RouteView struct {
	RouteIn
	ID         string `json:"id"`
	ResetID    int64  `json:"reset_id"`
	Up         int64  `json:"up"`
	Down       int64  `json:"down"`
	UpBpsNow   int64  `json:"up_bps_now"`
	DownBpsNow int64  `json:"down_bps_now"`
	Conns      int64  `json:"conns"`
}

type ListenerView struct {
	ID       string      `json:"id"`
	Bind     string      `json:"bind"`
	Port     int         `json:"port"`
	Protocol string      `json:"protocol"`
	Routes   []RouteView `json:"routes"`
}

type SamplePoint struct {
	T    int64   `json:"t"`
	CPU  float64 `json:"cpu"`
	Mem  float64 `json:"mem"`
	Load float64 `json:"load"`
	Rx   int64   `json:"rx"`
	Tx   int64   `json:"tx"`
	Up   int64   `json:"up"`
	Down int64   `json:"down"`
}

type MinutePoint struct {
	T    int64 `json:"t"`
	Up   int64 `json:"up"`
	Down int64 `json:"down"`
}

type NICView struct {
	Name  string `json:"name"`
	RxBps int64  `json:"rx_bps"`
	TxBps int64  `json:"tx_bps"`
}

type Detail struct {
	Node      Node           `json:"node"`
	Listeners []ListenerView `json:"listeners"`
	Samples   []SamplePoint  `json:"samples"`
	Minutes   []MinutePoint  `json:"minutes"`
	Net       []NICView      `json:"net"`
}

func (s *Store) CreateNode(name string) (string, string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", "", fmt.Errorf("节点名称不能为空")
	}
	id := newID("nd_")
	now := time.Now().Unix()
	if _, err := s.db.Exec(`INSERT INTO nodes(id, name, created_at) VALUES(?,?,?)`, id, name, now); err != nil {
		return "", "", err
	}
	token, err := s.issueToken(id, false)
	if err != nil {
		return "", "", err
	}
	if _, err := s.mutate(id, func(tx *sql.Tx) error { return nil }); err != nil {
		return "", "", err
	}
	return id, token, nil
}

func (s *Store) RenameNode(id, name string) error {
	name, err := cleanLabel(name, "节点")
	if err != nil {
		return err
	}
	var cur string
	err = s.db.QueryRow(`SELECT name FROM nodes WHERE id=?`, id).Scan(&cur)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("节点不存在")
	}
	if err != nil {
		return err
	}
	if cur == name {
		return nil
	}
	_, err = s.db.Exec(`UPDATE nodes SET name=? WHERE id=?`, name, id)
	return err
}

func (s *Store) issueToken(nodeID string, rotate bool) (string, error) {
	raw, err := randToken()
	if err != nil {
		return "", err
	}
	enc, err := s.box.Seal([]byte(raw))
	if err != nil {
		return "", err
	}
	exp := time.Now().Add(30 * time.Minute).Unix()
	err = s.tx(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`DELETE FROM enroll_tokens WHERE node_id=? AND used_at IS NULL`, nodeID); err != nil {
			return err
		}
		if rotate {
			if _, err := tx.Exec(`UPDATE nodes SET secret_enc=NULL WHERE id=?`, nodeID); err != nil {
				return err
			}
		}
		_, err := tx.Exec(`INSERT INTO enroll_tokens(node_id, token_hash, token_enc, expires_at) VALUES(?,?,?,?)`,
			nodeID, tokenHash(raw), enc, exp)
		return err
	})
	return raw, err
}

func (s *Store) RotateToken(nodeID string) (string, error) {
	if _, err := s.nodeExists(nodeID); err != nil {
		return "", err
	}
	return s.issueToken(nodeID, true)
}

func (s *Store) nodeExists(id string) (string, error) {
	var name string
	err := s.db.QueryRow(`SELECT name FROM nodes WHERE id=?`, id).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("节点不存在")
	}
	return name, err
}

func (s *Store) DeleteNode(id string) error {
	return s.tx(func(tx *sql.Tx) error {
		for _, q := range []string{
			`DELETE FROM routes WHERE node_id=?`,
			`DELETE FROM listeners WHERE node_id=?`,
			`DELETE FROM enroll_tokens WHERE node_id=?`,
			`DELETE FROM revisions WHERE node_id=?`,
			`DELETE FROM cursors WHERE node_id=?`,
			`DELETE FROM rule_live WHERE node_id=?`,
			`DELETE FROM traffic_minutes WHERE node_id=?`,
			`DELETE FROM metric_latest WHERE node_id=?`,
			`DELETE FROM metric_samples WHERE node_id=?`,
			`DELETE FROM group_members WHERE node_id=?`,
			`DELETE FROM nodes WHERE id=?`,
		} {
			if _, err := tx.Exec(q, id); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Store) ListNodes() ([]Node, error) {
	rows, err := s.db.Query(`SELECT id FROM nodes ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	out := make([]Node, 0, len(ids))
	for _, id := range ids {
		n, err := s.loadNode(id)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, nil
}

func (s *Store) GetDetail(id string) (Detail, error) {
	n, err := s.loadNode(id)
	if err != nil {
		return Detail{}, err
	}
	ls, err := s.loadListeners(id)
	if err != nil {
		return Detail{}, err
	}
	samples, err := s.loadSamples(id)
	if err != nil {
		return Detail{}, err
	}
	mins, err := s.loadMinutes(id)
	if err != nil {
		return Detail{}, err
	}
	var netJSON string
	_ = s.db.QueryRow(`SELECT net_json FROM metric_latest WHERE node_id=?`, id).Scan(&netJSON)
	var nets []NICView
	if netJSON != "" {
		_ = json.Unmarshal([]byte(netJSON), &nets)
	}
	if nets == nil {
		nets = []NICView{}
	}
	if samples == nil {
		samples = []SamplePoint{}
	}
	if mins == nil {
		mins = []MinutePoint{}
	}
	return Detail{Node: n, Listeners: ls, Samples: samples, Minutes: mins, Net: nets}, nil
}

func (s *Store) loadNode(id string) (Node, error) {
	var n Node
	var enrolled int
	err := s.db.QueryRow(`
		SELECT id, name, hostname, version, desired_version, applied_version,
		       last_seen, last_error, CASE WHEN secret_enc IS NOT NULL AND length(secret_enc)>0 THEN 1 ELSE 0 END
		FROM nodes WHERE id=?`, id).Scan(
		&n.ID, &n.Name, &n.Hostname, &n.Version, &n.DesiredVersion, &n.AppliedVersion,
		&n.LastSeen, &n.LastError, &enrolled,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return n, fmt.Errorf("节点不存在")
	}
	if err != nil {
		return n, err
	}
	n.Enrolled = enrolled == 1
	var dhash, ahash string
	_ = s.db.QueryRow(`SELECT desired_hash, applied_hash FROM nodes WHERE id=?`, id).Scan(&dhash, &ahash)
	n.InSync = n.Enrolled && dhash != "" && dhash == ahash
	n.Status = nodeStatus(n.Enrolled, n.LastSeen)
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM routes WHERE node_id=?`, id).Scan(&n.RuleCount)
	_ = s.db.QueryRow(`SELECT IFNULL(SUM(up),0), IFNULL(SUM(down),0), IFNULL(SUM(up_bps),0), IFNULL(SUM(down_bps),0) FROM rule_live WHERE node_id=?`, id).
		Scan(&n.Up, &n.Down, &n.UpBps, &n.DownBps)
	_ = s.db.QueryRow(`SELECT cpu, mem_used, mem_total, load1, rx_bps, tx_bps FROM metric_latest WHERE node_id=?`, id).
		Scan(&n.CPU, &n.MemUsed, &n.MemTotal, &n.Load, &n.RxBps, &n.TxBps)
	tok, exp := s.activeToken(id)
	n.Token = tok
	n.TokenExpires = exp
	return n, nil
}

func nodeStatus(enrolled bool, last int64) string {
	if !enrolled {
		return "pending"
	}
	if last == 0 {
		return "offline"
	}
	d := time.Now().Unix() - last
	switch {
	case d < 6:
		return "online"
	case d < 20:
		return "delayed"
	default:
		return "offline"
	}
}

func (s *Store) activeToken(nodeID string) (string, int64) {
	var enc []byte
	var exp int64
	err := s.db.QueryRow(`SELECT token_enc, expires_at FROM enroll_tokens WHERE node_id=? AND used_at IS NULL ORDER BY id DESC LIMIT 1`, nodeID).Scan(&enc, &exp)
	if err != nil || len(enc) == 0 || exp < time.Now().Unix() {
		return "", 0
	}
	b, err := s.box.Open(enc)
	if err != nil {
		return "", 0
	}
	return string(b), exp
}

func (s *Store) loadListeners(nodeID string) ([]ListenerView, error) {
	// Queries stay sequential. MaxOpenConns is 1, so a query opened while
	// another rows set is live waits forever for a connection.
	rows, err := s.db.Query(`SELECT id, bind, port, protocol FROM listeners WHERE node_id=? ORDER BY sort, port`, nodeID)
	if err != nil {
		return nil, err
	}
	var out []ListenerView
	byID := map[string]*ListenerView{}
	for rows.Next() {
		var l ListenerView
		if err := rows.Scan(&l.ID, &l.Bind, &l.Port, &l.Protocol); err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, l)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	for i := range out {
		byID[out[i].ID] = &out[i]
		out[i].Routes = []RouteView{}
	}

	rs, err := s.db.Query(`SELECT listener_id, id, match_type, match_value, target_host, target_port, target_ip, up_bps, down_bps, quota_bytes, reset_id, max_conns, proxy_protocol FROM routes WHERE node_id=? ORDER BY sort, id`, nodeID)
	if err != nil {
		return nil, err
	}
	var routes []RouteView
	var owners []string
	for rs.Next() {
		var owner string
		var r RouteView
		if err := rs.Scan(&owner, &r.ID, &r.MatchType, &r.MatchValue, &r.TargetHost, &r.TargetPort, &r.TargetIP, &r.UpBps, &r.DownBps, &r.QuotaBytes, &r.ResetID, &r.MaxConns, &r.ProxyProtocol); err != nil {
			rs.Close()
			return nil, err
		}
		owners = append(owners, owner)
		routes = append(routes, r)
	}
	if err := rs.Err(); err != nil {
		rs.Close()
		return nil, err
	}
	rs.Close()

	live := map[string][5]int64{}
	lr, err := s.db.Query(`SELECT rule_id, up, down, up_bps, down_bps, conns FROM rule_live WHERE node_id=?`, nodeID)
	if err != nil {
		return nil, err
	}
	for lr.Next() {
		var id string
		var v [5]int64
		if err := lr.Scan(&id, &v[0], &v[1], &v[2], &v[3], &v[4]); err != nil {
			lr.Close()
			return nil, err
		}
		live[id] = v
	}
	if err := lr.Err(); err != nil {
		lr.Close()
		return nil, err
	}
	lr.Close()

	for i := range routes {
		if v, ok := live[routes[i].ID]; ok {
			routes[i].Up = v[0]
			routes[i].Down = v[1]
			routes[i].UpBpsNow = v[2]
			routes[i].DownBpsNow = v[3]
			routes[i].Conns = v[4]
		}
		if parent := byID[owners[i]]; parent != nil {
			parent.Routes = append(parent.Routes, routes[i])
		}
	}
	if out == nil {
		out = []ListenerView{}
	}
	return out, nil
}

func (s *Store) loadSamples(nodeID string) ([]SamplePoint, error) {
	since := time.Now().Add(-30 * time.Minute).Unix()
	rows, err := s.db.Query(`SELECT at, cpu, mem, load1, rx_bps, tx_bps, up_bps, down_bps FROM metric_samples WHERE node_id=? AND at>=? ORDER BY at`, nodeID, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SamplePoint
	for rows.Next() {
		var p SamplePoint
		if err := rows.Scan(&p.T, &p.CPU, &p.Mem, &p.Load, &p.Rx, &p.Tx, &p.Up, &p.Down); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

func (s *Store) loadMinutes(nodeID string) ([]MinutePoint, error) {
	since := time.Now().Unix()/60 - 60
	rows, err := s.db.Query(`SELECT bucket, SUM(up), SUM(down) FROM traffic_minutes WHERE node_id=? AND bucket>=? GROUP BY bucket ORDER BY bucket`, nodeID, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []MinutePoint
	for rows.Next() {
		var p MinutePoint
		if err := rows.Scan(&p.T, &p.Up, &p.Down); err != nil {
			return nil, err
		}
		p.T *= 60
		out = append(out, p)
	}
	return out, nil
}

type ListenerIn struct {
	Bind     string  `json:"bind"`
	Port     int     `json:"port"`
	Protocol string  `json:"protocol"`
	Route    RouteIn `json:"route"`
}

func (s *Store) AddListener(nodeID string, in ListenerIn) (*config.Snapshot, error) {
	if _, err := s.nodeExists(nodeID); err != nil {
		return nil, err
	}
	in.Protocol = strings.ToLower(strings.TrimSpace(in.Protocol))
	in.Bind = strings.TrimSpace(in.Bind)
	if in.Bind == "" {
		in.Bind = "0.0.0.0"
	}
	lid := newID("ln_")
	rid := newID("rt_")
	route := normalizeRoute(in.Route)
	return s.mutate(nodeID, func(tx *sql.Tx) error {
		var sort int
		_ = tx.QueryRow(`SELECT IFNULL(MAX(sort),0)+1 FROM listeners WHERE node_id=?`, nodeID).Scan(&sort)
		if _, err := tx.Exec(`INSERT INTO listeners(id, node_id, bind, port, protocol, sort) VALUES(?,?,?,?,?,?)`,
			lid, nodeID, in.Bind, in.Port, in.Protocol, sort); err != nil {
			return err
		}
		return insertRoute(tx, rid, lid, nodeID, route, 0)
	})
}

func (s *Store) AddRoute(nodeID, listenerID string, in RouteIn) (*config.Snapshot, error) {
	var got string
	if err := s.db.QueryRow(`SELECT node_id FROM listeners WHERE id=?`, listenerID).Scan(&got); err != nil || got != nodeID {
		return nil, fmt.Errorf("入口不存在")
	}
	rid := newID("rt_")
	route := normalizeRoute(in)
	return s.mutate(nodeID, func(tx *sql.Tx) error {
		var sort int
		_ = tx.QueryRow(`SELECT IFNULL(MAX(sort),0)+1 FROM routes WHERE listener_id=?`, listenerID).Scan(&sort)
		return insertRoute(tx, rid, listenerID, nodeID, route, sort)
	})
}

func (s *Store) UpdateRoute(nodeID, routeID string, in RouteIn) (*config.Snapshot, error) {
	route := normalizeRoute(in)
	return s.mutate(nodeID, func(tx *sql.Tx) error {
		res, err := tx.Exec(`UPDATE routes SET match_type=?, match_value=?, target_host=?, target_port=?, target_ip=?, up_bps=?, down_bps=?, quota_bytes=?, max_conns=?, proxy_protocol=? WHERE id=? AND node_id=?`,
			route.MatchType, route.MatchValue, route.TargetHost, route.TargetPort, route.TargetIP, route.UpBps, route.DownBps, route.QuotaBytes, route.MaxConns, route.ProxyProtocol, routeID, nodeID)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		if n == 0 {
			return fmt.Errorf("规则不存在")
		}
		return nil
	})
}

func (s *Store) ResetQuota(nodeID, routeID string) (*config.Snapshot, error) {
	return s.mutate(nodeID, func(tx *sql.Tx) error {
		res, err := tx.Exec(`UPDATE routes SET reset_id=reset_id+1 WHERE id=? AND node_id=?`, routeID, nodeID)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		if n == 0 {
			return fmt.Errorf("规则不存在")
		}
		return nil
	})
}

func (s *Store) DeleteRoute(nodeID, routeID string) (*config.Snapshot, error) {
	return s.mutate(nodeID, func(tx *sql.Tx) error {
		var lid string
		if err := tx.QueryRow(`SELECT listener_id FROM routes WHERE id=? AND node_id=?`, routeID, nodeID).Scan(&lid); err != nil {
			return fmt.Errorf("规则不存在")
		}
		if _, err := tx.Exec(`DELETE FROM routes WHERE id=?`, routeID); err != nil {
			return err
		}
		var left int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM routes WHERE listener_id=?`, lid).Scan(&left); err != nil {
			return err
		}
		if left == 0 {
			_, err := tx.Exec(`DELETE FROM listeners WHERE id=?`, lid)
			return err
		}
		return nil
	})
}

func (s *Store) DeleteListener(nodeID, listenerID string) (*config.Snapshot, error) {
	return s.mutate(nodeID, func(tx *sql.Tx) error {
		res, err := tx.Exec(`DELETE FROM listeners WHERE id=? AND node_id=?`, listenerID, nodeID)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		if n == 0 {
			return fmt.Errorf("入口不存在")
		}
		_, err = tx.Exec(`DELETE FROM routes WHERE listener_id=?`, listenerID)
		return err
	})
}

func normalizeRoute(in RouteIn) RouteIn {
	in.MatchType = strings.ToLower(strings.TrimSpace(in.MatchType))
	in.MatchValue = strings.TrimSpace(in.MatchValue)
	in.TargetHost = strings.TrimSpace(in.TargetHost)
	in.TargetIP = strings.ToLower(strings.TrimSpace(in.TargetIP))
	if in.TargetIP == "" {
		in.TargetIP = "auto"
	}
	if in.MatchType == "any" || in.MatchType == "fallback" {
		in.MatchValue = ""
	}
	if in.ProxyProtocol != 1 {
		in.ProxyProtocol = 0
	}
	return in
}

func insertRoute(tx *sql.Tx, id, lid, nodeID string, r RouteIn, sort int) error {
	_, err := tx.Exec(`INSERT INTO routes(id, listener_id, node_id, match_type, match_value, target_host, target_port, target_ip, up_bps, down_bps, quota_bytes, max_conns, proxy_protocol, sort) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		id, lid, nodeID, r.MatchType, r.MatchValue, r.TargetHost, r.TargetPort, r.TargetIP, r.UpBps, r.DownBps, r.QuotaBytes, r.MaxConns, r.ProxyProtocol, sort)
	return err
}

func (s *Store) mutate(nodeID string, change func(*sql.Tx) error) (*config.Snapshot, error) {
	var snap *config.Snapshot
	err := s.tx(func(tx *sql.Tx) error {
		if err := change(tx); err != nil {
			return err
		}
		var ver int64
		if err := tx.QueryRow(`SELECT desired_version FROM nodes WHERE id=?`, nodeID).Scan(&ver); err != nil {
			return fmt.Errorf("节点不存在")
		}
		ver++
		built, err := loadSnap(tx, nodeID, ver)
		if err != nil {
			return err
		}
		built.Normalize()
		if err := built.Validate(); err != nil {
			return fmt.Errorf("规则校验失败：%w", err)
		}
		h, err := config.CanonicalHash(*built)
		if err != nil {
			return err
		}
		built.Hash = h
		body, err := json.Marshal(built)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE nodes SET desired_version=?, desired_hash=? WHERE id=?`, ver, h, nodeID); err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO revisions(node_id, version, hash, snapshot, created_at) VALUES(?,?,?,?,?)`, nodeID, ver, h, string(body), time.Now().Unix()); err != nil {
			return err
		}
		_, _ = tx.Exec(`DELETE FROM revisions WHERE node_id=? AND id NOT IN (SELECT id FROM revisions WHERE node_id=? ORDER BY id DESC LIMIT 30)`, nodeID, nodeID)
		snap = built
		return nil
	})
	return snap, err
}

func loadSnap(tx *sql.Tx, nodeID string, ver int64) (*config.Snapshot, error) {
	snap := &config.Snapshot{Version: ver, NodeID: nodeID}
	rows, err := tx.Query(`SELECT id, bind, port, protocol FROM listeners WHERE node_id=? ORDER BY sort, port, id`, nodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var l config.Listener
		if err := rows.Scan(&l.ID, &l.Bind, &l.Port, &l.Protocol); err != nil {
			return nil, err
		}
		rs, err := tx.Query(`SELECT id, match_type, match_value, target_host, target_port, target_ip, up_bps, down_bps, quota_bytes, reset_id, max_conns, proxy_protocol FROM routes WHERE listener_id=? ORDER BY sort, id`, l.ID)
		if err != nil {
			return nil, err
		}
		for rs.Next() {
			var r config.Route
			if err := rs.Scan(&r.ID, &r.Match.Type, &r.Match.Value, &r.Target.Host, &r.Target.Port, &r.Target.IP, &r.Limits.UpBps, &r.Limits.DownBps, &r.Limits.QuotaBytes, &r.Limits.ResetID, &r.Limits.MaxConns, &r.ProxyProtocol); err != nil {
				rs.Close()
				return nil, err
			}
			l.Routes = append(l.Routes, r)
		}
		rs.Close()
		snap.Listeners = append(snap.Listeners, l)
	}
	if snap.Listeners == nil {
		snap.Listeners = []config.Listener{}
	}
	return snap, nil
}

func (s *Store) tx(fn func(*sql.Tx) error) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

// Enroll burns a token and returns the new secret.
func (s *Store) Enroll(token, hostname, version string) (nodeID, secretB64, name string, err error) {
	if token == "" {
		return "", "", "", fmt.Errorf("missing token")
	}
	secret, b64, err := randSecret()
	if err != nil {
		return "", "", "", err
	}
	enc, err := s.box.Seal(secret)
	if err != nil {
		return "", "", "", err
	}
	err = s.tx(func(tx *sql.Tx) error {
		var id int64
		var exp sql.NullInt64
		var used sql.NullInt64
		err := tx.QueryRow(`SELECT id, node_id, expires_at, used_at FROM enroll_tokens WHERE token_hash=?`, tokenHash(token)).Scan(&id, &nodeID, &exp, &used)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("token rejected")
		}
		if err != nil {
			return err
		}
		if used.Valid || !exp.Valid || exp.Int64 < time.Now().Unix() {
			return fmt.Errorf("token rejected")
		}
		if err := tx.QueryRow(`SELECT name FROM nodes WHERE id=?`, nodeID).Scan(&name); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE enroll_tokens SET used_at=?, token_enc=NULL WHERE id=?`, time.Now().Unix(), id); err != nil {
			return err
		}
		_, err = tx.Exec(`UPDATE nodes SET secret_enc=?, hostname=?, version=?, last_seen=? WHERE id=?`, enc, hostname, version, time.Now().Unix(), nodeID)
		return err
	})
	if err != nil {
		return "", "", "", err
	}
	return nodeID, b64, name, nil
}

func (s *Store) Secret(nodeID string) ([]byte, error) {
	var enc []byte
	err := s.db.QueryRow(`SELECT secret_enc FROM nodes WHERE id=?`, nodeID).Scan(&enc)
	if err != nil || len(enc) == 0 {
		return nil, fmt.Errorf("unknown node")
	}
	return s.box.Open(enc)
}

func (s *Store) Touch(nodeID, hostname, version string) {
	now := time.Now().Unix()
	if hostname == "" && version == "" {
		_, _ = s.db.Exec(`UPDATE nodes SET last_seen=? WHERE id=?`, now, nodeID)
		return
	}
	_, _ = s.db.Exec(`UPDATE nodes SET last_seen=?, hostname=CASE WHEN ?<>'' THEN ? ELSE hostname END, version=CASE WHEN ?<>'' THEN ? ELSE version END WHERE id=?`,
		now, hostname, hostname, version, version, nodeID)
}

func (s *Store) MarkApplied(nodeID string, ver int64, hash string, ok bool, msg string) {
	if ok {
		_, _ = s.db.Exec(`UPDATE nodes SET applied_version=?, applied_hash=?, last_error='', last_seen=? WHERE id=?`, ver, hash, time.Now().Unix(), nodeID)
		return
	}
	_, _ = s.db.Exec(`UPDATE nodes SET last_error=?, last_seen=? WHERE id=?`, msg, time.Now().Unix(), nodeID)
}

func (s *Store) Desired(nodeID string) (ver int64, hash string, snap *config.Snapshot, err error) {
	var body sql.NullString
	err = s.db.QueryRow(`SELECT desired_version, desired_hash FROM nodes WHERE id=?`, nodeID).Scan(&ver, &hash)
	if err != nil {
		return 0, "", nil, err
	}
	err = s.db.QueryRow(`SELECT snapshot FROM revisions WHERE node_id=? AND version=?`, nodeID, ver).Scan(&body)
	if err != nil || !body.Valid {
		return ver, hash, nil, err
	}
	var out config.Snapshot
	if err := json.Unmarshal([]byte(body.String), &out); err != nil {
		return ver, hash, nil, err
	}
	return ver, hash, &out, nil
}

// IngestReport diffs monotonic counters and stores the latest probe.
func (s *Store) IngestReport(nodeID string, appliedVer int64, appliedHash string, countersGap bool, rules []meter.Row, cpu float64, memUsed, memTotal uint64, load float64, rx, nicTx int64, nets []NICView, diskUsed, diskTotal uint64, uptime int64) error {
	now := time.Now().Unix()
	return s.tx(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`UPDATE nodes SET last_seen=?, applied_version=CASE WHEN ?>0 THEN ? ELSE applied_version END, applied_hash=CASE WHEN ?<>'' THEN ? ELSE applied_hash END WHERE id=?`,
			now, appliedVer, appliedVer, appliedHash, appliedHash, nodeID); err != nil {
			return fmt.Errorf("touch: %w", err)
		}
		var sumUpBps, sumDownBps int64
		seen := map[string]struct{}{}
		for _, row := range rules {
			seen[row.ID] = struct{}{}
			var up, down, at int64
			err := tx.QueryRow(`SELECT up, down, at FROM cursors WHERE node_id=? AND rule_id=?`, nodeID, row.ID).Scan(&up, &down, &at)
			dUp := counterDelta(err == nil, up, row.Up, countersGap)
			dDown := counterDelta(err == nil, down, row.Down, countersGap)
			var upBps, downBps int64
			if err == nil && !countersGap {
				dt := now - at
				if dt > 0 && dt < 30 {
					upBps = dUp / dt
					downBps = dDown / dt
				}
			}
			if dUp > 0 || dDown > 0 {
				bucket := now / 60
				if _, err := tx.Exec(`INSERT INTO traffic_minutes(node_id, rule_id, bucket, up, down) VALUES(?,?,?,?,?)
					ON CONFLICT(node_id, rule_id, bucket) DO UPDATE SET up=up+excluded.up, down=down+excluded.down`,
					nodeID, row.ID, bucket, dUp, dDown); err != nil {
					return fmt.Errorf("minutes: %w", err)
				}
				if err := addDailyTraffic(tx, now, nodeID, row.ID, dUp, dDown); err != nil {
					return err
				}
			}
			if _, err := tx.Exec(`INSERT INTO cursors(node_id, rule_id, epoch, reset_id, up, down, at) VALUES(?,?,?,?,?,?,?)
				ON CONFLICT(node_id, rule_id) DO UPDATE SET epoch=excluded.epoch, reset_id=excluded.reset_id, up=excluded.up, down=excluded.down, at=excluded.at`,
				nodeID, row.ID, row.Epoch, row.ResetID, row.Up, row.Down, now); err != nil {
				return fmt.Errorf("cursors: %w", err)
			}
			if _, err := tx.Exec(`INSERT INTO rule_live(node_id, rule_id, up, down, up_bps, down_bps, conns, reset_id, epoch) VALUES(?,?,?,?,?,?,?,?,?)
				ON CONFLICT(node_id, rule_id) DO UPDATE SET up=excluded.up, down=excluded.down, up_bps=excluded.up_bps, down_bps=excluded.down_bps, conns=excluded.conns, reset_id=excluded.reset_id, epoch=excluded.epoch`,
				nodeID, row.ID, row.Up, row.Down, upBps, downBps, row.Conns, row.ResetID, row.Epoch); err != nil {
				return fmt.Errorf("live: %w", err)
			}
			sumUpBps += upBps
			sumDownBps += downBps
		}
		liveRows, err := tx.Query(`SELECT rule_id FROM rule_live WHERE node_id=?`, nodeID)
		if err != nil {
			return err
		}
		var stale []string
		for liveRows.Next() {
			var id string
			if err := liveRows.Scan(&id); err != nil {
				liveRows.Close()
				return err
			}
			if _, ok := seen[id]; !ok {
				stale = append(stale, id)
			}
		}
		liveRows.Close()
		for _, id := range stale {
			if _, err := tx.Exec(`DELETE FROM rule_live WHERE node_id=? AND rule_id=?`, nodeID, id); err != nil {
				return err
			}
		}
		netBody, _ := json.Marshal(nets)
		if _, err := tx.Exec(`INSERT INTO metric_latest(node_id, cpu, mem_used, mem_total, load1, rx_bps, tx_bps, up_bps, down_bps, net_json, at, disk_used, disk_total, uptime_sec) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)
			ON CONFLICT(node_id) DO UPDATE SET cpu=excluded.cpu, mem_used=excluded.mem_used, mem_total=excluded.mem_total, load1=excluded.load1, rx_bps=excluded.rx_bps, tx_bps=excluded.tx_bps, up_bps=excluded.up_bps, down_bps=excluded.down_bps, net_json=excluded.net_json, at=excluded.at, disk_used=excluded.disk_used, disk_total=excluded.disk_total, uptime_sec=excluded.uptime_sec`,
			nodeID, cpu, memUsed, memTotal, load, rx, nicTx, sumUpBps, sumDownBps, string(netBody), now, diskUsed, diskTotal, uptime); err != nil {
			return fmt.Errorf("metric: %w", err)
		}
		var lastAt int64
		_ = tx.QueryRow(`SELECT IFNULL(MAX(at),0) FROM metric_samples WHERE node_id=?`, nodeID).Scan(&lastAt)
		if now-lastAt >= 10 {
			memPct := 0.0
			if memTotal > 0 {
				memPct = float64(memUsed) / float64(memTotal) * 100
			}
			if _, err := tx.Exec(`INSERT INTO metric_samples(node_id, at, cpu, mem, load1, rx_bps, tx_bps, up_bps, down_bps) VALUES(?,?,?,?,?,?,?,?,?)`,
				nodeID, now, cpu, memPct, load, rx, nicTx, sumUpBps, sumDownBps); err != nil {
				return fmt.Errorf("sample: %w", err)
			}
			_, _ = tx.Exec(`DELETE FROM metric_samples WHERE node_id=? AND at<?`, nodeID, now-24*3600)
			_, _ = tx.Exec(`DELETE FROM traffic_minutes WHERE node_id=? AND bucket<?`, nodeID, now/60-60*24*2)
		}
		return nil
	})
}

func (s *Store) SeedRows(nodeID string) []meter.Row {
	rows, err := s.db.Query(`SELECT rule_id, reset_id, epoch, up, down FROM cursors WHERE node_id=?`, nodeID)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []meter.Row
	for rows.Next() {
		var r meter.Row
		if err := rows.Scan(&r.ID, &r.ResetID, &r.Epoch, &r.Up, &r.Down); err != nil {
			return out
		}
		out = append(out, r)
	}
	return out
}

// EnsureDemo creates the preview node once and returns a live enroll token when it still needs one.
func (s *Store) EnsureDemo() (string, error) {
	var id string
	var token string
	err := s.db.QueryRow(`SELECT id FROM nodes WHERE name=?`, "预览节点").Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		var err2 error
		id, token, err2 = s.CreateNode("预览节点")
		if err2 != nil {
			return "", err2
		}
	} else if err != nil {
		return "", err
	}
	if err := s.ensurePreview(id); err != nil {
		return "", err
	}
	if token != "" {
		return token, nil
	}
	var enrolled int
	_ = s.db.QueryRow(`SELECT secret_enc IS NOT NULL AND length(secret_enc)>0 FROM nodes WHERE id=?`, id).Scan(&enrolled)
	if enrolled == 1 {
		return "", nil
	}
	tok, _ := s.activeToken(id)
	if tok != "" {
		return tok, nil
	}
	return s.issueToken(id, false)
}
