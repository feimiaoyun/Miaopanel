package panel

import (
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"relayd/internal/config"
)

// SnapPush is one node snapshot to send after a rule change.
type SnapPush struct {
	NodeID string
	Snap   *config.Snapshot
}

// ForwardIn is the short form operators fill in. Proto both means TCP and UDP.
type ForwardIn struct {
	Name       string `json:"name"`
	GroupID    string `json:"group_id"`
	Bind       string `json:"bind"`
	Port       int    `json:"port"`
	Proto      string `json:"proto"`
	Target     string `json:"target"`
	TargetIP   string `json:"target_ip"`
	UpBps      int64  `json:"up_bps"`
	DownBps    int64  `json:"down_bps"`
	QuotaBytes int64  `json:"quota_bytes"`
	MaxConns   int    `json:"max_conns"`
	SNI        string `json:"sni"`
}

// ForwardView is one row on the rules page.
type ForwardView struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	GroupID    string `json:"group_id"`
	GroupName  string `json:"group_name"`
	Bind       string `json:"bind"`
	Port       int    `json:"port"`
	Proto      string `json:"proto"`
	Target     string `json:"target"`
	TargetIP   string `json:"target_ip"`
	Up         int64  `json:"up"`
	Down       int64  `json:"down"`
	UpBps      int64  `json:"up_bps"`
	DownBps    int64  `json:"down_bps"`
	QuotaBytes int64  `json:"quota_bytes"`
	MaxConns   int    `json:"max_conns"`
	Enabled    bool   `json:"enabled"`
	SNI        string `json:"sni"`
	Members    int    `json:"members"`
	Online     int    `json:"online"`
	Status     string `json:"status"`
}

// GroupMember is an entry machine inside a group.
type GroupMember struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Status string `json:"status"`
}

// GroupView is an entry group. One group can hold many machines.
type GroupView struct {
	ID      string        `json:"id"`
	Name    string        `json:"name"`
	Members []GroupMember `json:"members"`
}

// RulesBoard is the rules page payload.
type RulesBoard struct {
	Forwards []ForwardView `json:"forwards"`
	Groups   []GroupView   `json:"groups"`
	Nodes    []Node        `json:"nodes"`
}

type fwdRow struct {
	ID       string
	Bind     string
	Proto    string
	Host     string
	IP       string
	Port     int
	TPort    int
	MaxConns int
	Up       int64
	Down     int64
	Quota    int64
	Reset    int64
	Match    string
	Value    string
}

func (s *Store) CreateGroup(name string) (string, error) {
	name, err := cleanLabel(name, "入口组")
	if err != nil {
		return "", err
	}
	id := newID("gp_")
	_, err = s.db.Exec(`INSERT INTO entry_groups(id, name, created_at) VALUES(?,?,?)`, id, name, time.Now().Unix())
	return id, err
}

func (s *Store) RenameGroup(id, name string) error {
	name, err := cleanLabel(name, "入口组")
	if err != nil {
		return err
	}
	var cur string
	err = s.db.QueryRow(`SELECT name FROM entry_groups WHERE id=?`, id).Scan(&cur)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("入口组不存在")
	}
	if err != nil {
		return err
	}
	if cur == name {
		return nil
	}
	_, err = s.db.Exec(`UPDATE entry_groups SET name=? WHERE id=?`, name, id)
	return err
}

func (s *Store) ensureNamedGroup(name string) (string, error) {
	var id string
	err := s.db.QueryRow(`SELECT id FROM entry_groups WHERE name=? ORDER BY created_at LIMIT 1`, name).Scan(&id)
	if err == nil {
		return id, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	return s.CreateGroup(name)
}

func cleanLabel(name, what string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", fmt.Errorf("%s名称不能为空", what)
	}
	if len([]rune(name)) > 64 {
		return "", fmt.Errorf("%s名称太长", what)
	}
	return name, nil
}

func (s *Store) DeleteGroup(id string) ([]SnapPush, error) {
	var members []string
	err := s.tx(func(tx *sql.Tx) error {
		var name string
		if err := tx.QueryRow(`SELECT name FROM entry_groups WHERE id=?`, id).Scan(&name); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("入口组不存在")
			}
			return err
		}
		var err error
		members, err = readMembers(tx, id)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM forwards WHERE group_id=?`, id); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM group_members WHERE group_id=?`, id); err != nil {
			return err
		}
		_, err = tx.Exec(`DELETE FROM entry_groups WHERE id=?`, id)
		return err
	})
	if err != nil {
		return nil, err
	}
	return s.syncNodes(members)
}

func (s *Store) AddMember(groupID, nodeID string) ([]SnapPush, error) {
	err := s.tx(func(tx *sql.Tx) error {
		if err := mustGroup(tx, groupID); err != nil {
			return err
		}
		if err := mustNode(tx, nodeID); err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO group_members(group_id, node_id) VALUES(?,?)`, groupID, nodeID); err != nil {
			if strings.Contains(err.Error(), "UNIQUE") || strings.Contains(err.Error(), "constraint") {
				return fmt.Errorf("这台机器已经在这个入口组里")
			}
			return err
		}
		return s.validateNode(tx, nodeID)
	})
	if err != nil {
		return nil, err
	}
	return s.syncNodes([]string{nodeID})
}

func (s *Store) RemoveMember(groupID, nodeID string) ([]SnapPush, error) {
	err := s.tx(func(tx *sql.Tx) error {
		res, err := tx.Exec(`DELETE FROM group_members WHERE group_id=? AND node_id=?`, groupID, nodeID)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		if n == 0 {
			return fmt.Errorf("这台机器不在这个入口组里")
		}
		return s.validateNode(tx, nodeID)
	})
	if err != nil {
		return nil, err
	}
	return s.syncNodes([]string{nodeID})
}

func (s *Store) CreateForward(in ForwardIn) (string, []SnapPush, error) {
	row, gid, err := prepareForward(in)
	if err != nil {
		return "", nil, err
	}
	id := newID("fw_")
	var members []string
	err = s.tx(func(tx *sql.Tx) error {
		if err := mustGroup(tx, gid); err != nil {
			return err
		}
		if row.Port == 0 {
			p, err := pickPort(tx, gid, "")
			if err != nil {
				return err
			}
			row.Port = p
		}
		if _, err := tx.Exec(`INSERT INTO forwards(id, group_id, name, bind, port, proto, target_host, target_port, target_ip, up_bps, down_bps, quota_bytes, max_conns, enabled, created_at, match_type, match_value) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,1,?,?,?)`,
			id, gid, strings.TrimSpace(in.Name), row.Bind, row.Port, row.Proto, row.Host, row.TPort, row.IP, row.Up, row.Down, row.Quota, row.MaxConns, time.Now().Unix(), row.Match, row.Value); err != nil {
			return err
		}
		var err error
		members, err = readMembers(tx, gid)
		if err != nil {
			return err
		}
		for _, nid := range members {
			if err := s.validateNode(tx, nid); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return "", nil, err
	}
	pushes, err := s.syncNodes(members)
	return id, pushes, err
}

func (s *Store) UpdateForward(id string, in ForwardIn) ([]SnapPush, error) {
	row, gid, err := prepareForward(in)
	if err != nil {
		return nil, err
	}
	var oldGid string
	var members []string
	err = s.tx(func(tx *sql.Tx) error {
		if err := tx.QueryRow(`SELECT group_id FROM forwards WHERE id=?`, id).Scan(&oldGid); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("规则不存在")
			}
			return err
		}
		if err := mustGroup(tx, gid); err != nil {
			return err
		}
		if row.Port == 0 {
			p, err := pickPort(tx, gid, id)
			if err != nil {
				return err
			}
			row.Port = p
		}
		res, err := tx.Exec(`UPDATE forwards SET group_id=?, name=?, bind=?, port=?, proto=?, target_host=?, target_port=?, target_ip=?, up_bps=?, down_bps=?, quota_bytes=?, max_conns=?, match_type=?, match_value=? WHERE id=?`,
			gid, strings.TrimSpace(in.Name), row.Bind, row.Port, row.Proto, row.Host, row.TPort, row.IP, row.Up, row.Down, row.Quota, row.MaxConns, row.Match, row.Value, id)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		if n == 0 {
			return fmt.Errorf("规则不存在")
		}
		a, err := readMembers(tx, oldGid)
		if err != nil {
			return err
		}
		b := a
		if gid != oldGid {
			b, err = readMembers(tx, gid)
			if err != nil {
				return err
			}
		}
		members = unique(append(a, b...))
		for _, nid := range members {
			if err := s.validateNode(tx, nid); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return s.syncNodes(members)
}

func (s *Store) DeleteForward(id string) ([]SnapPush, error) {
	var gid string
	var members []string
	err := s.tx(func(tx *sql.Tx) error {
		if err := tx.QueryRow(`SELECT group_id FROM forwards WHERE id=?`, id).Scan(&gid); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("规则不存在")
			}
			return err
		}
		if _, err := tx.Exec(`DELETE FROM forwards WHERE id=?`, id); err != nil {
			return err
		}
		var err error
		members, err = readMembers(tx, gid)
		return err
	})
	if err != nil {
		return nil, err
	}
	return s.syncNodes(members)
}

func (s *Store) SetForwardEnabled(id string, on bool) ([]SnapPush, error) {
	v := 0
	if on {
		v = 1
	}
	var gid string
	var members []string
	err := s.tx(func(tx *sql.Tx) error {
		res, err := tx.Exec(`UPDATE forwards SET enabled=? WHERE id=?`, v, id)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		if n == 0 {
			return fmt.Errorf("规则不存在")
		}
		if err := tx.QueryRow(`SELECT group_id FROM forwards WHERE id=?`, id).Scan(&gid); err != nil {
			return err
		}
		members, err = readMembers(tx, gid)
		if err != nil {
			return err
		}
		if on {
			for _, nid := range members {
				if err := s.validateNode(tx, nid); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return s.syncNodes(members)
}

func (s *Store) BatchForwards(ids []string, action string) ([]SnapPush, error) {
	if action != "enable" && action != "disable" && action != "delete" {
		return nil, fmt.Errorf("不支持的操作")
	}
	seen := map[string]struct{}{}
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id != "" {
			seen[id] = struct{}{}
		}
	}
	if len(seen) == 0 {
		return nil, fmt.Errorf("先勾选规则")
	}
	if len(seen) > 500 {
		return nil, fmt.Errorf("一次最多 500 条")
	}
	var members []string
	err := s.tx(func(tx *sql.Tx) error {
		nodes := map[string]struct{}{}
		for id := range seen {
			var gid string
			err := tx.QueryRow(`SELECT group_id FROM forwards WHERE id=?`, id).Scan(&gid)
			if errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("有规则已经不存在，刷新后再试")
			}
			if err != nil {
				return err
			}
			ms, err := readMembers(tx, gid)
			if err != nil {
				return err
			}
			for _, nid := range ms {
				nodes[nid] = struct{}{}
			}
			if action == "delete" {
				if _, err := tx.Exec(`DELETE FROM forwards WHERE id=?`, id); err != nil {
					return err
				}
				continue
			}
			v := 0
			if action == "enable" {
				v = 1
			}
			if _, err := tx.Exec(`UPDATE forwards SET enabled=? WHERE id=?`, v, id); err != nil {
				return err
			}
		}
		if action == "enable" {
			for nid := range nodes {
				if err := s.validateNode(tx, nid); err != nil {
					return err
				}
			}
		}
		for nid := range nodes {
			members = append(members, nid)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return s.syncNodes(members)
}

func (s *Store) ResetForward(id string) ([]SnapPush, error) {
	var gid string
	var members []string
	err := s.tx(func(tx *sql.Tx) error {
		res, err := tx.Exec(`UPDATE forwards SET reset_id=reset_id+1 WHERE id=?`, id)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		if n == 0 {
			return fmt.Errorf("规则不存在")
		}
		if err := tx.QueryRow(`SELECT group_id FROM forwards WHERE id=?`, id).Scan(&gid); err != nil {
			return err
		}
		members, err = readMembers(tx, gid)
		return err
	})
	if err != nil {
		return nil, err
	}
	return s.syncNodes(members)
}

func (s *Store) RulesBoard() (RulesBoard, error) {
	var board RulesBoard
	nodes, err := s.ListNodes()
	if err != nil {
		return board, err
	}
	if nodes == nil {
		nodes = []Node{}
	}
	board.Nodes = nodes
	groups, members, err := s.loadGroups()
	if err != nil {
		return board, err
	}
	if groups == nil {
		groups = []GroupView{}
	}
	board.Groups = groups
	forwards, err := s.loadForwardViews(members)
	if err != nil {
		return board, err
	}
	if forwards == nil {
		forwards = []ForwardView{}
	}
	board.Forwards = forwards
	return board, nil
}

func (s *Store) loadGroups() ([]GroupView, map[string][]memberInfo, error) {
	rows, err := s.db.Query(`SELECT id, name FROM entry_groups ORDER BY created_at, name`)
	if err != nil {
		return nil, nil, err
	}
	var groups []GroupView
	byID := map[string]*GroupView{}
	for rows.Next() {
		var g GroupView
		if err := rows.Scan(&g.ID, &g.Name); err != nil {
			rows.Close()
			return nil, nil, err
		}
		g.Members = []GroupMember{}
		groups = append(groups, g)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	for i := range groups {
		byID[groups[i].ID] = &groups[i]
	}
	mrows, err := s.db.Query(`SELECT m.group_id, n.id, n.name, n.last_seen,
		CASE WHEN n.secret_enc IS NOT NULL AND length(n.secret_enc)>0 THEN 1 ELSE 0 END,
		n.desired_hash, n.applied_hash
		FROM group_members m JOIN nodes n ON n.id=m.node_id`)
	if err != nil {
		return nil, nil, err
	}
	defer mrows.Close()
	members := map[string][]memberInfo{}
	for mrows.Next() {
		var gid, id, name, dhash, ahash string
		var last int64
		var enrolled int
		if err := mrows.Scan(&gid, &id, &name, &last, &enrolled, &dhash, &ahash); err != nil {
			return nil, nil, err
		}
		info := memberInfo{
			GroupMember: GroupMember{ID: id, Name: name, Status: nodeStatus(enrolled == 1, last)},
			Enrolled:    enrolled == 1,
			InSync:      enrolled == 1 && dhash != "" && dhash == ahash,
		}
		members[gid] = append(members[gid], info)
		if g := byID[gid]; g != nil {
			g.Members = append(g.Members, info.GroupMember)
		}
	}
	return groups, members, mrows.Err()
}

type memberInfo struct {
	GroupMember
	Enrolled bool
	InSync   bool
}

func (s *Store) loadForwardViews(members map[string][]memberInfo) ([]ForwardView, error) {
	rows, err := s.db.Query(`SELECT f.id, f.group_id, g.name, f.name, f.bind, f.port, f.proto, f.target_host, f.target_port, f.target_ip,
		f.up_bps, f.down_bps, f.quota_bytes, f.max_conns, f.enabled, f.match_type, f.match_value
		FROM forwards f JOIN entry_groups g ON g.id=f.group_id
		ORDER BY f.created_at DESC, f.id`)
	if err != nil {
		return nil, err
	}
	var out []ForwardView
	for rows.Next() {
		var v ForwardView
		var host, ip, match, value string
		var tport, enabled int
		if err := rows.Scan(&v.ID, &v.GroupID, &v.GroupName, &v.Name, &v.Bind, &v.Port, &v.Proto, &host, &tport, &ip, &v.UpBps, &v.DownBps, &v.QuotaBytes, &v.MaxConns, &enabled, &match, &value); err != nil {
			rows.Close()
			return nil, err
		}
		v.Target = formatTarget(host, tport)
		v.TargetIP = ip
		v.SNI = displaySNI(match, value)
		v.Enabled = enabled == 1
		ms := members[v.GroupID]
		v.Members = len(ms)
		online := 0
		behind := false
		for _, m := range ms {
			if m.Status == "online" {
				online++
			}
			if m.Enrolled && !m.InSync {
				behind = true
			}
		}
		v.Online = online
		switch {
		case !v.Enabled:
			v.Status = "已暂停"
		case v.Members == 0:
			v.Status = "无入口"
		case online == 0:
			v.Status = "入口离线"
		case behind:
			v.Status = "下发中"
		default:
			v.Status = "正常"
		}
		out = append(out, v)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return out, nil
	}
	trows, err := s.db.Query(`SELECT rule_id, SUM(up), SUM(down) FROM rule_live GROUP BY rule_id`)
	if err != nil {
		return nil, err
	}
	defer trows.Close()
	traffic := map[string][2]int64{}
	for trows.Next() {
		var id string
		var up, down int64
		if err := trows.Scan(&id, &up, &down); err != nil {
			return nil, err
		}
		traffic[id] = [2]int64{up, down}
	}
	for i := range out {
		ms := members[out[i].GroupID]
		var up, down int64
		for _, m := range ms {
			a := traffic[ruleID(out[i].ID, m.ID, "t")]
			b := traffic[ruleID(out[i].ID, m.ID, "u")]
			up += a[0] + b[0]
			down += a[1] + b[1]
		}
		out[i].Up = up
		out[i].Down = down
	}
	return out, trows.Err()
}

func (s *Store) syncNodes(ids []string) ([]SnapPush, error) {
	var out []SnapPush
	seen := map[string]bool{}
	for _, id := range ids {
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		snap, err := s.syncNode(id)
		if snap != nil {
			out = append(out, SnapPush{NodeID: id, Snap: snap})
		}
		if err != nil {
			return out, err
		}
	}
	return out, nil
}

func (s *Store) syncNode(nodeID string) (*config.Snapshot, error) {
	return s.mutate(nodeID, func(tx *sql.Tx) error {
		rows, err := loadForwardRows(tx, nodeID)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM routes WHERE node_id=?`, nodeID); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM listeners WHERE node_id=?`, nodeID); err != nil {
			return err
		}
		ls := listenersFrom(nodeID, rows)
		for i, l := range ls {
			if _, err := tx.Exec(`INSERT INTO listeners(id, node_id, bind, port, protocol, sort) VALUES(?,?,?,?,?,?)`,
				l.ID, nodeID, l.Bind, l.Port, l.Protocol, i); err != nil {
				return err
			}
			for j, r := range l.Routes {
				if _, err := tx.Exec(`INSERT INTO routes(id, listener_id, node_id, match_type, match_value, target_host, target_port, target_ip, up_bps, down_bps, quota_bytes, reset_id, max_conns, proxy_protocol, sort) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
					r.ID, l.ID, nodeID, r.Match.Type, r.Match.Value, r.Target.Host, r.Target.Port, r.Target.IP, r.Limits.UpBps, r.Limits.DownBps, r.Limits.QuotaBytes, r.Limits.ResetID, r.Limits.MaxConns, r.ProxyProtocol, j); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

func (s *Store) validateNode(tx *sql.Tx, nodeID string) error {
	rows, err := loadForwardRows(tx, nodeID)
	if err != nil {
		return err
	}
	snap := &config.Snapshot{Version: 1, NodeID: nodeID, Listeners: listenersFrom(nodeID, rows)}
	snap.Normalize()
	if err := snap.Validate(); err != nil {
		var name string
		_ = tx.QueryRow(`SELECT name FROM nodes WHERE id=?`, nodeID).Scan(&name)
		if name == "" {
			name = nodeID
		}
		return fmt.Errorf("%s：%s", name, explainRule(err))
	}
	return nil
}

func loadForwardRows(tx *sql.Tx, nodeID string) ([]fwdRow, error) {
	rows, err := tx.Query(`SELECT f.id, f.bind, f.port, f.proto, f.target_host, f.target_port, f.target_ip, f.up_bps, f.down_bps, f.quota_bytes, f.reset_id, f.max_conns, f.match_type, f.match_value
		FROM forwards f JOIN group_members m ON m.group_id=f.group_id
		WHERE m.node_id=? AND f.enabled=1
		ORDER BY f.created_at, f.id`, nodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []fwdRow
	for rows.Next() {
		var r fwdRow
		if err := rows.Scan(&r.ID, &r.Bind, &r.Port, &r.Proto, &r.Host, &r.TPort, &r.IP, &r.Up, &r.Down, &r.Quota, &r.Reset, &r.MaxConns, &r.Match, &r.Value); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func listenersFrom(nodeID string, rows []fwdRow) []config.Listener {
	order := []string{}
	buckets := map[string]*config.Listener{}
	for _, f := range rows {
		mt := f.Match
		if mt == "" {
			mt = "any"
		}
		protos := []string{f.Proto}
		if f.Proto == "both" {
			protos = []string{"tcp", "udp"}
		}
		if mt != "any" {
			protos = []string{"tcp"}
		}
		for _, p := range protos {
			suf := "t"
			match := config.Match{Type: mt, Value: f.Value}
			if p == "udp" {
				suf = "u"
				match = config.Match{Type: "any"}
			}
			key := config.ListenKey(p, f.Bind, f.Port)
			l := buckets[key]
			if l == nil {
				l = &config.Listener{
					ID: stableListenID(nodeID, p, f.Bind, f.Port), Bind: f.Bind, Port: f.Port, Protocol: p,
				}
				buckets[key] = l
				order = append(order, key)
			}
			l.Routes = append(l.Routes, config.Route{
				ID:            ruleID(f.ID, nodeID, suf),
				Match:         match,
				Target:        config.Target{Host: f.Host, Port: f.TPort, IP: f.IP},
				Limits:        config.Limits{UpBps: f.Up, DownBps: f.Down, QuotaBytes: f.Quota, ResetID: f.Reset, MaxConns: f.MaxConns},
				ProxyProtocol: 0,
			})
		}
	}
	if len(order) == 0 {
		return []config.Listener{}
	}
	out := make([]config.Listener, 0, len(order))
	for _, key := range order {
		l := buckets[key]
		sort.SliceStable(l.Routes, func(i, j int) bool {
			ri, rj := routeRank(l.Routes[i]), routeRank(l.Routes[j])
			if ri != rj {
				return ri < rj
			}
			if l.Routes[i].Match.Value != l.Routes[j].Match.Value {
				return l.Routes[i].Match.Value < l.Routes[j].Match.Value
			}
			return l.Routes[i].ID < l.Routes[j].ID
		})
		out = append(out, *l)
	}
	return out
}

func routeRank(r config.Route) int {
	switch r.Match.Type {
	case "sni_exact":
		return 0
	case "sni_suffix":
		return 1
	case "fallback":
		return 2
	default:
		return 3
	}
}

func stableListenID(nid, proto, bind string, port int) string {
	safe := strings.ReplaceAll(bind, ":", "_")
	return "ln_" + nid + "_" + proto + "_" + strconv.Itoa(port) + "_" + safe
}

func ruleID(fid, nid, suf string) string { return "rt_" + fid + "_" + nid + "_" + suf }

func prepareForward(in ForwardIn) (fwdRow, string, error) {
	name := strings.TrimSpace(in.Name)
	if name == "" {
		return fwdRow{}, "", fmt.Errorf("规则名称不能为空")
	}
	gid := strings.TrimSpace(in.GroupID)
	if gid == "" {
		return fwdRow{}, "", fmt.Errorf("先选一个入口组")
	}
	host, port, err := parseTarget(in.Target)
	if err != nil {
		return fwdRow{}, "", err
	}
	proto := strings.ToLower(strings.TrimSpace(in.Proto))
	if proto == "" {
		proto = "both"
	}
	if proto != "both" && proto != "tcp" && proto != "udp" {
		return fwdRow{}, "", fmt.Errorf("协议只能是 TCP+UDP、TCP 或 UDP")
	}
	match, value, err := parseSNI(in.SNI)
	if err != nil {
		return fwdRow{}, "", err
	}
	if match != "any" {
		proto = "tcp"
	}
	bind := strings.TrimSpace(in.Bind)
	if bind == "" {
		bind = "0.0.0.0"
	}
	if net.ParseIP(bind) == nil {
		return fwdRow{}, "", fmt.Errorf("监听地址必须是 IP")
	}
	if in.Port < 0 || in.Port > 65535 {
		return fwdRow{}, "", fmt.Errorf("端口不在 1 到 65535")
	}
	ip := strings.ToLower(strings.TrimSpace(in.TargetIP))
	if ip == "" {
		ip = "auto"
	}
	if ip != "auto" && ip != "v4" && ip != "v6" {
		return fwdRow{}, "", fmt.Errorf("地址族不正确")
	}
	if in.UpBps < 0 || in.DownBps < 0 || in.QuotaBytes < 0 || in.MaxConns < 0 {
		return fwdRow{}, "", fmt.Errorf("限速和配额不能为负")
	}
	return fwdRow{
		Bind: bind, Proto: proto, Host: host, IP: ip, Port: in.Port, TPort: port,
		MaxConns: in.MaxConns, Up: in.UpBps, Down: in.DownBps, Quota: in.QuotaBytes,
		Match: match, Value: value,
	}, gid, nil
}

func parseSNI(raw string) (string, string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimSuffix(s, ".")
	if s == "" {
		return "any", "", nil
	}
	if s == "*" {
		return "fallback", "", nil
	}
	if strings.HasPrefix(s, "*.") {
		dom := strings.TrimPrefix(strings.TrimPrefix(s, "*."), ".")
		if !validDomain(dom) || net.ParseIP(dom) != nil {
			return "", "", fmt.Errorf("后缀写成 *.example.com")
		}
		return "sni_suffix", dom, nil
	}
	if strings.Contains(s, "*") {
		return "", "", fmt.Errorf("通配只能写在最前面，例如 *.example.com")
	}
	if !validDomain(s) || net.ParseIP(s) != nil {
		return "", "", fmt.Errorf("SNI 填域名。留空是整口转发，* 是默认")
	}
	return "sni_exact", s, nil
}

func validDomain(s string) bool {
	if s == "" || len(s) > 253 || strings.ContainsAny(s, " /\\@:") {
		return false
	}
	for _, lb := range strings.Split(s, ".") {
		if lb == "" || len(lb) > 63 {
			return false
		}
		for i := 0; i < len(lb); i++ {
			c := lb[i]
			ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
			if !ok || ((i == 0 || i == len(lb)-1) && c == '-') {
				return false
			}
		}
	}
	return true
}

func displaySNI(kind, value string) string {
	switch kind {
	case "fallback":
		return "*"
	case "sni_exact":
		return value
	case "sni_suffix":
		if value == "" {
			return ""
		}
		return "*." + value
	default:
		return ""
	}
}

func explainRule(err error) string {
	msg := err.Error()
	switch {
	case strings.Contains(msg, "cannot share the port"):
		return "这个端口已经整口转发，不能再按 SNI 分流。留空会占满整个 TCP 端口"
	case strings.Contains(msg, "duplicate sni"):
		return "同一个端口上有重复的 SNI"
	case strings.Contains(msg, "duplicate suffix"):
		return "同一个端口上有重复的后缀"
	case strings.Contains(msg, "more than one fallback"):
		return "同一个端口只能有一条默认规则，SNI 填 *"
	case strings.Contains(msg, "udp requires exactly one"):
		return "UDP 不能按 SNI 分流，同一端口只能有一条 UDP"
	case strings.Contains(msg, "duplicate listen"):
		return "监听地址和端口冲突"
	default:
		return msg
	}
}

func parseTarget(raw string) (string, int, error) {
	var lines []string
	for _, ln := range strings.Split(raw, "\n") {
		ln = strings.TrimSpace(ln)
		if ln != "" {
			lines = append(lines, ln)
		}
	}
	if len(lines) == 0 {
		return "", 0, fmt.Errorf("目标不能为空")
	}
	if len(lines) > 1 {
		return "", 0, fmt.Errorf("一条规则只填一个目标")
	}
	raw = lines[0]
	var host, ps string
	if strings.HasPrefix(raw, "[") {
		i := strings.LastIndex(raw, "]:")
		if i < 1 {
			return "", 0, fmt.Errorf("目标格式应为 主机:端口")
		}
		host = raw[1:i]
		ps = raw[i+2:]
	} else {
		i := strings.LastIndex(raw, ":")
		if i <= 0 {
			return "", 0, fmt.Errorf("目标格式应为 主机:端口")
		}
		host = raw[:i]
		ps = raw[i+1:]
	}
	port, err := strconv.Atoi(ps)
	if err != nil || port < 1 || port > 65535 || strings.TrimSpace(host) == "" {
		return "", 0, fmt.Errorf("目标格式应为 主机:端口")
	}
	return strings.TrimSpace(host), port, nil
}

func formatTarget(host string, port int) string {
	if strings.Contains(host, ":") {
		return fmt.Sprintf("[%s]:%d", host, port)
	}
	return fmt.Sprintf("%s:%d", host, port)
}

func pickPort(tx *sql.Tx, groupID, exceptID string) (int, error) {
	rows, err := tx.Query(`SELECT port FROM forwards WHERE group_id=? AND id<>?`, groupID, exceptID)
	if err != nil {
		return 0, err
	}
	used := map[int]bool{}
	for rows.Next() {
		var p int
		if err := rows.Scan(&p); err != nil {
			rows.Close()
			return 0, err
		}
		used[p] = true
	}
	rows.Close()
	buf := make([]byte, 2)
	for i := 0; i < 40; i++ {
		if _, err := rand.Read(buf); err != nil {
			return 0, err
		}
		p := 20000 + (int(buf[0])<<8+int(buf[1]))%40000
		if !used[p] {
			return p, nil
		}
	}
	return 0, fmt.Errorf("没有可用端口")
}

func readMembers(tx *sql.Tx, groupID string) ([]string, error) {
	rows, err := tx.Query(`SELECT node_id FROM group_members WHERE group_id=?`, groupID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

func mustGroup(tx *sql.Tx, id string) error {
	var name string
	err := tx.QueryRow(`SELECT name FROM entry_groups WHERE id=?`, id).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("入口组不存在")
	}
	return err
}

func mustNode(tx *sql.Tx, id string) error {
	var name string
	err := tx.QueryRow(`SELECT name FROM nodes WHERE id=?`, id).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("节点不存在")
	}
	return err
}

func unique(ids []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, id := range ids {
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	return out
}

func (s *Store) ensurePreview(nodeID string) error {
	gid, err := s.ensureNamedGroup("预览组")
	if err != nil {
		return err
	}
	in := ForwardIn{
		Name: "预览转发", GroupID: gid, Bind: "127.0.0.1", Port: 19080,
		Proto: "both", Target: "127.0.0.1:19081", TargetIP: "v4",
	}
	var bind, host, ip string
	var port, tp int
	err = s.db.QueryRow(`SELECT l.bind, l.port, r.target_host, r.target_port, IFNULL(r.target_ip,'auto')
		FROM listeners l JOIN routes r ON r.listener_id=l.id
		WHERE l.node_id=? ORDER BY l.sort LIMIT 1`, nodeID).Scan(&bind, &port, &host, &tp, &ip)
	if err == nil {
		in.Bind = bind
		in.Port = port
		in.Target = formatTarget(host, tp)
		if ip != "" {
			in.TargetIP = ip
		}
	}
	in.Proto = "both"
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM group_members WHERE group_id=? AND node_id=?`, gid, nodeID).Scan(&n); err != nil {
		return err
	}
	var forwards int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM forwards WHERE group_id=?`, gid).Scan(&forwards); err != nil {
		return err
	}
	if n == 0 {
		if _, err := s.AddMember(gid, nodeID); err != nil {
			return err
		}
	}
	if forwards > 0 {
		return nil
	}
	_, _, err = s.CreateForward(in)
	return err
}
