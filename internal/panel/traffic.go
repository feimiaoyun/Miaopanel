package panel

import (
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// statZone is the calendar used for “today”. UTC+8 matches the operator clock.
var statZone = time.FixedZone("CST", 8*3600)

// counterDelta is the bytes added since the previous cumulative reading.
// A backwards counter means the forwarder restarted, so the new reading is the whole increment.
// The first reading and a corrupt gap add nothing, so a lifetime total is not dumped into today.
func counterDelta(hasPrev bool, prev, cur int64, gap bool) int64 {
	if !hasPrev || gap || cur < 0 {
		return 0
	}
	if cur >= prev {
		return cur - prev
	}
	return cur
}

func statDate(unix int64) string {
	return time.Unix(unix, 0).In(statZone).Format("2006-01-02")
}

func addDailyTraffic(tx *sql.Tx, now int64, nodeID, routeID string, up, down int64) error {
	if up < 0 {
		up = 0
	}
	if down < 0 {
		down = 0
	}
	if up == 0 && down == 0 {
		return nil
	}
	ruleID, groupID, err := trafficIdentity(tx, nodeID, routeID)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`INSERT INTO daily_traffic_logs(date, rule_id, group_id, upload_bytes, download_bytes, updated_at)
		VALUES(?,?,?,?,?,?)
		ON CONFLICT(date, rule_id) DO UPDATE SET
		  upload_bytes = upload_bytes + excluded.upload_bytes,
		  download_bytes = download_bytes + excluded.download_bytes,
		  updated_at = excluded.updated_at`,
		statDate(now), ruleID, groupID, up, down, now)
	if err != nil {
		return fmt.Errorf("daily: %w", err)
	}
	return nil
}

func trafficIdentity(tx *sql.Tx, nodeID, routeID string) (ruleID, groupID string, err error) {
	rows, err := tx.Query(`SELECT id, group_id FROM forwards`)
	if err != nil {
		return "", "", err
	}
	bestLen := 0
	for rows.Next() {
		var id, gid string
		if err := rows.Scan(&id, &gid); err != nil {
			rows.Close()
			return "", "", err
		}
		if id != "" && strings.Contains(routeID, id) && len(id) > bestLen {
			bestLen = len(id)
			ruleID, groupID = id, gid
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return "", "", err
	}
	if ruleID != "" {
		return ruleID, groupID, nil
	}
	ruleID = routeID
	_ = tx.QueryRow(`SELECT group_id FROM group_members WHERE node_id=? ORDER BY group_id LIMIT 1`, nodeID).Scan(&groupID)
	return ruleID, groupID, nil
}

// TrafficTotals is upload, download, and their sum.
type TrafficTotals struct {
	Upload   int64 `json:"upload"`
	Download int64 `json:"download"`
	Total    int64 `json:"total"`
}

// TrafficRule is one forward rule over the selected dates.
type TrafficRule struct {
	ID        string  `json:"id"`
	Name      string  `json:"name"`
	GroupID   string  `json:"group_id"`
	GroupName string  `json:"group_name"`
	Upload    int64   `json:"upload"`
	Download  int64   `json:"download"`
	Total     int64   `json:"total"`
	Share     float64 `json:"share"`
}

// TrafficGroup is one entry group over the selected dates.
type TrafficGroup struct {
	ID       string  `json:"id"`
	Name     string  `json:"name"`
	Upload   int64   `json:"upload"`
	Download int64   `json:"download"`
	Total    int64   `json:"total"`
	Share    float64 `json:"share"`
}

// TrafficDay is one calendar day, used by the 7-day chart.
type TrafficDay struct {
	Date     string `json:"date"`
	Upload   int64  `json:"upload"`
	Download int64  `json:"download"`
	Total    int64  `json:"total"`
}

// TrafficView is the traffic page payload.
type TrafficView struct {
	From      string         `json:"from"`
	To        string         `json:"to"`
	Today     TrafficTotals  `json:"today"`
	Yesterday TrafficTotals  `json:"yesterday"`
	TopRule   *TrafficRule   `json:"top_rule,omitempty"`
	TopGroup  *TrafficGroup  `json:"top_group,omitempty"`
	Rules     []TrafficRule  `json:"rules"`
	Groups    []TrafficGroup `json:"groups"`
	Days      []TrafficDay   `json:"days"`
}

// Traffic returns daily totals. Empty from/to means today.
func (s *Store) Traffic(from, to string) (TrafficView, error) {
	today := statDate(time.Now().Unix())
	yesterday := statDate(time.Now().Add(-24 * time.Hour).Unix())
	if strings.TrimSpace(from) == "" {
		from = today
	}
	if strings.TrimSpace(to) == "" {
		to = today
	}
	if !validDate(from) || !validDate(to) || from > to {
		return TrafficView{}, fmt.Errorf("日期范围无效")
	}
	if spanDays(from, to) > 366 {
		return TrafficView{}, fmt.Errorf("日期范围最长一年")
	}
	view := TrafficView{
		From: from, To: to,
		Rules: []TrafficRule{}, Groups: []TrafficGroup{}, Days: []TrafficDay{},
	}
	var err error
	if view.Today, err = s.totalsOn(today); err != nil {
		return view, err
	}
	if view.Yesterday, err = s.totalsOn(yesterday); err != nil {
		return view, err
	}
	view.Rules, err = s.trafficRules(from, to)
	if err != nil {
		return view, err
	}
	view.Groups, err = s.trafficGroups(from, to)
	if err != nil {
		return view, err
	}
	if len(view.Rules) > 0 {
		top := view.Rules[0]
		view.TopRule = &top
	}
	if len(view.Groups) > 0 {
		top := view.Groups[0]
		view.TopGroup = &top
	}
	view.Days, err = s.trafficDays(7)
	return view, err
}

func (s *Store) totalsOn(date string) (TrafficTotals, error) {
	var t TrafficTotals
	err := s.db.QueryRow(`SELECT IFNULL(SUM(upload_bytes),0), IFNULL(SUM(download_bytes),0) FROM daily_traffic_logs WHERE date=?`, date).Scan(&t.Upload, &t.Download)
	t.Total = t.Upload + t.Download
	return t, err
}

func (s *Store) trafficRules(from, to string) ([]TrafficRule, error) {
	rows, err := s.db.Query(`
		SELECT l.rule_id, IFNULL(MAX(l.group_id),''),
		       IFNULL(SUM(l.upload_bytes),0), IFNULL(SUM(l.download_bytes),0),
		       IFNULL(MAX(f.name), l.rule_id), IFNULL(MAX(g.name), MAX(l.group_id))
		FROM daily_traffic_logs l
		LEFT JOIN forwards f ON f.id = l.rule_id
		LEFT JOIN entry_groups g ON g.id = l.group_id
		WHERE l.date>=? AND l.date<=?
		GROUP BY l.rule_id
		ORDER BY (SUM(l.upload_bytes)+SUM(l.download_bytes)) DESC, l.rule_id`, from, to)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TrafficRule
	var sum int64
	for rows.Next() {
		var r TrafficRule
		if err := rows.Scan(&r.ID, &r.GroupID, &r.Upload, &r.Download, &r.Name, &r.GroupName); err != nil {
			return nil, err
		}
		if r.GroupName == "" {
			r.GroupName = "未分组"
		}
		r.Total = r.Upload + r.Download
		sum += r.Total
		out = append(out, r)
	}
	if out == nil {
		out = []TrafficRule{}
	}
	shareRules(out, sum)
	return out, rows.Err()
}

func (s *Store) trafficGroups(from, to string) ([]TrafficGroup, error) {
	rows, err := s.db.Query(`
		SELECT l.group_id, IFNULL(MAX(g.name), l.group_id),
		       IFNULL(SUM(l.upload_bytes),0), IFNULL(SUM(l.download_bytes),0)
		FROM daily_traffic_logs l
		LEFT JOIN entry_groups g ON g.id = l.group_id
		WHERE l.date>=? AND l.date<=?
		GROUP BY l.group_id
		ORDER BY (SUM(l.upload_bytes)+SUM(l.download_bytes)) DESC, l.group_id`, from, to)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TrafficGroup
	var sum int64
	for rows.Next() {
		var g TrafficGroup
		if err := rows.Scan(&g.ID, &g.Name, &g.Upload, &g.Download); err != nil {
			return nil, err
		}
		if g.ID == "" {
			g.Name = "未分组"
		}
		if g.Name == "" {
			g.Name = g.ID
		}
		g.Total = g.Upload + g.Download
		sum += g.Total
		out = append(out, g)
	}
	if out == nil {
		out = []TrafficGroup{}
	}
	for i := range out {
		if sum > 0 {
			out[i].Share = float64(out[i].Total) / float64(sum) * 100
		}
	}
	return out, rows.Err()
}

func (s *Store) trafficDays(n int) ([]TrafficDay, error) {
	if n < 1 {
		n = 1
	}
	now := time.Now().In(statZone)
	start := now.AddDate(0, 0, -(n - 1)).Format("2006-01-02")
	end := now.Format("2006-01-02")
	rows, err := s.db.Query(`SELECT date, IFNULL(SUM(upload_bytes),0), IFNULL(SUM(download_bytes),0)
		FROM daily_traffic_logs WHERE date>=? AND date<=? GROUP BY date`, start, end)
	if err != nil {
		return nil, err
	}
	got := map[string]TrafficDay{}
	for rows.Next() {
		var d TrafficDay
		if err := rows.Scan(&d.Date, &d.Upload, &d.Download); err != nil {
			rows.Close()
			return nil, err
		}
		d.Total = d.Upload + d.Download
		got[d.Date] = d
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]TrafficDay, 0, n)
	for i := n - 1; i >= 0; i-- {
		key := now.AddDate(0, 0, -i).Format("2006-01-02")
		d, ok := got[key]
		if !ok {
			d = TrafficDay{Date: key}
		}
		out = append(out, d)
	}
	return out, nil
}

func shareRules(rows []TrafficRule, sum int64) {
	for i := range rows {
		if sum > 0 {
			rows[i].Share = float64(rows[i].Total) / float64(sum) * 100
		}
	}
}

func validDate(s string) bool {
	if len(s) != 10 {
		return false
	}
	_, err := time.Parse("2006-01-02", s)
	return err == nil
}

func spanDays(from, to string) int {
	a, _ := time.Parse("2006-01-02", from)
	b, _ := time.Parse("2006-01-02", to)
	return int(b.Sub(a).Hours()/24) + 1
}
