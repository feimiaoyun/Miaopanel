package panel

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// BoardGroup is one block on the probe page.
type BoardGroup struct {
	Name  string     `json:"name"`
	TxBps int64      `json:"tx_bps"`
	RxBps int64      `json:"rx_bps"`
	Rows  []BoardRow `json:"rows"`
}

// BoardRow is one machine, either a forwarding node or an external probe.
type BoardRow struct {
	ID        string  `json:"id"`
	Kind      string  `json:"kind"`
	Name      string  `json:"name"`
	Region    string  `json:"region"`
	Status    string  `json:"status"`
	TxBps     int64   `json:"tx_bps"`
	RxBps     int64   `json:"rx_bps"`
	CPU       float64 `json:"cpu"`
	MemPct    float64 `json:"mem_pct"`
	DiskPct   float64 `json:"disk_pct"`
	DiskUsed  uint64  `json:"disk_used"`
	DiskTotal uint64  `json:"disk_total"`
	UptimeSec int64   `json:"uptime_sec"`
}

type extDoc struct {
	CPU       float64 `json:"cpu"`
	CPUPct    float64 `json:"cpu_pct"`
	MemUsed   uint64  `json:"mem_used"`
	MemTotal  uint64  `json:"mem_total"`
	DiskUsed  uint64  `json:"disk_used"`
	DiskTotal uint64  `json:"disk_total"`
	Rx        int64   `json:"rx_bps"`
	Tx        int64   `json:"tx_bps"`
	Uptime    int64   `json:"uptime_sec"`
}

// AddProbe records an external JSON probe. The panel pulls it on its own.
func (s *Store) AddProbe(name, region, group, rawURL string) (string, error) {
	name = strings.TrimSpace(name)
	region = strings.TrimSpace(region)
	group = strings.TrimSpace(group)
	if name == "" {
		return "", fmt.Errorf("名称不能为空")
	}
	if len([]rune(name)) > 64 || len([]rune(region)) > 32 || len([]rune(group)) > 64 {
		return "", fmt.Errorf("名称太长")
	}
	if group == "" {
		group = "外部"
	}
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("只接受 http 或 https 地址")
	}
	id := newID("pb_")
	_, err = s.db.Exec(`INSERT INTO ext_probes(id, name, region, group_name, url, created_at) VALUES(?,?,?,?,?,?)`,
		id, name, region, group, u.String(), time.Now().Unix())
	if err != nil {
		return "", err
	}
	return id, nil
}

// DeleteProbe removes an external probe.
func (s *Store) DeleteProbe(id string) error {
	res, err := s.db.Exec(`DELETE FROM ext_probes WHERE id=?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("探针不存在")
	}
	return nil
}

// Board builds the grouped probe view.
func (s *Store) Board() ([]BoardGroup, error) {
	order := []string{}
	seen := map[string]int{}
	put := func(name string) int {
		if i, ok := seen[name]; ok {
			return i
		}
		seen[name] = len(order)
		order = append(order, name)
		return len(order) - 1
	}
	rows, err := s.db.Query(`SELECT name FROM entry_groups ORDER BY created_at, name`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			return nil, err
		}
		put(name)
	}
	rows.Close()

	nodeRows, err := s.db.Query(`
		SELECT n.id, n.name, CASE WHEN n.secret_enc IS NOT NULL AND length(n.secret_enc)>0 THEN 1 ELSE 0 END, n.last_seen,
		       IFNULL(g.name,''),
		       IFNULL(m.cpu,0), IFNULL(m.mem_used,0), IFNULL(m.mem_total,0),
		       IFNULL(m.rx_bps,0), IFNULL(m.tx_bps,0),
		       IFNULL(m.disk_used,0), IFNULL(m.disk_total,0), IFNULL(m.uptime_sec,0)
		FROM nodes n
		LEFT JOIN group_members gm ON gm.node_id=n.id
		LEFT JOIN entry_groups g ON g.id=gm.group_id
		LEFT JOIN metric_latest m ON m.node_id=n.id
		ORDER BY n.created_at, g.name`)
	if err != nil {
		return nil, err
	}
	grouped := map[string][]BoardRow{}
	for nodeRows.Next() {
		var id, name, group string
		var enrolled, last int64
		var cpu float64
		var memUsed, memTotal, diskUsed, diskTotal uint64
		var rx, tx, uptime int64
		if err := nodeRows.Scan(&id, &name, &enrolled, &last, &group, &cpu, &memUsed, &memTotal, &rx, &tx, &diskUsed, &diskTotal, &uptime); err != nil {
			nodeRows.Close()
			return nil, err
		}
		if group == "" {
			group = "未分组"
		}
		put(group)
		grouped[group] = append(grouped[group], BoardRow{
			ID: id, Kind: "node", Name: name, Status: nodeStatus(enrolled == 1, last),
			TxBps: tx, RxBps: rx, CPU: cpu,
			MemPct: pct(memUsed, memTotal), DiskPct: pct(diskUsed, diskTotal),
			DiskUsed: diskUsed, DiskTotal: diskTotal, UptimeSec: uptime,
		})
	}
	nodeRows.Close()
	if err := nodeRows.Err(); err != nil {
		return nil, err
	}

	ext, err := s.db.Query(`SELECT id, name, region, group_name, cpu, mem_used, mem_total, disk_used, disk_total, rx_bps, tx_bps, uptime_sec, last_ok FROM ext_probes ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	now := time.Now().Unix()
	for ext.Next() {
		var row BoardRow
		var memUsed, memTotal, diskUsed, diskTotal uint64
		var lastOK int64
		var group string
		if err := ext.Scan(&row.ID, &row.Name, &row.Region, &group, &row.CPU, &memUsed, &memTotal, &diskUsed, &diskTotal, &row.RxBps, &row.TxBps, &row.UptimeSec, &lastOK); err != nil {
			ext.Close()
			return nil, err
		}
		row.Kind = "ext"
		row.MemPct = pct(memUsed, memTotal)
		row.DiskPct = pct(diskUsed, diskTotal)
		row.DiskUsed, row.DiskTotal = diskUsed, diskTotal
		if lastOK > 0 && now-lastOK < 20 {
			row.Status = "online"
		} else {
			row.Status = "offline"
		}
		if group == "" {
			group = "外部"
		}
		put(group)
		grouped[group] = append(grouped[group], row)
	}
	ext.Close()
	if err := ext.Err(); err != nil {
		return nil, err
	}

	out := make([]BoardGroup, 0, len(order))
	for _, name := range order {
		rows := grouped[name]
		if len(rows) == 0 {
			continue
		}
		g := BoardGroup{Name: name, Rows: rows}
		for _, r := range rows {
			g.TxBps += r.TxBps
			g.RxBps += r.RxBps
		}
		out = append(out, g)
	}
	return out, nil
}

func pct(used, total uint64) float64 {
	if total == 0 {
		return 0
	}
	v := float64(used) / float64(total) * 100
	if v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return v
}

// PullProbe fetches one external probe and stores the sample.
func (s *Store) PullProbe(ctx context.Context, client *http.Client, id, rawURL string) {
	if client == nil {
		client = &http.Client{Timeout: 4 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		s.markProbeErr(id, "地址无效")
		return
	}
	req.Header.Set("Accept", "application/json")
	res, err := client.Do(req)
	if err != nil {
		s.markProbeErr(id, "连不上")
		return
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 1<<16))
	if err != nil {
		s.markProbeErr(id, "读失败")
		return
	}
	if res.StatusCode != http.StatusOK {
		s.markProbeErr(id, fmt.Sprintf("HTTP %d", res.StatusCode))
		return
	}
	var doc extDoc
	if err := json.Unmarshal(body, &doc); err != nil {
		s.markProbeErr(id, "不是 JSON")
		return
	}
	if doc.CPU == 0 && doc.CPUPct > 0 {
		doc.CPU = doc.CPUPct
	}
	_, _ = s.db.Exec(`UPDATE ext_probes SET cpu=?, mem_used=?, mem_total=?, disk_used=?, disk_total=?, rx_bps=?, tx_bps=?, uptime_sec=?, last_ok=?, last_err='' WHERE id=?`,
		doc.CPU, doc.MemUsed, doc.MemTotal, doc.DiskUsed, doc.DiskTotal, doc.Rx, doc.Tx, doc.Uptime, time.Now().Unix(), id)
}

func (s *Store) markProbeErr(id, msg string) {
	_, _ = s.db.Exec(`UPDATE ext_probes SET last_err=? WHERE id=?`, msg, id)
}

// PollProbes pulls every external probe until ctx is cancelled.
func (s *Store) PollProbes(ctx context.Context) {
	client := &http.Client{Timeout: 4 * time.Second}
	s.pollProbes(ctx, client)
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.pollProbes(ctx, client)
		}
	}
}

func (s *Store) pollProbes(ctx context.Context, client *http.Client) {
	rows, err := s.db.Query(`SELECT id, url FROM ext_probes`)
	if err != nil {
		return
	}
	type job struct{ id, url string }
	var jobs []job
	for rows.Next() {
		var j job
		if err := rows.Scan(&j.id, &j.url); err != nil {
			rows.Close()
			return
		}
		jobs = append(jobs, j)
	}
	rows.Close()
	for _, j := range jobs {
		if ctx.Err() != nil {
			return
		}
		s.PullProbe(ctx, client, j.id, j.url)
	}
}
