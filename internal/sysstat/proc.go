// Package sysstat reads CPU, memory, load, and NIC rates from procfs.
// No cgo and no third-party dependency. The first Sample has zero rates.
package sysstat

import (
	"bufio"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// NIC is one counted interface.
type NIC struct {
	Name  string `json:"name"`
	RxBps int64  `json:"rx_bps"`
	TxBps int64  `json:"tx_bps"`
}

// Sample is one probe tick.
type Sample struct {
	CPUPct    float64 `json:"cpu_pct"`
	MemUsed   uint64  `json:"mem_used"`
	MemTotal  uint64  `json:"mem_total"`
	Load1     float64 `json:"load1"`
	DiskUsed  uint64  `json:"disk_used"`
	DiskTotal uint64  `json:"disk_total"`
	UptimeSec int64   `json:"uptime_sec"`
	Net       []NIC   `json:"net"`
}

// Sampler keeps the previous counters so rates are deltas.
type Sampler struct {
	mu      sync.Mutex
	have    bool
	lastAt  time.Time
	lastCPU cpuTimes
	lastNet map[string]nicBytes
	only    map[string]struct{}
}

type cpuTimes struct {
	total uint64
	idle  uint64
}

type nicBytes struct {
	rx uint64
	tx uint64
}

// New honors RELAYD_COUNT_IFACE (comma-separated). Empty means every
// non-virtual NIC.
func New() *Sampler {
	s := &Sampler{lastNet: map[string]nicBytes{}}
	if v := strings.TrimSpace(os.Getenv("RELAYD_COUNT_IFACE")); v != "" {
		s.only = map[string]struct{}{}
		for _, name := range strings.Split(v, ",") {
			name = strings.TrimSpace(name)
			if name != "" {
				s.only[name] = struct{}{}
			}
		}
	}
	return s
}

// Sample reads procfs once.
func (s *Sampler) Sample() Sample {
	now := time.Now()
	cpu := readCPU()
	memUsed, memTotal := readMem()
	load := readLoad()
	nets := readNet(s.only)

	s.mu.Lock()
	defer s.mu.Unlock()
	diskUsed, diskTotal := readDisk()
	out := Sample{
		MemUsed: memUsed, MemTotal: memTotal, Load1: load,
		DiskUsed: diskUsed, DiskTotal: diskTotal, UptimeSec: readUptime(),
		Net: make([]NIC, 0, len(nets)),
	}
	if s.have {
		dt := now.Sub(s.lastAt).Seconds()
		if dt > 0 && cpu.total > s.lastCPU.total {
			td := cpu.total - s.lastCPU.total
			id := uint64(0)
			if cpu.idle > s.lastCPU.idle {
				id = cpu.idle - s.lastCPU.idle
			}
			if id > td {
				id = td
			}
			out.CPUPct = float64(td-id) / float64(td) * 100
		}
		for name, cur := range nets {
			prev, ok := s.lastNet[name]
			nic := NIC{Name: name}
			if ok && dt > 0 {
				if cur.rx >= prev.rx {
					nic.RxBps = int64(float64(cur.rx-prev.rx) / dt)
				}
				if cur.tx >= prev.tx {
					nic.TxBps = int64(float64(cur.tx-prev.tx) / dt)
				}
			}
			out.Net = append(out.Net, nic)
		}
	} else {
		for name := range nets {
			out.Net = append(out.Net, NIC{Name: name})
		}
	}
	s.have = true
	s.lastAt = now
	s.lastCPU = cpu
	s.lastNet = nets
	return out
}

func readCPU() cpuTimes {
	f, err := os.Open("/proc/stat")
	if err != nil {
		return cpuTimes{}
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	if !sc.Scan() {
		return cpuTimes{}
	}
	fs := strings.Fields(sc.Text())
	if len(fs) < 5 || fs[0] != "cpu" {
		return cpuTimes{}
	}
	var nums []uint64
	for _, p := range fs[1:] {
		n, err := strconv.ParseUint(p, 10, 64)
		if err != nil {
			return cpuTimes{}
		}
		nums = append(nums, n)
	}
	var total uint64
	for _, n := range nums {
		total += n
	}
	idle := nums[3]
	if len(nums) > 4 {
		idle += nums[4] // iowait
	}
	return cpuTimes{total: total, idle: idle}
}

func readMem() (used, total uint64) {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0, 0
	}
	defer f.Close()
	vals := map[string]uint64{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) < 2 {
			continue
		}
		key := strings.TrimSuffix(fs[0], ":")
		n, err := strconv.ParseUint(fs[1], 10, 64)
		if err != nil {
			continue
		}
		vals[key] = n * 1024
	}
	total = vals["MemTotal"]
	if avail, ok := vals["MemAvailable"]; ok {
		if total > avail {
			used = total - avail
		}
		return used, total
	}
	free := vals["MemFree"] + vals["Buffers"] + vals["Cached"]
	if total > free {
		used = total - free
	}
	return used, total
}

func readUptime() int64 {
	b, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	fs := strings.Fields(string(b))
	if len(fs) == 0 {
		return 0
	}
	v, err := strconv.ParseFloat(fs[0], 64)
	if err != nil || v < 0 {
		return 0
	}
	return int64(v)
}

func readDisk() (used, total uint64) {
	var st syscall.Statfs_t
	if err := syscall.Statfs("/", &st); err != nil || st.Bsize <= 0 {
		return 0, 0
	}
	bsize := uint64(st.Bsize)
	total = st.Blocks * bsize
	avail := st.Bavail * bsize
	if total > avail {
		used = total - avail
	}
	return used, total
}

func readLoad() float64 {
	b, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return 0
	}
	fs := strings.Fields(string(b))
	if len(fs) == 0 {
		return 0
	}
	v, _ := strconv.ParseFloat(fs[0], 64)
	return v
}

func readNet(only map[string]struct{}) map[string]nicBytes {
	f, err := os.Open("/proc/net/dev")
	if err != nil {
		return nil
	}
	defer f.Close()
	out := map[string]nicBytes{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		name, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		if !countIface(name, only) {
			continue
		}
		fs := strings.Fields(rest)
		if len(fs) < 9 {
			continue
		}
		rx, err1 := strconv.ParseUint(fs[0], 10, 64)
		tx, err2 := strconv.ParseUint(fs[8], 10, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		out[name] = nicBytes{rx: rx, tx: tx}
	}
	return out
}

func countIface(name string, only map[string]struct{}) bool {
	if only != nil {
		_, ok := only[name]
		return ok
	}
	switch {
	case name == "lo",
		strings.HasPrefix(name, "docker"),
		strings.HasPrefix(name, "veth"),
		strings.HasPrefix(name, "br-"),
		strings.HasPrefix(name, "virbr"),
		strings.HasPrefix(name, "kube"),
		strings.HasPrefix(name, "flannel"),
		strings.HasPrefix(name, "cni"),
		strings.HasPrefix(name, "dummy"),
		strings.HasPrefix(name, "tunl"),
		strings.HasPrefix(name, "cali"):
		return false
	default:
		return true
	}
}
