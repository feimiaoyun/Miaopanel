// Package engine owns listeners, hot reload, and the on-disk snapshot.
// A valid file is applied only after it is fsynced. A rejected snapshot does
// not touch running sockets. Existing TCP connections keep the route they
// were accepted with.
package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"sort"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"relayd/internal/config"
	"relayd/internal/meter"
	"relayd/internal/relay"
	"relayd/internal/sysstat"
)

// ApplyResult is the outcome of a snapshot that passed validation.
// OK is false when the snapshot was stored but one or more binds failed.
type ApplyResult struct {
	Version   int64
	Hash      string
	OK        bool
	Listeners []ListenerState
}

// ListenerState is one socket after apply.
type ListenerState struct {
	ID       string
	Key      string
	Addr     string
	Protocol string
	Err      string
}

// Report is what a future control connection will send every couple of seconds.
type Report struct {
	AppliedVersion int64
	AppliedHash    string
	Sys            sysstat.Sample
	Rules          []meter.Row
	CountersGap    bool
}

// Engine is the process-wide data plane.
type Engine struct {
	dataDir      string
	rulesPath    string
	countersPath string

	mu              sync.Mutex
	listeners       map[string]*running
	meters          map[string]*meter.Rule
	appliedVersion  int64
	appliedHash     string
	settings        config.Settings
	countersMissing bool
	countersCorrupt bool

	dialer *relay.Dialer
	stat   *sysstat.Sampler

	baseCtx   context.Context
	cancel    context.CancelFunc
	closeOnce sync.Once
	flushOnce sync.Once
}

type running struct {
	key      string
	addr     string
	proto    string
	ln       net.Listener
	pc       *net.UDPConn
	table    atomic.Pointer[relay.Table]
	settings atomic.Pointer[config.Settings]
	ctx      context.Context
	cancel   context.CancelFunc
	exited   chan struct{}
	stopOnce sync.Once
	wg       sync.WaitGroup
	mu       sync.Mutex
	conns    map[net.Conn]struct{}
	dialer   *relay.Dialer
}

// New prepares an engine. dataDir empty disables persistence (tests only).
func New(dataDir string) *Engine {
	ctx, cancel := context.WithCancel(context.Background())
	e := &Engine{
		dataDir:   dataDir,
		listeners: map[string]*running{},
		meters:    map[string]*meter.Rule{},
		dialer:    relay.NewDialer(30 * time.Second),
		stat:      sysstat.New(),
		baseCtx:   ctx,
		cancel:    cancel,
		settings:  config.Settings{}.WithDefaults(),
	}
	if dataDir != "" {
		e.rulesPath = dataDir + "/rules.json"
		e.countersPath = dataDir + "/counters.json"
	}
	return e
}

// LoadAndStart reads rules.json. A missing file starts the process idle.
func (e *Engine) LoadAndStart() error {
	e.loadCounters()
	e.startFlusher()
	if e.rulesPath == "" {
		return nil
	}
	snap, err := config.Load(e.rulesPath)
	if errors.Is(err, os.ErrNotExist) {
		log.Printf("relayd: no rules at %s, waiting", e.rulesPath)
		return nil
	}
	if err != nil {
		return err
	}
	_, err = e.switchTo(snap)
	return err
}

// Reload re-reads the on-disk snapshot. Used by SIGHUP.
func (e *Engine) Reload() error {
	if e.rulesPath == "" {
		return fmt.Errorf("no data dir")
	}
	snap, err := config.Load(e.rulesPath)
	if err != nil {
		return err
	}
	_, err = e.switchTo(snap)
	return err
}

// Apply validates, fsyncs, then hot-reloads. A validation or disk error leaves
// the running listeners untouched.
func (e *Engine) Apply(snap *config.Snapshot) (ApplyResult, error) {
	if snap == nil {
		return ApplyResult{}, fmt.Errorf("nil snapshot")
	}
	cp, err := cloneSnap(snap)
	if err != nil {
		return ApplyResult{}, err
	}
	cp.Normalize()
	if err := cp.Validate(); err != nil {
		return ApplyResult{}, err
	}
	h, err := config.CanonicalHash(*cp)
	if err != nil {
		return ApplyResult{}, err
	}
	if snap.Hash != "" && snap.Hash != h {
		return ApplyResult{}, fmt.Errorf("hash mismatch")
	}
	cp.Hash = h
	if e.rulesPath != "" {
		if err := config.SaveAtomic(e.rulesPath, cp); err != nil {
			return ApplyResult{}, err
		}
	}
	res, err := e.switchTo(cp)
	if err == nil {
		_ = e.FlushCounters()
	}
	return res, err
}

// Report samples counters and the host.
func (e *Engine) Report() Report {
	e.mu.Lock()
	rows := make([]meter.Row, 0, len(e.meters))
	for _, m := range e.meters {
		rows = append(rows, m.Snapshot())
	}
	rep := Report{
		AppliedVersion: e.appliedVersion,
		AppliedHash:    e.appliedHash,
		Rules:          rows,
		CountersGap:    e.countersCorrupt,
	}
	e.mu.Unlock()
	sort.Slice(rep.Rules, func(i, j int) bool { return rep.Rules[i].ID < rep.Rules[j].ID })
	rep.Sys = e.stat.Sample()
	return rep
}

// NeedsSeed is true when this process has never had a counter file.
// The panel may then replay its cursors once; a corrupt file must not be seeded.
func (e *Engine) NeedsSeed() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.countersMissing && !e.countersCorrupt
}

// SeedCounters applies panel totals only when this process never had a counter file.
func (e *Engine) SeedCounters(rows []meter.Row) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.countersMissing || e.countersCorrupt {
		return false
	}
	for _, row := range rows {
		m, ok := e.meters[row.ID]
		if !ok {
			continue
		}
		cur := m.Snapshot()
		if cur.Up == 0 && cur.Down == 0 {
			m.Restore(row.ResetID, row.Epoch, row.Up, row.Down)
		}
	}
	e.countersMissing = false
	return true
}

// FlushCounters fsyncs monotonic counters.
func (e *Engine) FlushCounters() error {
	if e.countersPath == "" {
		return nil
	}
	e.mu.Lock()
	rows := make([]meter.Row, 0, len(e.meters))
	for _, m := range e.meters {
		row := m.Snapshot()
		row.Conns = 0
		rows = append(rows, row)
	}
	e.mu.Unlock()
	sort.Slice(rows, func(i, j int) bool { return rows[i].ID < rows[j].ID })
	return config.SaveAtomic(e.countersPath, meter.File{Rules: rows})
}

// Close stops accepts, closes active connections, and flushes counters.
func (e *Engine) Close() error {
	e.closeOnce.Do(func() {
		e.cancel()
		e.mu.Lock()
		runs := e.listeners
		e.listeners = map[string]*running{}
		e.mu.Unlock()
		for _, r := range runs {
			r.stop()
		}
		_ = e.FlushCounters()
	})
	return nil
}

func (e *Engine) startFlusher() {
	e.flushOnce.Do(func() {
		if e.countersPath == "" {
			return
		}
		go func() {
			t := time.NewTicker(2 * time.Second)
			defer t.Stop()
			for {
				select {
				case <-e.baseCtx.Done():
					return
				case <-t.C:
					if err := e.FlushCounters(); err != nil {
						log.Printf("relayd: flush counters: %v", err)
					}
				}
			}
		}()
	})
}

func (e *Engine) loadCounters() {
	e.countersMissing = true
	if e.countersPath == "" {
		return
	}
	b, err := os.ReadFile(e.countersPath)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err != nil {
		log.Printf("relayd: counters unreadable: %v", err)
		e.countersCorrupt = true
		return
	}
	var f meter.File
	if err := json.Unmarshal(b, &f); err != nil {
		log.Printf("relayd: counters corrupt: %v", err)
		e.countersCorrupt = true
		e.countersMissing = false
		return
	}
	e.countersMissing = false
	for _, row := range f.Rules {
		m := meter.New(row.ID)
		epoch := row.Epoch
		if epoch < 1 {
			epoch = 1
		}
		m.Restore(row.ResetID, epoch, row.Up, row.Down)
		e.meters[row.ID] = m
	}
}

func (e *Engine) switchTo(snap *config.Snapshot) (ApplyResult, error) {
	e.mu.Lock()

	settings := snap.Settings.WithDefaults()
	meters := e.syncMeters(snap)
	want := map[string]struct {
		l     config.Listener
		table *relay.Table
	}{}
	for _, l := range snap.Listeners {
		want[config.ListenKey(l.Protocol, l.Bind, l.Port)] = struct {
			l     config.Listener
			table *relay.Table
		}{l: l, table: relay.BuildTable(l.Routes, meters)}
	}

	var states []ListenerState
	for key, it := range want {
		if run, ok := e.listeners[key]; ok {
			st := settings
			run.table.Store(it.table)
			run.settings.Store(&st)
			states = append(states, ListenerState{ID: it.l.ID, Key: key, Addr: run.addr, Protocol: it.l.Protocol})
			continue
		}
		run, err := e.startListener(it.l, it.table, settings)
		if err != nil {
			states = append(states, ListenerState{ID: it.l.ID, Key: key, Protocol: it.l.Protocol, Err: err.Error()})
			continue
		}
		e.listeners[key] = run
		states = append(states, ListenerState{ID: it.l.ID, Key: key, Addr: run.addr, Protocol: it.l.Protocol})
	}
	var drain []*running
	for key, run := range e.listeners {
		if _, ok := want[key]; ok {
			continue
		}
		delete(e.listeners, key)
		run.shutdown()
		drain = append(drain, run)
	}
	e.appliedVersion = snap.Version
	e.appliedHash = snap.Hash
	e.settings = settings

	ok := true
	for _, s := range states {
		if s.Err != "" {
			ok = false
		}
	}
	sort.Slice(states, func(i, j int) bool { return states[i].Key < states[j].Key })
	log.Printf("relayd: applied version=%d listeners=%d ok=%v", snap.Version, len(states), ok)
	e.mu.Unlock()
	for _, run := range drain {
		run.wait()
	}
	return ApplyResult{Version: snap.Version, Hash: snap.Hash, OK: ok, Listeners: states}, nil
}

func (e *Engine) syncMeters(snap *config.Snapshot) map[string]*meter.Rule {
	next := map[string]*meter.Rule{}
	seen := map[string]struct{}{}
	for _, l := range snap.Listeners {
		for _, r := range l.Routes {
			seen[r.ID] = struct{}{}
			m, ok := e.meters[r.ID]
			if !ok {
				m = meter.New(r.ID)
				if e.countersCorrupt {
					m.SetEpoch(time.Now().Unix())
				}
			}
			m.Update(r.Limits.UpBps, r.Limits.DownBps, r.Limits.QuotaBytes, r.Limits.ResetID, r.Limits.MaxConns)
			next[r.ID] = m
		}
	}
	for id, m := range e.meters {
		if _, ok := seen[id]; ok {
			continue
		}
		m.Disable()
		next[id] = m
	}
	e.meters = next
	return next
}

func (e *Engine) startListener(l config.Listener, table *relay.Table, settings config.Settings) (*running, error) {
	addr := net.JoinHostPort(l.Bind, fmt.Sprint(l.Port))
	ctx, cancel := context.WithCancel(e.baseCtx)
	run := &running{
		key:    config.ListenKey(l.Protocol, l.Bind, l.Port),
		proto:  l.Protocol,
		ctx:    ctx,
		cancel: cancel,
		exited: make(chan struct{}),
		conns:  map[net.Conn]struct{}{},
		dialer: e.dialer,
	}
	st := settings
	run.table.Store(table)
	run.settings.Store(&st)

	if l.Protocol == "udp" {
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			cancel()
			return nil, err
		}
		uc := pc.(*net.UDPConn)
		relay.SetUDPListenBuffers(uc)
		run.pc = uc
		run.addr = uc.LocalAddr().String()
		run.wg.Add(1)
		go func() {
			defer run.wg.Done()
			defer close(run.exited)
			relay.ServeUDP(run.ctx.Done(), uc, func() *relay.Table { return run.table.Load() }, func() config.Settings {
				if p := run.settings.Load(); p != nil {
					return *p
				}
				return config.Settings{}.WithDefaults()
			}, run.dialer)
		}()
		return run, nil
	}

	lc := net.ListenConfig{Control: func(network, address string, c syscall.RawConn) error {
		return c.Control(func(fd uintptr) {
			_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
		})
	}}
	ln, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		cancel()
		return nil, err
	}
	run.ln = ln
	run.addr = ln.Addr().String()
	go func() {
		defer close(run.exited)
		for {
			c, err := ln.Accept()
			if err != nil {
				select {
				case <-run.ctx.Done():
					return
				default:
				}
				if run.ctx.Err() != nil {
					return
				}
				time.Sleep(20 * time.Millisecond)
				continue
			}
			run.wg.Add(1)
			run.track(c)
			go func(c net.Conn) {
				defer run.wg.Done()
				defer run.untrack(c)
				defer func() {
					if rec := recover(); rec != nil {
						log.Printf("relayd: tcp panic: %v", rec)
						_ = c.Close()
					}
				}()
				st := config.Settings{}.WithDefaults()
				if p := run.settings.Load(); p != nil {
					st = *p
				}
				tbl := run.table.Load()
				relay.HandleTCP(c, tbl, st, run.dialer)
			}(c)
		}
	}()
	return run, nil
}

func (r *running) track(c net.Conn) {
	r.mu.Lock()
	r.conns[c] = struct{}{}
	r.mu.Unlock()
}

func (r *running) untrack(c net.Conn) {
	r.mu.Lock()
	delete(r.conns, c)
	r.mu.Unlock()
}

func (r *running) shutdown() {
	r.stopOnce.Do(func() {
		r.cancel()
		if r.ln != nil {
			_ = r.ln.Close()
		}
		if r.pc != nil {
			_ = r.pc.Close()
		}
	})
}

func (r *running) wait() {
	<-r.exited
	r.mu.Lock()
	for c := range r.conns {
		_ = c.Close()
	}
	r.mu.Unlock()
	r.wg.Wait()
}

func (r *running) stop() {
	r.shutdown()
	r.wait()
}

func cloneSnap(s *config.Snapshot) (*config.Snapshot, error) {
	b, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	var out config.Snapshot
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
