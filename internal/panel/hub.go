package panel

import (
	"context"
	"encoding/json"
	"log"
	"strings"
	"sync"
	"time"

	"relayd/internal/config"
	"relayd/internal/wire"

	"github.com/coder/websocket"
)

// Hub accepts node connections. One node keeps one socket; a new hello replaces the old one.
type Hub struct {
	store *Store

	mu     sync.Mutex
	live   map[string]*session
	nonces map[string]int64
}

type session struct {
	nodeID string
	send   chan []byte
	ack    chan struct{}
	cancel context.CancelFunc
}

func newHub(store *Store) *Hub {
	return &Hub{store: store, live: map[string]*session{}, nonces: map[string]int64{}}
}

// PushSnapshot sends the desired config if that node is connected.
func (h *Hub) PushSnapshot(nodeID string, snap *config.Snapshot) {
	if snap == nil {
		return
	}
	b, err := wire.Encode(wire.TypeConfigPush, wire.ConfigPush{Snapshot: *snap})
	if err != nil {
		return
	}
	h.mu.Lock()
	s := h.live[nodeID]
	h.mu.Unlock()
	if s != nil {
		s.enqueue(b)
	}
}

func (s *session) enqueue(b []byte) {
	select {
	case s.send <- b:
	default:
		select {
		case <-s.send:
		default:
		}
		select {
		case s.send <- b:
		default:
		}
	}
}

// Serve runs until the socket closes or ctx is cancelled.
func (h *Hub) Serve(ctx context.Context, c *websocket.Conn) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer c.Close(websocket.StatusGoingAway, "")
	c.SetReadLimit(1 << 20)

	sess := &session{send: make(chan []byte, 16), ack: make(chan struct{}, 8), cancel: cancel}
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case b, ok := <-sess.send:
				if !ok {
					return
				}
				wctx, wcancel := context.WithTimeout(context.Background(), 10*time.Second)
				err := c.Write(wctx, websocket.MessageText, b)
				wcancel()
				select {
				case sess.ack <- struct{}{}:
				default:
				}
				if err != nil {
					cancel()
					return
				}
			}
		}
	}()

	defer func() {
		if sess.nodeID == "" {
			return
		}
		h.mu.Lock()
		if h.live[sess.nodeID] == sess {
			delete(h.live, sess.nodeID)
		}
		h.mu.Unlock()
	}()

	for {
		rctx, rcancel := context.WithTimeout(ctx, 45*time.Second)
		_, data, err := c.Read(rctx)
		rcancel()
		if err != nil {
			return
		}
		env, err := wire.Decode(data, nil)
		if err != nil {
			h.reply(sess, wire.TypeError, wire.Error{Message: err.Error()})
			return
		}
		switch env.Type {
		case wire.TypeEnroll:
			var in wire.Enroll
			if err := json.Unmarshal(env.Payload, &in); err != nil {
				h.reply(sess, wire.TypeError, wire.Error{Message: "bad enroll"})
				return
			}
			id, secret, name, err := h.store.Enroll(strings.TrimSpace(in.Token), in.Hostname, strings.TrimSpace(in.Version+" "+in.Arch))
			if err != nil {
				log.Printf("panel: enroll rejected: %v", err)
				h.reply(sess, wire.TypeError, wire.Error{Message: "注册令牌无效或已使用"})
				return
			}
			h.reply(sess, wire.TypeEnrollOK, wire.EnrollOK{NodeID: id, NodeSecret: secret, Name: name})
		case wire.TypeHello:
			var in wire.Hello
			if err := json.Unmarshal(env.Payload, &in); err != nil {
				h.reply(sess, wire.TypeError, wire.Error{Message: "bad hello"})
				return
			}
			if !h.acceptHello(env.TS, in) {
				log.Printf("panel: hello rejected for %s", in.NodeID)
				h.reply(sess, wire.TypeError, wire.Error{Message: "认证失败"})
				return
			}
			h.bind(sess, in.NodeID)
			h.store.Touch(in.NodeID, "", "")
			h.reply(sess, wire.TypeHelloAck, wire.HelloAck{OK: true})
			if _, _, snap, err := h.store.Desired(in.NodeID); err == nil && snap != nil {
				h.PushSnapshot(in.NodeID, snap)
			}
		case wire.TypeReport:
			if sess.nodeID == "" {
				h.reply(sess, wire.TypeError, wire.Error{Message: "hello required"})
				return
			}
			var rep wire.Report
			if err := json.Unmarshal(env.Payload, &rep); err != nil {
				h.reply(sess, wire.TypeError, wire.Error{Message: "bad report"})
				return
			}
			var rx, tx int64
			nets := make([]NICView, 0, len(rep.Sys.Net))
			for _, n := range rep.Sys.Net {
				nets = append(nets, NICView{Name: n.Name, RxBps: n.RxBps, TxBps: n.TxBps})
				rx += n.RxBps
				tx += n.TxBps
			}
			if err := h.store.IngestReport(sess.nodeID, rep.AppliedVersion, rep.AppliedHash, rep.CountersGap, rep.Rules, rep.Sys.CPUPct, rep.Sys.MemUsed, rep.Sys.MemTotal, rep.Sys.Load1, rx, tx, nets, rep.Sys.DiskUsed, rep.Sys.DiskTotal, rep.Sys.UptimeSec); err != nil {
				log.Printf("panel: report %s: %v", sess.nodeID, err)
			}
			ack := wire.ReportAck{OK: true}
			if rep.NeedsSeed {
				ack.Seed = h.store.SeedRows(sess.nodeID)
			}
			h.reply(sess, wire.TypeReportAck, ack)
		case wire.TypeConfigAck:
			if sess.nodeID == "" {
				return
			}
			var ack wire.ConfigAck
			if err := json.Unmarshal(env.Payload, &ack); err != nil {
				return
			}
			h.store.MarkApplied(sess.nodeID, ack.Version, ack.Hash, ack.OK, ack.Error)
		case wire.TypeCommandAck:
		default:
			h.reply(sess, wire.TypeError, wire.Error{Message: "unknown type"})
		}
	}
}

func (h *Hub) reply(sess *session, typ string, payload any) {
	b, err := wire.Encode(typ, payload)
	if err != nil {
		return
	}
	sess.enqueue(b)
	select {
	case <-sess.ack:
	case <-time.After(2 * time.Second):
	}
}

func (h *Hub) bind(sess *session, nodeID string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if old := h.live[nodeID]; old != nil && old != sess {
		old.cancel()
	}
	sess.nodeID = nodeID
	h.live[nodeID] = sess
}

func (h *Hub) Disconnect(nodeID string) {
	h.mu.Lock()
	s := h.live[nodeID]
	h.mu.Unlock()
	if s != nil {
		s.cancel()
	}
}

func (h *Hub) acceptHello(ts int64, in wire.Hello) bool {
	now := time.Now().Unix()
	if in.NodeID == "" || in.Nonce == "" || in.MAC == "" {
		return false
	}
	if ts < now-60 || ts > now+60 {
		return false
	}
	secret, err := h.store.Secret(in.NodeID)
	if err != nil {
		return false
	}
	if !wire.Verify(secret, in.NodeID, ts, in.Nonce, in.MAC) {
		return false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for n, exp := range h.nonces {
		if exp < now {
			delete(h.nonces, n)
		}
	}
	if _, seen := h.nonces[in.Nonce]; seen {
		return false
	}
	h.nonces[in.Nonce] = now + 120
	return true
}
