// Package agentlink dials the panel, enrolls once, and keeps applying snapshots.
// If the panel is down the engine keeps the last snapshot already on disk.
package agentlink

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"relayd/internal/config"
	"relayd/internal/engine"
	"relayd/internal/wire"

	"github.com/coder/websocket"
)

// Options configures one panel session.
type Options struct {
	Panel   string
	Token   string
	DataDir string
	Version string
}

type identity struct {
	NodeID string `json:"node_id"`
	Secret string `json:"node_secret"`
}

// Run reconnects until ctx is cancelled.
func Run(ctx context.Context, eng *engine.Engine, opt Options) {
	backoff := time.Second
	for {
		if ctx.Err() != nil {
			return
		}
		err := once(ctx, eng, opt)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			log.Printf("relayd: panel: %v", err)
		}
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		if backoff < 20*time.Second {
			backoff *= 2
		}
	}
}

func once(ctx context.Context, eng *engine.Engine, opt Options) error {
	id, err := loadIdentity(filepath.Join(opt.DataDir, "node.json"))
	if err != nil {
		return err
	}
	u, err := wsURL(opt.Panel)
	if err != nil {
		return err
	}
	conn, _, err := websocket.Dial(ctx, u, nil)
	if err != nil {
		return err
	}
	defer conn.Close(websocket.StatusGoingAway, "")
	conn.SetReadLimit(1 << 20)
	link := &sock{c: conn}

	if id.NodeID == "" || id.Secret == "" {
		host, _ := os.Hostname()
		if err := link.write(ctx, wire.TypeEnroll, wire.Enroll{
			Token:    opt.Token,
			Hostname: host,
			Version:  opt.Version,
			Arch:     runtime.GOOS + "/" + runtime.GOARCH,
		}); err != nil {
			return err
		}
		var ok wire.EnrollOK
		if _, err := link.read(ctx, wire.TypeEnrollOK, &ok); err != nil {
			return err
		}
		id = identity{NodeID: ok.NodeID, Secret: ok.NodeSecret}
		if err := saveIdentity(filepath.Join(opt.DataDir, "node.json"), id); err != nil {
			return err
		}
		log.Printf("relayd: enrolled as %s", id.NodeID)
	}

	secret, err := base64.RawURLEncoding.DecodeString(id.Secret)
	if err != nil {
		return err
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	ts := time.Now().Unix()
	nonceHex := hex.EncodeToString(nonce)
	hello := wire.Envelope{
		V:    wire.Version,
		ID:   hex.EncodeToString(nonce[:8]),
		TS:   ts,
		Type: wire.TypeHello,
	}
	payload, _ := json.Marshal(wire.Hello{
		NodeID: id.NodeID,
		Nonce:  nonceHex,
		MAC:    wire.Sign(secret, id.NodeID, ts, nonceHex),
	})
	hello.Payload = payload
	body, _ := json.Marshal(hello)
	if err := link.writeRaw(ctx, body); err != nil {
		return err
	}
	if _, err := link.read(ctx, wire.TypeHelloAck, &wire.HelloAck{}); err != nil {
		// Only a rejected login should drop the saved secret. A timeout or a
		// closed socket used to delete it and then the one-time token was gone.
		if opt.Token != "" && authRejected(err) {
			_ = os.Remove(filepath.Join(opt.DataDir, "node.json"))
		}
		return err
	}
	log.Printf("relayd: panel session %s", id.NodeID)

	reportCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	go reportLoop(reportCtx, link, eng)

	for {
		env, err := link.read(ctx, "", nil)
		if err != nil {
			return err
		}
		switch env.Type {
		case wire.TypeConfigPush:
			var push wire.ConfigPush
			if err := json.Unmarshal(env.Payload, &push); err != nil {
				continue
			}
			ack := apply(eng, &push.Snapshot)
			_ = link.write(ctx, wire.TypeConfigAck, ack)
		case wire.TypeReportAck:
			var ack wire.ReportAck
			if err := json.Unmarshal(env.Payload, &ack); err != nil {
				continue
			}
			if len(ack.Seed) > 0 && eng.NeedsSeed() {
				eng.SeedCounters(ack.Seed)
			}
		case wire.TypeCommand:
			var cmd wire.Command
			_ = json.Unmarshal(env.Payload, &cmd)
			if cmd.Op == "reload" {
				_ = eng.Reload()
			}
			_ = link.write(ctx, wire.TypeCommandAck, wire.CommandAck{Op: cmd.Op, OK: true})
		case wire.TypeError:
			var e wire.Error
			_ = json.Unmarshal(env.Payload, &e)
			return errString(e.Message)
		}
	}
}

func apply(eng *engine.Engine, snap *config.Snapshot) wire.ConfigAck {
	ack := wire.ConfigAck{Version: snap.Version, Hash: snap.Hash}
	res, err := eng.Apply(snap)
	if err != nil {
		ack.Error = err.Error()
		log.Printf("relayd: apply rejected: %v", err)
		return ack
	}
	ack.Version = res.Version
	ack.Hash = res.Hash
	ack.OK = res.OK
	if !res.OK {
		var parts []string
		for _, l := range res.Listeners {
			if l.Err != "" {
				parts = append(parts, l.ID+": "+l.Err)
			}
		}
		ack.Error = strings.Join(parts, "; ")
		log.Printf("relayd: apply partial: %s", ack.Error)
	} else {
		log.Printf("relayd: applied version %d from panel", res.Version)
	}
	return ack
}

func reportLoop(ctx context.Context, link *sock, eng *engine.Engine) {
	send := func() {
		rep := eng.Report()
		_ = link.write(ctx, wire.TypeReport, wire.Report{
			AppliedVersion: rep.AppliedVersion,
			AppliedHash:    rep.AppliedHash,
			Sys:            rep.Sys,
			Rules:          rep.Rules,
			CountersGap:    rep.CountersGap,
			NeedsSeed:      eng.NeedsSeed(),
		})
	}
	send()
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			send()
		}
	}
}

type sock struct {
	mu sync.Mutex
	c  *websocket.Conn
}

func (s *sock) write(ctx context.Context, typ string, payload any) error {
	b, err := wire.Encode(typ, payload)
	if err != nil {
		return err
	}
	return s.writeRaw(ctx, b)
}

func (s *sock) writeRaw(ctx context.Context, b []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	wctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return s.c.Write(wctx, websocket.MessageText, b)
}

func (s *sock) read(ctx context.Context, want string, dest any) (wire.Envelope, error) {
	rctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	_, b, err := s.c.Read(rctx)
	if err != nil {
		return wire.Envelope{}, err
	}
	env, err := wire.Decode(b, nil)
	if err != nil {
		return env, err
	}
	if env.Type == wire.TypeError && want != "" && want != wire.TypeError {
		var e wire.Error
		_ = json.Unmarshal(env.Payload, &e)
		if e.Message == "" {
			e.Message = "panel rejected the node"
		}
		return env, errString(e.Message)
	}
	if want != "" && env.Type != want {
		return env, errString("unexpected " + env.Type)
	}
	if dest != nil && len(env.Payload) > 0 {
		if err := json.Unmarshal(env.Payload, dest); err != nil {
			return env, err
		}
	}
	return env, nil
}

type errString string

func (e errString) Error() string { return string(e) }

func authRejected(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "认证失败") || strings.Contains(msg, "注册令牌")
}

func wsURL(panel string) (string, error) {
	u, err := url.Parse(panel)
	if err != nil {
		return "", err
	}
	switch u.Scheme {
	case "https":
		u.Scheme = "wss"
	case "http":
		u.Scheme = "ws"
	default:
		return "", errString("panel url must be http or https")
	}
	u.Path = "/agent/v1"
	u.RawQuery = ""
	u.Fragment = ""
	return u.String(), nil
}

func loadIdentity(path string) (identity, error) {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return identity{}, nil
	}
	if err != nil {
		return identity{}, err
	}
	var id identity
	if err := json.Unmarshal(b, &id); err != nil {
		return identity{}, err
	}
	return id, nil
}

func saveIdentity(path string, id identity) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(id, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
