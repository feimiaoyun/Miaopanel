// Package wire is the agent protocol. Panel and node share these structs;
// the snapshot inside a config push is the same document the node stores on disk.
package wire

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"time"

	"relayd/internal/config"
	"relayd/internal/meter"
	"relayd/internal/sysstat"
)

const Version = 1

const (
	TypeEnroll     = "enroll"
	TypeEnrollOK   = "enroll_ok"
	TypeHello      = "hello"
	TypeHelloAck   = "hello_ack"
	TypeReport     = "report"
	TypeReportAck  = "report_ack"
	TypeConfigPush = "config_push"
	TypeConfigAck  = "config_ack"
	TypeCommand    = "command"
	TypeCommandAck = "command_ack"
	TypeError      = "error"
)

// Envelope is one websocket text frame.
type Envelope struct {
	V       int             `json:"v"`
	ID      string          `json:"id"`
	TS      int64           `json:"ts"`
	Type    string          `json:"type"`
	Payload json.RawMessage `json:"payload,omitempty"`
}

// Enroll exchanges a one-time token for a node secret.
type Enroll struct {
	Token    string `json:"token"`
	Hostname string `json:"hostname"`
	Version  string `json:"version"`
	Arch     string `json:"arch"`
}

// EnrollOK returns the secret exactly once.
type EnrollOK struct {
	NodeID     string `json:"node_id"`
	NodeSecret string `json:"node_secret"`
	Name       string `json:"name"`
}

// Hello authenticates a later connection.
type Hello struct {
	NodeID string `json:"node_id"`
	Nonce  string `json:"nonce"`
	MAC    string `json:"mac"`
}

// HelloAck is empty aside from the envelope type.
type HelloAck struct {
	OK bool `json:"ok"`
}

// Report is the 2s heartbeat plus counters and a probe sample.
type Report struct {
	AppliedVersion int64          `json:"applied_version"`
	AppliedHash    string         `json:"applied_hash"`
	Sys            sysstat.Sample `json:"sys"`
	Rules          []meter.Row    `json:"rules"`
	CountersGap    bool           `json:"counters_gap"`
	NeedsSeed      bool           `json:"needs_seed"`
}

// ReportAck may seed counters the first time a node boots without a local file.
type ReportAck struct {
	OK   bool        `json:"ok"`
	Seed []meter.Row `json:"seed,omitempty"`
}

// ConfigPush is a full snapshot. The node does not apply partial documents.
type ConfigPush struct {
	Snapshot config.Snapshot `json:"snapshot"`
}

// ConfigAck reports whether the snapshot was stored and loaded.
type ConfigAck struct {
	Version int64  `json:"version"`
	Hash    string `json:"hash"`
	OK      bool   `json:"ok"`
	Error   string `json:"error,omitempty"`
}

// Command is a small control verb. v1 uses "reload".
type Command struct {
	Op string `json:"op"`
}

// CommandAck mirrors the verb.
type CommandAck struct {
	Op string `json:"op"`
	OK bool   `json:"ok"`
}

// Error is a protocol rejection.
type Error struct {
	Message string `json:"message"`
}

// Encode builds one frame. ts is unix seconds.
func Encode(typ string, payload any) ([]byte, error) {
	env := Envelope{V: Version, ID: newID(), TS: time.Now().Unix(), Type: typ}
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		env.Payload = b
	}
	return json.Marshal(env)
}

// Decode reads a frame and, when payload is non-nil, unmarshals the payload into it.
func Decode(b []byte, payload any) (Envelope, error) {
	var env Envelope
	if err := json.Unmarshal(b, &env); err != nil {
		return env, err
	}
	if env.V != Version {
		return env, fmt.Errorf("protocol version %d", env.V)
	}
	if payload != nil && len(env.Payload) > 0 {
		if err := json.Unmarshal(env.Payload, payload); err != nil {
			return env, err
		}
	}
	return env, nil
}

func newID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// Sign is HMAC-SHA256(secret, nodeID|unixSeconds|nonce), hex encoded.
func Sign(secret []byte, nodeID string, ts int64, nonce string) string {
	m := hmac.New(sha256.New, secret)
	_, _ = m.Write([]byte(nodeID))
	_, _ = m.Write([]byte("|"))
	_, _ = m.Write([]byte(strconv.FormatInt(ts, 10)))
	_, _ = m.Write([]byte("|"))
	_, _ = m.Write([]byte(nonce))
	return hex.EncodeToString(m.Sum(nil))
}

// Verify checks a hello mac in constant time.
func Verify(secret []byte, nodeID string, ts int64, nonce, mac string) bool {
	raw, err := hex.DecodeString(mac)
	if err != nil {
		return false
	}
	m := hmac.New(sha256.New, secret)
	_, _ = m.Write([]byte(nodeID))
	_, _ = m.Write([]byte("|"))
	_, _ = m.Write([]byte(strconv.FormatInt(ts, 10)))
	_, _ = m.Write([]byte("|"))
	_, _ = m.Write([]byte(nonce))
	return hmac.Equal(m.Sum(nil), raw)
}
