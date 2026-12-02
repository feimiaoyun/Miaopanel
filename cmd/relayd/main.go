// Command relayd is the node data plane. It forwards from the last snapshot
// on disk even when the panel is unreachable.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"

	"relayd/internal/agentlink"
	"relayd/internal/engine"
	"relayd/internal/relay"
)

const version = "0.1.0"

func main() {
	data := flag.String("data", "/var/lib/relayd", "directory for rules.json, counters.json, and the process lock")
	panelURL := flag.String("panel", os.Getenv("RELAYD_PANEL"), "panel base URL; empty keeps the node on its last snapshot")
	token := flag.String("token", os.Getenv("RELAYD_TOKEN"), "one-time enroll token, ignored after node.json exists")
	bufferKB := flag.Int("buffer-size", bufferFromEnv(), "per-direction pipe size in KB")
	show := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	if *show {
		fmt.Println(version)
		return
	}
	applied := relay.SetBufferKB(*bufferKB)
	log.SetFlags(log.LstdFlags | log.LUTC)
	if err := os.MkdirAll(*data, 0o755); err != nil {
		log.Fatalf("relayd: data dir: %v", err)
	}
	lock, err := lockFile(filepath.Join(*data, "relayd.lock"))
	if err != nil {
		log.Fatalf("relayd: %v", err)
	}
	defer lock.Close()

	eng := engine.New(*data)
	if err := eng.LoadAndStart(); err != nil {
		log.Fatalf("relayd: start: %v", err)
	}
	defer eng.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if *panelURL != "" {
		go agentlink.Run(ctx, eng, agentlink.Options{
			Panel:   *panelURL,
			Token:   *token,
			DataDir: *data,
			Version: version,
		})
	}
	log.Printf("relayd: version=%s data=%s buffer=%dKB", version, *data, applied)

	sig := make(chan os.Signal, 4)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	for s := range sig {
		if s == syscall.SIGHUP {
			if err := eng.Reload(); err != nil {
				log.Printf("relayd: reload: %v", err)
			}
			continue
		}
		log.Printf("relayd: shutdown on %s", s)
		return
	}
}

func lockFile(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("another relayd holds %s", path)
	}
	return f, nil
}

func bufferFromEnv() int {
	v := os.Getenv("RELAYD_BUFFER_KB")
	if v == "" {
		return 256
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		return 256
	}
	return n
}
