package main

import (
	"context"
	"flag"
	"log"
	"net/http"
	"os"
	"path/filepath"

	"relayd/internal/panel"
)

func main() {
	listen := flag.String("listen", "0.0.0.0:8080", "panel listen address")
	data := flag.String("data", "/var/lib/relaypanel", "sqlite directory")
	agent := flag.String("agent", "", "relayd binary served by the install URL")
	password := flag.String("password", os.Getenv("PANEL_ADMIN_PASSWORD"), "initial admin password when the database is new")
	demo := flag.Bool("demo", false, "create a local preview node if the database is empty")
	flag.Parse()
	log.SetFlags(log.LstdFlags | log.LUTC)

	store, err := panel.Open(*data)
	if err != nil {
		log.Fatalf("panel: %v", err)
	}
	defer store.Close()
	if err := store.EnsureAdmin(*password); err != nil {
		log.Fatalf("panel: admin: %v", err)
	}
	if *demo {
		token, err := store.EnsureDemo()
		if err != nil {
			log.Printf("panel: demo: %v", err)
		} else if token != "" {
			_ = os.WriteFile(filepath.Join(*data, "demo.token"), []byte(token), 0o600)
		}
	}
	srv := panel.New(store, *agent)
	go store.PollProbes(context.Background())
	log.Printf("panel: listening on %s", *listen)
	if err := http.ListenAndServe(*listen, srv.Handler()); err != nil {
		log.Fatalf("panel: %v", err)
	}
}
