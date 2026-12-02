package panel

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"os"
	"strconv"
	"strings"

	"relayd/internal/config"

	"github.com/coder/websocket"
)

// Server is the panel HTTP and websocket front.
type Server struct {
	store     *Store
	hub       *Hub
	agentPath string
	root      http.Handler
}

// New builds the HTTP handler. agentPath may be empty when the binary is not published yet.
func New(store *Store, agentPath string) *Server {
	s := &Server{store: store, hub: newHub(store), agentPath: agentPath}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/health", s.health)
	mux.HandleFunc("GET /api/meta", s.meta)
	mux.HandleFunc("POST /api/login", s.login)
	mux.HandleFunc("POST /api/logout", s.logout)
	mux.HandleFunc("GET /api/me", s.me)
	mux.HandleFunc("GET /api/settings", s.getSettings)
	mux.HandleFunc("PUT /api/settings", s.putSettings)
	mux.HandleFunc("POST /api/password", s.password)
	mux.HandleFunc("GET /api/users", s.listUsers)
	mux.HandleFunc("POST /api/users", s.createUser)
	mux.HandleFunc("PATCH /api/users/{id}", s.updateUser)
	mux.HandleFunc("DELETE /api/users/{id}", s.deleteUser)
	mux.HandleFunc("GET /api/nodes", s.listNodes)
	mux.HandleFunc("POST /api/nodes", s.createNode)
	mux.HandleFunc("GET /api/nodes/{id}", s.getNode)
	mux.HandleFunc("PATCH /api/nodes/{id}", s.renameNode)
	mux.HandleFunc("DELETE /api/nodes/{id}", s.deleteNode)
	mux.HandleFunc("POST /api/nodes/{id}/token", s.rotateToken)
	mux.HandleFunc("POST /api/nodes/{id}/listeners", s.addListener)
	mux.HandleFunc("DELETE /api/nodes/{id}/listeners/{lid}", s.deleteListener)
	mux.HandleFunc("POST /api/nodes/{id}/listeners/{lid}/routes", s.addRoute)
	mux.HandleFunc("PATCH /api/nodes/{id}/routes/{rid}", s.updateRoute)
	mux.HandleFunc("DELETE /api/nodes/{id}/routes/{rid}", s.deleteRoute)
	mux.HandleFunc("POST /api/nodes/{id}/routes/{rid}/reset", s.resetQuota)
	mux.HandleFunc("GET /api/rules", s.listRules)
	mux.HandleFunc("POST /api/groups", s.createGroup)
	mux.HandleFunc("PATCH /api/groups/{id}", s.renameGroup)
	mux.HandleFunc("DELETE /api/groups/{id}", s.deleteGroup)
	mux.HandleFunc("POST /api/groups/{id}/members", s.addMember)
	mux.HandleFunc("DELETE /api/groups/{id}/members/{nid}", s.removeMember)
	mux.HandleFunc("POST /api/forwards", s.createForward)
	mux.HandleFunc("POST /api/forwards/import", s.importForwards)
	mux.HandleFunc("POST /api/forwards/batch", s.batchForwards)
	mux.HandleFunc("PATCH /api/forwards/{id}", s.updateForward)
	mux.HandleFunc("DELETE /api/forwards/{id}", s.deleteForward)
	mux.HandleFunc("POST /api/forwards/{id}/enabled", s.setForwardEnabled)
	mux.HandleFunc("POST /api/forwards/{id}/reset", s.resetForward)
	mux.HandleFunc("GET /api/board", s.board)
	mux.HandleFunc("GET /api/traffic", s.traffic)
	mux.HandleFunc("POST /api/probes", s.createProbe)
	mux.HandleFunc("DELETE /api/probes/{id}", s.deleteProbe)
	mux.HandleFunc("GET /install/relayd.sh", s.installScript)
	mux.HandleFunc("GET /install/relayd-linux-amd64", s.agentBin)
	mux.HandleFunc("GET /install/relayd-linux-amd64.sha256", s.agentSum)
	mux.HandleFunc("GET /install/relayd-linux-arm64", s.agentMissing)
	mux.HandleFunc("GET /agent/v1", s.agentWS)
	mux.HandleFunc("GET /fonts/", s.fonts)
	mux.HandleFunc("GET /tz", s.probePage)
	mux.HandleFunc("GET /traffic", s.page)
	mux.HandleFunc("GET /", s.page)
	s.root = mux
	return s
}

func (s *Server) Handler() http.Handler { return s.root }

func (s *Server) Hub() *Hub { return s.hub }

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) meta(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"default_password": s.store.DefaultPassword(),
		"site_name":        s.store.SiteName(),
	})
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "请求无效")
		return
	}
	sid, err := s.store.Login(strings.TrimSpace(in.Username), in.Password)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, err.Error())
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: "panel", Value: sid, Path: "/", HttpOnly: true,
		SameSite: http.SameSiteLaxMode, MaxAge: 7 * 24 * 3600,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie("panel"); err == nil {
		s.store.Logout(c.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: "panel", Value: "", Path: "/", MaxAge: -1, HttpOnly: true})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) me(w http.ResponseWriter, r *http.Request) {
	c, err := r.Cookie("panel")
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "未登录")
		return
	}
	id, username, role, ok := s.store.Who(c.Value)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "未登录")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "username": username, "role": role})
}

func (s *Server) getSettings(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.user(r); !ok {
		writeErr(w, http.StatusUnauthorized, "未登录")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"site_name": s.store.SiteName()})
}

func (s *Server) putSettings(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.admin(w, r); !ok {
		return
	}
	var in struct {
		SiteName string `json:"site_name"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "请求无效")
		return
	}
	if err := s.store.SetSiteName(in.SiteName); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"site_name": s.store.SiteName()})
}

func (s *Server) password(w http.ResponseWriter, r *http.Request) {
	id, ok := s.user(r)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "未登录")
		return
	}
	var in struct {
		Old string `json:"old"`
		New string `json:"new"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "请求无效")
		return
	}
	if err := s.store.ChangePassword(id, in.Old, in.New); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) listUsers(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.admin(w, r); !ok {
		return
	}
	users, err := s.store.ListUsers()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": users})
}

func (s *Server) createUser(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.admin(w, r); !ok {
		return
	}
	var in struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Role     string `json:"role"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "请求无效")
		return
	}
	id, err := s.store.CreateUser(in.Username, in.Password, in.Role)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	users, err := s.store.ListUsers()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "users": users})
}

func (s *Server) updateUser(w http.ResponseWriter, r *http.Request) {
	actor, ok := s.admin(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "账号不存在")
		return
	}
	var in struct {
		Role     *string `json:"role"`
		Disabled *bool   `json:"disabled"`
		Password string  `json:"password"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "请求无效")
		return
	}
	if err := s.store.UpdateUser(actor, id, in.Role, in.Disabled, in.Password); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	users, err := s.store.ListUsers()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": users})
}

func (s *Server) deleteUser(w http.ResponseWriter, r *http.Request) {
	actor, ok := s.admin(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "账号不存在")
		return
	}
	if err := s.store.DeleteUser(actor, id); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	users, err := s.store.ListUsers()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": users})
}

func (s *Server) admin(w http.ResponseWriter, r *http.Request) (int64, bool) {
	c, err := r.Cookie("panel")
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "未登录")
		return 0, false
	}
	id, _, role, ok := s.store.Who(c.Value)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "未登录")
		return 0, false
	}
	if role != "admin" {
		writeErr(w, http.StatusForbidden, "需要管理员")
		return 0, false
	}
	return id, true
}

func (s *Server) listNodes(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.user(r); !ok {
		writeErr(w, http.StatusUnauthorized, "未登录")
		return
	}
	nodes, err := s.store.ListNodes()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if nodes == nil {
		nodes = []Node{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"nodes": nodes})
}

func (s *Server) createNode(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.user(r); !ok {
		writeErr(w, http.StatusUnauthorized, "未登录")
		return
	}
	var in struct {
		Name string `json:"name"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "请求无效")
		return
	}
	id, _, err := s.store.CreateNode(in.Name)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	d, err := s.store.GetDetail(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, d)
}

func (s *Server) renameNode(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.user(r); !ok {
		writeErr(w, http.StatusUnauthorized, "未登录")
		return
	}
	var in struct {
		Name string `json:"name"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "请求无效")
		return
	}
	if err := s.store.RenameNode(r.PathValue("id"), in.Name); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	d, err := s.store.GetDetail(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, d)
}

func (s *Server) getNode(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.user(r); !ok {
		writeErr(w, http.StatusUnauthorized, "未登录")
		return
	}
	d, err := s.store.GetDetail(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, d)
}

func (s *Server) deleteNode(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.user(r); !ok {
		writeErr(w, http.StatusUnauthorized, "未登录")
		return
	}
	id := r.PathValue("id")
	s.hub.Disconnect(id)
	if err := s.store.DeleteNode(id); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) rotateToken(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.user(r); !ok {
		writeErr(w, http.StatusUnauthorized, "未登录")
		return
	}
	id := r.PathValue("id")
	if _, err := s.store.RotateToken(id); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.hub.Disconnect(id)
	d, err := s.store.GetDetail(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, d)
}

func (s *Server) addListener(w http.ResponseWriter, r *http.Request) {
	s.withSnap(w, r, func(id string) (*config.Snapshot, error) {
		var in ListenerIn
		if err := readJSON(r, &in); err != nil {
			return nil, err
		}
		return s.store.AddListener(id, in)
	})
}

func (s *Server) deleteListener(w http.ResponseWriter, r *http.Request) {
	s.withSnap(w, r, func(id string) (*config.Snapshot, error) {
		return s.store.DeleteListener(id, r.PathValue("lid"))
	})
}

func (s *Server) addRoute(w http.ResponseWriter, r *http.Request) {
	s.withSnap(w, r, func(id string) (*config.Snapshot, error) {
		var in RouteIn
		if err := readJSON(r, &in); err != nil {
			return nil, err
		}
		return s.store.AddRoute(id, r.PathValue("lid"), in)
	})
}

func (s *Server) updateRoute(w http.ResponseWriter, r *http.Request) {
	s.withSnap(w, r, func(id string) (*config.Snapshot, error) {
		var in RouteIn
		if err := readJSON(r, &in); err != nil {
			return nil, err
		}
		return s.store.UpdateRoute(id, r.PathValue("rid"), in)
	})
}

func (s *Server) deleteRoute(w http.ResponseWriter, r *http.Request) {
	s.withSnap(w, r, func(id string) (*config.Snapshot, error) {
		return s.store.DeleteRoute(id, r.PathValue("rid"))
	})
}

func (s *Server) resetQuota(w http.ResponseWriter, r *http.Request) {
	s.withSnap(w, r, func(id string) (*config.Snapshot, error) {
		return s.store.ResetQuota(id, r.PathValue("rid"))
	})
}

func (s *Server) withSnap(w http.ResponseWriter, r *http.Request, fn func(string) (*config.Snapshot, error)) {
	if _, ok := s.user(r); !ok {
		writeErr(w, http.StatusUnauthorized, "未登录")
		return
	}
	id := r.PathValue("id")
	snap, err := fn(id)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.hub.PushSnapshot(id, snap)
	d, err := s.store.GetDetail(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, d)
}

func (s *Server) listRules(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.user(r); !ok {
		writeErr(w, http.StatusUnauthorized, "未登录")
		return
	}
	board, err := s.store.RulesBoard()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, board)
}

func (s *Server) finishRules(w http.ResponseWriter, pushes []SnapPush, err error) {
	for _, p := range pushes {
		if p.Snap != nil {
			s.hub.PushSnapshot(p.NodeID, p.Snap)
		}
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	board, err := s.store.RulesBoard()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, board)
}

func (s *Server) createGroup(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.user(r); !ok {
		writeErr(w, http.StatusUnauthorized, "未登录")
		return
	}
	var in struct {
		Name string `json:"name"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "请求无效")
		return
	}
	if _, err := s.store.CreateGroup(in.Name); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.finishRules(w, nil, nil)
}

func (s *Server) renameGroup(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.user(r); !ok {
		writeErr(w, http.StatusUnauthorized, "未登录")
		return
	}
	var in struct {
		Name string `json:"name"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "请求无效")
		return
	}
	if err := s.store.RenameGroup(r.PathValue("id"), in.Name); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.finishRules(w, nil, nil)
}

func (s *Server) deleteGroup(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.user(r); !ok {
		writeErr(w, http.StatusUnauthorized, "未登录")
		return
	}
	pushes, err := s.store.DeleteGroup(r.PathValue("id"))
	s.finishRules(w, pushes, err)
}

func (s *Server) addMember(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.user(r); !ok {
		writeErr(w, http.StatusUnauthorized, "未登录")
		return
	}
	var in struct {
		NodeID string `json:"node_id"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "请求无效")
		return
	}
	pushes, err := s.store.AddMember(r.PathValue("id"), in.NodeID)
	s.finishRules(w, pushes, err)
}

func (s *Server) removeMember(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.user(r); !ok {
		writeErr(w, http.StatusUnauthorized, "未登录")
		return
	}
	pushes, err := s.store.RemoveMember(r.PathValue("id"), r.PathValue("nid"))
	s.finishRules(w, pushes, err)
}

func (s *Server) createForward(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.user(r); !ok {
		writeErr(w, http.StatusUnauthorized, "未登录")
		return
	}
	var in ForwardIn
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "请求无效")
		return
	}
	_, pushes, err := s.store.CreateForward(in)
	s.finishRules(w, pushes, err)
}

func (s *Server) batchForwards(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.user(r); !ok {
		writeErr(w, http.StatusUnauthorized, "未登录")
		return
	}
	var in struct {
		IDs    []string `json:"ids"`
		Action string   `json:"action"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "请求无效")
		return
	}
	pushes, err := s.store.BatchForwards(in.IDs, in.Action)
	s.finishRules(w, pushes, err)
}

func (s *Server) importForwards(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.user(r); !ok {
		writeErr(w, http.StatusUnauthorized, "未登录")
		return
	}
	var in struct {
		GroupID string `json:"group_id"`
		Text    string `json:"text"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "请求无效")
		return
	}
	res, pushes, err := s.store.ImportForwards(in.GroupID, in.Text)
	for _, p := range pushes {
		if p.Snap != nil {
			s.hub.PushSnapshot(p.NodeID, p.Snap)
		}
	}
	board, berr := s.store.RulesBoard()
	if berr != nil {
		writeErr(w, http.StatusInternalServerError, berr.Error())
		return
	}
	if err != nil && len(res.Errors) == 0 {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"forwards": board.Forwards, "groups": board.Groups, "nodes": board.Nodes, "import": res,
	})
}

func (s *Server) updateForward(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.user(r); !ok {
		writeErr(w, http.StatusUnauthorized, "未登录")
		return
	}
	var in ForwardIn
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "请求无效")
		return
	}
	pushes, err := s.store.UpdateForward(r.PathValue("id"), in)
	s.finishRules(w, pushes, err)
}

func (s *Server) deleteForward(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.user(r); !ok {
		writeErr(w, http.StatusUnauthorized, "未登录")
		return
	}
	pushes, err := s.store.DeleteForward(r.PathValue("id"))
	s.finishRules(w, pushes, err)
}

func (s *Server) setForwardEnabled(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.user(r); !ok {
		writeErr(w, http.StatusUnauthorized, "未登录")
		return
	}
	var in struct {
		Enabled bool `json:"enabled"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "请求无效")
		return
	}
	pushes, err := s.store.SetForwardEnabled(r.PathValue("id"), in.Enabled)
	s.finishRules(w, pushes, err)
}

func (s *Server) resetForward(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.user(r); !ok {
		writeErr(w, http.StatusUnauthorized, "未登录")
		return
	}
	pushes, err := s.store.ResetForward(r.PathValue("id"))
	s.finishRules(w, pushes, err)
}

func (s *Server) agentWS(w http.ResponseWriter, r *http.Request) {
	c, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		return
	}
	s.hub.Serve(r.Context(), c)
}

func (s *Server) installScript(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	_, _ = io.WriteString(w, installSH)
}

func (s *Server) agentBin(w http.ResponseWriter, r *http.Request) {
	if s.agentPath == "" {
		http.Error(w, "binary not published\n", http.StatusNotFound)
		return
	}
	if _, err := os.Stat(s.agentPath); err != nil {
		http.Error(w, "binary not published\n", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	http.ServeFile(w, r, s.agentPath)
}

func (s *Server) agentSum(w http.ResponseWriter, r *http.Request) {
	if s.agentPath == "" {
		http.NotFound(w, r)
		return
	}
	f, err := os.Open(s.agentPath)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		http.Error(w, "hash failed\n", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.WriteString(w, hex.EncodeToString(h.Sum(nil))+"\n")
}

func (s *Server) agentMissing(w http.ResponseWriter, r *http.Request) {
	http.Error(w, "this panel build only publishes linux/amd64\n", http.StatusNotFound)
}

func (s *Server) traffic(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.user(r); !ok {
		writeErr(w, http.StatusUnauthorized, "未登录")
		return
	}
	view, err := s.store.Traffic(r.URL.Query().Get("from"), r.URL.Query().Get("to"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, view)
}

func (s *Server) probePage(w http.ResponseWriter, r *http.Request) {
	b, err := webFS.ReadFile("web/tz.html")
	if err != nil {
		http.Error(w, "missing page", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(b)
}

func (s *Server) board(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.user(r); !ok {
		writeErr(w, http.StatusUnauthorized, "未登录")
		return
	}
	groups, err := s.store.Board()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取失败")
		return
	}
	if groups == nil {
		groups = []BoardGroup{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"groups": groups})
}

func (s *Server) createProbe(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.user(r); !ok {
		writeErr(w, http.StatusUnauthorized, "未登录")
		return
	}
	var in struct {
		Name   string `json:"name"`
		Region string `json:"region"`
		Group  string `json:"group"`
		URL    string `json:"url"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "请求无效")
		return
	}
	id, err := s.store.AddProbe(in.Name, in.Region, in.Group, in.URL)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.store.PullProbe(r.Context(), nil, id, strings.TrimSpace(in.URL))
	groups, err := s.store.Board()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "groups": groups})
}

func (s *Server) deleteProbe(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.user(r); !ok {
		writeErr(w, http.StatusUnauthorized, "未登录")
		return
	}
	if err := s.store.DeleteProbe(r.PathValue("id")); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	groups, err := s.store.Board()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"groups": groups})
}

func (s *Server) page(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" && r.URL.Path != "/traffic" {
		http.NotFound(w, r)
		return
	}
	b, err := webFS.ReadFile("web/index.html")
	if err != nil {
		http.Error(w, "missing page", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(b)
}

func (s *Server) fonts(w http.ResponseWriter, r *http.Request) {
	sub, err := fs.Sub(webFS, "web/fonts")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=86400")
	http.StripPrefix("/fonts/", http.FileServer(http.FS(sub))).ServeHTTP(w, r)
}

func (s *Server) user(r *http.Request) (int64, bool) {
	c, err := r.Cookie("panel")
	if err != nil {
		return 0, false
	}
	return s.store.UserID(c.Value)
}

func readJSON(r *http.Request, dest any) error {
	defer r.Body.Close()
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	if err := dec.Decode(dest); err != nil {
		return err
	}
	return nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

const installSH = `#!/bin/sh
# Install relayd as a systemd service. The token is exchanged once for a node secret
# that stays in /var/lib/relayd/node.json, not in the process argv.
set -eu
TOKEN=""
PANEL=""
BUFFER=""
while [ $# -gt 0 ]; do
  case "$1" in
    --token=*) TOKEN=${1#--token=} ;;
    --panel=*) PANEL=${1#--panel=} ;;
    --buffer-size=*) BUFFER=${1#--buffer-size=} ;;
    --buffer-size)
      shift
      BUFFER=${1-}
      ;;
    *) echo "unknown argument: $1" >&2; exit 1 ;;
  esac
  shift
done
if [ -z "$TOKEN" ] || [ -z "$PANEL" ]; then
  echo "usage: relayd.sh --token=... --panel=https://panel.example [--buffer-size=256]" >&2
  exit 1
fi
if [ -f /var/lib/relayd/node.json ] || [ -f /etc/systemd/system/relayd.service ]; then
  if [ ! -r /dev/tty ]; then
    echo "已存在旧的被控。请在终端里重新运行，以便确认是否删除。" >&2
    exit 1
  fi
  printf '检测到已安装的被控。输入 y 删除后安装，输入 n 退出: ' >/dev/tty
  ans=""
  IFS= read -r ans </dev/tty || ans=""
  case "$ans" in
    y|Y)
      systemctl stop relayd >/dev/null 2>&1 || true
      systemctl disable relayd >/dev/null 2>&1 || true
      rm -rf /var/lib/relayd
      rm -f /etc/relayd/relayd.env
      echo "已删除旧的被控" >/dev/tty
      ;;
    *)
      echo "已退出，未改动旧的被控" >/dev/tty
      exit 0
      ;;
  esac
fi
DEF=256
case "$BUFFER" in
  ''|*[!0-9]*) ;;
  *)
    if [ "$BUFFER" -gt 0 ]; then DEF=$BUFFER; fi
    ;;
esac
if [ -r /dev/tty ]; then
  while true; do
    printf '请输入网络管道大小 (单位KB，直接回车默认 %s): ' "$DEF" >/dev/tty
    ans=""
    IFS= read -r ans </dev/tty || ans=""
    if [ -z "$ans" ]; then
      PIPE_KB=$DEF
      break
    fi
    case "$ans" in
      *[!0-9]*)
        echo "不是有效数字，请重新输入" >/dev/tty
        continue
        ;;
    esac
    if [ "$ans" -le 0 ]; then
      echo "必须大于 0，请重新输入" >/dev/tty
      continue
    fi
    if [ "$ans" -gt 4096 ]; then
      echo "最大 4096KB，请重新输入" >/dev/tty
      continue
    fi
    PIPE_KB=$ans
    break
  done
else
  PIPE_KB=$DEF
  if [ "$PIPE_KB" -gt 4096 ]; then PIPE_KB=4096; fi
fi
PANEL=${PANEL%/}
ARCH=$(uname -m)
case "$ARCH" in
  x86_64|amd64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) echo "unsupported arch: $ARCH" >&2; exit 1 ;;
esac
OS=$(uname -s | tr '[:upper:]' '[:lower:]')
TMP=$(mktemp)
trap 'rm -f "$TMP"' EXIT
curl -fsSL "$PANEL/install/relayd-$OS-$ARCH" -o "$TMP"
if curl -fsSL "$PANEL/install/relayd-$OS-$ARCH.sha256" -o "$TMP.sha"; then
  WANT=$(tr -d ' \n\r' < "$TMP.sha")
  GOT=$(sha256sum "$TMP" | awk '{print $1}')
  if [ "$WANT" != "$GOT" ]; then
    echo "checksum mismatch" >&2
    exit 1
  fi
fi
install -m 0755 "$TMP" /usr/local/bin/relayd
mkdir -p /etc/relayd /var/lib/relayd
umask 077
cat > /etc/relayd/relayd.env <<EOF
RELAYD_PANEL=$PANEL
RELAYD_TOKEN=$TOKEN
RELAYD_BUFFER_KB=$PIPE_KB
EOF
chmod 600 /etc/relayd/relayd.env
cat > /etc/systemd/system/relayd.service <<UNIT
[Unit]
Description=relayd forwarder
After=network-online.target
Wants=network-online.target

[Service]
EnvironmentFile=/etc/relayd/relayd.env
ExecStart=/usr/local/bin/relayd --buffer-size=${PIPE_KB}
Restart=always
RestartSec=2
LimitNOFILE=1048576
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now relayd
echo "relayd installed and started, pipe ${PIPE_KB}KB"
`
