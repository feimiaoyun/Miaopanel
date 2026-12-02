package panel

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"

	"golang.org/x/crypto/bcrypt"
)

func ensureUserColumns(db *sql.DB) error {
	rows, err := db.Query(`PRAGMA table_info(users)`)
	if err != nil {
		return err
	}
	have := map[string]bool{}
	for rows.Next() {
		var cid, notnull, pk int
		var name, typ string
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &typ, &notnull, &dflt, &pk); err != nil {
			rows.Close()
			return err
		}
		have[name] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if !have["role"] {
		if _, err := db.Exec(`ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'admin'`); err != nil {
			return err
		}
	}
	if !have["disabled"] {
		if _, err := db.Exec(`ALTER TABLE users ADD COLUMN disabled INTEGER NOT NULL DEFAULT 0`); err != nil {
			return err
		}
	}
	if !have["created_at"] {
		if _, err := db.Exec(`ALTER TABLE users ADD COLUMN created_at INTEGER NOT NULL DEFAULT 0`); err != nil {
			return err
		}
	}
	return nil
}

// PanelUser is one login, without the password.
type PanelUser struct {
	ID        int64  `json:"id"`
	Username  string `json:"username"`
	Role      string `json:"role"`
	Disabled  bool   `json:"disabled"`
	CreatedAt int64  `json:"created_at"`
}

// ListUsers returns every account. Caller must already be an admin.
func (s *Store) ListUsers() ([]PanelUser, error) {
	rows, err := s.db.Query(`SELECT id, username, IFNULL(role,'admin'), disabled, created_at FROM users ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PanelUser{}
	for rows.Next() {
		var u PanelUser
		var disabled int
		if err := rows.Scan(&u.ID, &u.Username, &u.Role, &disabled, &u.CreatedAt); err != nil {
			return nil, err
		}
		u.Disabled = disabled != 0
		if u.Role != "admin" {
			u.Role = "staff"
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// CreateUser adds an admin or a staff account.
func (s *Store) CreateUser(username, password, role string) (int64, error) {
	username, err := cleanUsername(username)
	if err != nil {
		return 0, err
	}
	if err := cleanPassword(password); err != nil {
		return 0, err
	}
	role, err = cleanRole(role)
	if err != nil {
		return 0, err
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return 0, err
	}
	res, err := s.db.Exec(`INSERT INTO users(username, password_hash, role, created_at) VALUES(?,?,?,?)`,
		username, string(hash), role, time.Now().Unix())
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return 0, fmt.Errorf("账号已存在")
		}
		return 0, err
	}
	id, _ := res.LastInsertId()
	return id, nil
}

// UpdateUser changes role, disabled, or password. actorID cannot lock itself out of the last admin seat.
func (s *Store) UpdateUser(actorID, id int64, role *string, disabled *bool, password string) error {
	var curRole string
	var curDisabled int
	err := s.db.QueryRow(`SELECT IFNULL(role,'admin'), disabled FROM users WHERE id=?`, id).Scan(&curRole, &curDisabled)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("账号不存在")
	}
	if err != nil {
		return err
	}
	nextRole := curRole
	if role != nil {
		nextRole, err = cleanRole(*role)
		if err != nil {
			return err
		}
	}
	nextDisabled := curDisabled
	if disabled != nil {
		if *disabled {
			nextDisabled = 1
		} else {
			nextDisabled = 0
		}
	}
	if err := s.keepAnAdmin(actorID, id, curRole, nextRole, curDisabled == 0, nextDisabled == 0); err != nil {
		return err
	}
	if password != "" {
		if err := cleanPassword(password); err != nil {
			return err
		}
		hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
		if err != nil {
			return err
		}
		if _, err := s.db.Exec(`UPDATE users SET password_hash=? WHERE id=?`, string(hash), id); err != nil {
			return err
		}
		_, _ = s.db.Exec(`DELETE FROM sessions WHERE user_id=?`, id)
	}
	if _, err := s.db.Exec(`UPDATE users SET role=?, disabled=? WHERE id=?`, nextRole, nextDisabled, id); err != nil {
		return err
	}
	if nextDisabled == 1 || nextRole != curRole {
		_, _ = s.db.Exec(`DELETE FROM sessions WHERE user_id=?`, id)
	}
	return nil
}

// DeleteUser removes an account. The current admin cannot delete itself, and the last admin must stay.
func (s *Store) DeleteUser(actorID, id int64) error {
	if actorID == id {
		return fmt.Errorf("不能删除当前登录的账号")
	}
	var role string
	var disabled int
	err := s.db.QueryRow(`SELECT IFNULL(role,'admin'), disabled FROM users WHERE id=?`, id).Scan(&role, &disabled)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("账号不存在")
	}
	if err != nil {
		return err
	}
	if role == "admin" && disabled == 0 {
		n, err := s.enabledAdmins()
		if err != nil {
			return err
		}
		if n <= 1 {
			return fmt.Errorf("至少留一个管理员")
		}
	}
	if _, err := s.db.Exec(`DELETE FROM sessions WHERE user_id=?`, id); err != nil {
		return err
	}
	_, err = s.db.Exec(`DELETE FROM users WHERE id=?`, id)
	return err
}

func (s *Store) keepAnAdmin(actorID, id int64, curRole, nextRole string, wasEnabled, willEnable bool) error {
	if curRole != "admin" || !wasEnabled {
		return nil
	}
	if nextRole == "admin" && willEnable {
		return nil
	}
	n, err := s.enabledAdmins()
	if err != nil {
		return err
	}
	if n <= 1 {
		return fmt.Errorf("至少留一个管理员")
	}
	if actorID == id && !willEnable {
		return fmt.Errorf("不能停用当前登录的账号")
	}
	return nil
}

func (s *Store) enabledAdmins() (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM users WHERE role='admin' AND disabled=0`).Scan(&n)
	return n, err
}

func cleanUsername(name string) (string, error) {
	name = strings.TrimSpace(name)
	if len([]rune(name)) < 2 || len([]rune(name)) > 32 {
		return "", fmt.Errorf("账号需要 2 到 32 个字符")
	}
	for _, r := range name {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '-' || r == '.' {
			continue
		}
		return "", fmt.Errorf("账号只能用字母、数字、点、下划线和短横线")
	}
	return name, nil
}

func cleanPassword(password string) error {
	if len(password) < 8 {
		return fmt.Errorf("口令至少 8 位")
	}
	if len(password) > 72 {
		return fmt.Errorf("口令太长")
	}
	return nil
}

func cleanRole(role string) (string, error) {
	switch strings.TrimSpace(role) {
	case "admin", "管理员":
		return "admin", nil
	case "staff", "操作员":
		return "staff", nil
	default:
		return "", fmt.Errorf("角色只能是管理员或操作员")
	}
}
