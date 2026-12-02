package panel

import (
	"fmt"
	"strings"
)

const defaultSiteName = "Miao面板"

func (s *Store) SiteName() string {
	var name string
	err := s.db.QueryRow(`SELECT value FROM settings WHERE key='site_name'`).Scan(&name)
	name = strings.TrimSpace(name)
	if err != nil || name == "" {
		return defaultSiteName
	}
	return name
}

func (s *Store) SetSiteName(name string) error {
	name = strings.TrimSpace(name)
	n := len([]rune(name))
	if n < 1 || n > 32 {
		return fmt.Errorf("站点名称需要 1 到 32 个字")
	}
	for _, r := range name {
		if r < 0x20 {
			return fmt.Errorf("站点名称不能换行")
		}
	}
	_, err := s.db.Exec(`INSERT INTO settings(key, value) VALUES('site_name', ?)
		ON CONFLICT(key) DO UPDATE SET value=excluded.value`, name)
	return err
}
