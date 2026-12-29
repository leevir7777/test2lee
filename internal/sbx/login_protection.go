package sbx

import (
	"errors"
	"fmt"
	"strings"
)

const loginProtectionKey = "windows_login_protection_v1"
const loginPrefix = "lee-dpapi:v1:"

// Windows protection is opt-in for existing profiles. Keeping it versioned
// permits an explicit, reversible migration before downgrading the binary.
func changeLoginField(id, user string, value *string, protect bool) error {
	if *value == "" {
		return nil
	}
	if strings.HasPrefix(*value, loginPrefix) != protect {
		result, e := transformLogin(id+"|"+user, *value, protect)
		if e != nil {
			return fmt.Errorf("无法读取或保护 %s 登录密码，请使用原 Windows 账户或还原备份", user)
		}
		*value = result
	}
	return nil
}
func transformLogins(sb *Sandbox, protect bool) error {
	if e := changeLoginField(sb.ID, "workspace", &sb.WorkspacePassword, protect); e != nil {
		return e
	}
	return changeLoginField(sb.ID, "root", &sb.RootPassword, protect)
}
func (s *Store) saveLoginCopy(sb *Sandbox) (*Sandbox, error) {
	v, e := s.Setting(loginProtectionKey)
	if e != nil {
		return nil, e
	}
	if v != "1" {
		return sb, nil
	}
	safe := *sb
	if e = transformLogins(&safe, true); e != nil {
		return nil, e
	}
	return &safe, nil
}
func (s *Store) LoginProtection() (bool, error) {
	v, e := s.Setting(loginProtectionKey)
	return v == "1", e
}
func (s *Store) SetLoginProtection(enabled bool) error {
	if !loginProtectionSupported {
		return errors.New("仅支持 Windows 用户级保护")
	}
	if err := s.beginStateWrite(); err != nil {
		return err
	}
	defer s.endStateWrite()
	tx, e := s.db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	flag := "0"
	if enabled {
		flag = "1"
	}
	if _, e = tx.Exec("INSERT INTO settings(key,value,updated_at) VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at", loginProtectionKey, flag, now()); e != nil {
		return e
	}
	// A concurrently running older build must never save plaintext into a protected database.
	for _, act := range []string{"INSERT", "UPDATE OF workspace_password,root_password"} {
		name := "lee_protect_login_" + strings.ToLower(strings.Fields(act)[0])
		if _, e = tx.Exec("DROP TRIGGER IF EXISTS " + name); e != nil {
			return e
		}
		if enabled {
			guard := "CREATE TRIGGER " + name + " BEFORE " + act + " ON sandboxes WHEN (new.workspace_password <> '' AND substr(new.workspace_password,1,13) <> 'lee-dpapi:v1:') OR (new.root_password <> '' AND substr(new.root_password,1,13) <> 'lee-dpapi:v1:') BEGIN SELECT RAISE(ABORT,'SSH login protection required'); END"
			if _, e = tx.Exec(guard); e != nil {
				return e
			}
		}
	}
	rows, e := tx.Query("SELECT id,workspace_password,root_password FROM sandboxes")
	if e != nil {
		return e
	}
	defer rows.Close()
	var items []Sandbox
	for rows.Next() {
		var sb Sandbox
		if e = rows.Scan(&sb.ID, &sb.WorkspacePassword, &sb.RootPassword); e != nil {
			return e
		}
		if e = transformLogins(&sb, enabled); e != nil {
			return e
		}
		if enabled {
			check := sb
			if e = transformLogins(&check, false); e != nil {
				return e
			}
		}
		items = append(items, sb)
	}
	if e = rows.Err(); e != nil {
		return e
	}
	if e = rows.Close(); e != nil {
		return e
	}
	for _, sb := range items {
		if _, e = tx.Exec("UPDATE sandboxes SET workspace_password=?,root_password=? WHERE id=?", sb.WorkspacePassword, sb.RootPassword, sb.ID); e != nil {
			return e
		}
	}
	return tx.Commit()
}
