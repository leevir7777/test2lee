//go:build windows

package sbx

import (
	"errors"
	"fmt"

	"golang.org/x/sys/windows/registry"
)

// Use a typed, per-user value rather than spawning a console utility for
// every preferences view, or parsing localized command output.
func readStartupEntry() (string, error) {
	key, err := registry.OpenKey(registry.CURRENT_USER, autostartRunKey, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	defer key.Close()
	value, typ, err := key.GetStringValue(autostartValueName)
	if errors.Is(err, registry.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if typ != registry.SZ {
		return "", fmt.Errorf("开机启动项类型不匹配")
	}
	return value, nil
}

func writeStartupEntry(value string) error {
	if value == "" {
		key, err := registry.OpenKey(registry.CURRENT_USER, autostartRunKey, registry.SET_VALUE)
		if errors.Is(err, registry.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		defer key.Close()
		err = key.DeleteValue(autostartValueName)
		if errors.Is(err, registry.ErrNotExist) {
			return nil
		}
		return err
	}
	key, _, err := registry.CreateKey(registry.CURRENT_USER, autostartRunKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer key.Close()
	return key.SetStringValue(autostartValueName, value)
}
