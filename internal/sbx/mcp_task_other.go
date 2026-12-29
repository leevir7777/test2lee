//go:build !windows && !darwin

package sbx

import (
	"context"
	"encoding/json"
	"errors"
)

type mcpTaskSession struct{}

func mcpTaskTools() []map[string]any { return nil }
func (*mcpTaskSession) close()       {}
func (*mcpTaskSession) call(context.Context, []DirMount, string, json.RawMessage) (string, error) {
	return "", errors.New("项目任务只支持 Windows")
}
