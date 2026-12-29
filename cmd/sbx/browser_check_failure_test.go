package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/leevir7777/Lee-sandbox/internal/sbx"
)

// Both forms must return an error to main and emit exactly one safe JSON
// report, even when sandbox lookup fails before any browser can be started.
func TestBrowserCheckFailure46CLI(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(root)
	db := filepath.Join(root, "isolated.db")
	for key, value := range map[string]string{
		"LEE_SANDBOX_LOCAL":     filepath.Join(root, "local"),
		"LEE_SANDBOX_ROAMING":   filepath.Join(root, "roaming"),
		"LEE_SANDBOX_HOST_SSH":  filepath.Join(root, "ssh"),
		"LEE_SANDBOX_STATE_DB":  db,
		"LEE_SANDBOX_DB_PATH":   "",
		"LEE_SANDBOX_CANDIDATE": "",
	} {
		t.Setenv(key, value)
	}
	st, err := sbx.OpenStore(db)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	for _, flag := range []string{"--check", "--check-all"} {
		t.Run(flag, func(t *testing.T) {
			const private = "fixture-private-name-46"
			output, err := os.CreateTemp(root, "output")
			if err != nil {
				t.Fatal(err)
			}
			defer output.Close()
			old := os.Stdout
			defer func() { os.Stdout = old }()
			os.Stdout = output
			checkErr := run([]string{"browser", private, flag})
			os.Stdout = old
			if checkErr == nil {
				t.Fatal("empty check returned success")
			}
			if err := output.Close(); err != nil {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(output.Name())
			if err != nil {
				t.Fatal(err)
			}
			var result sbx.BrowserCheck
			if json.Unmarshal(raw, &result) != nil || result.OK || result.State != "incomplete" || result.Phase == "" || result.ErrorClass == "" || result.Error != checkErr.Error() || result.Pages == nil || len(result.Pages) != 0 {
				t.Fatal("missing CLI failure details")
			}
			if strings.Contains(string(raw), private) || strings.Contains(checkErr.Error(), private) || strings.Contains(string(raw), "isolated.db") {
				t.Fatal("unsafe text in CLI result")
			}
		})
	}
}
