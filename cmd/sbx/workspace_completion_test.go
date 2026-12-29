package main

import (
	"io"
	"os"
	"strings"
	"testing"
)

// Capture only the generated text. No shell is started and the completion
// script is never installed into the caller's profile.
func renderedCompletion(t *testing.T, shell string) string {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "completion-*")
	if err != nil {
		t.Fatal(err)
	}
	original := os.Stdout
	defer func() {
		os.Stdout = original
		f.Close()
	}()
	os.Stdout = f
	err = printCompletion([]string{shell})
	os.Stdout = original
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(f)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestWorkspaceDynamicCompletionScripts(t *testing.T) {
	tests := []struct {
		shell string
		want  []string
	}{
		{"powershell", []string{
			"Register-ArgumentCompleter -Native", "& $leeCli __complete @query", "$query = @($kind, $prefix)",
			"$query = @('dirs', $prefix)", "$query += $target", "$head = $opt + '='",
			"$query = @('local-dirs', $prefix)", "ProviderContainer",
			"StandardOutputEncoding = [Text.UTF8Encoding]::new($false,$true)", "UseShellExecute = $false",
			"$startInfo.Arguments = '__complete '", "finally { $child.Dispose() }", "return $noMatch",
			"$next.Extent.StartOffset", "StringConstantExpressionAst", "--backup-root", "--check",
			"if ($InstallProfile -or $UninstallProfile)", "--profile $PROFILE.CurrentUserAllHosts",
			"$item.Replace(\"'\",\"''\")", "$quoted = $head", "ParameterValue",
		}},
		{"bash", []string{
			"complete -F _lee_sandbox_complete", "COMP_WORDS[COMP_CWORD-2]",
			"--env=*|--environment=*|-e=*|--id=*", "while IFS= read -r item",
			"printf -v escaped '%q'", `COMPREPLY+=("$head$escaped")`,
			`query+=("$target")`, `"$runner" "${query[@]}"`,
		}},
		{"zsh", []string{
			"compdef _lee_sandbox_complete", "words[CURRENT-1]", `compset -P "$opt="`,
			"while IFS= read -r item", `compadd -- "${items[@]}"`,
			`query+=("${(Q)target}")`, `"$runner" "${query[@]}"`,
		}},
	}
	for _, tc := range tests {
		t.Run(tc.shell, func(t *testing.T) {
			script := renderedCompletion(t, tc.shell)
			for _, want := range append(tc.want, "claude-sandbox", "__complete", "targets", "ids", "dirs",
				"--env", "--environment", "-e", "--id", "-C", "--workdir", "--cwd", "--no-start", "--help") {
				if !strings.Contains(script, want) {
					t.Errorf("completion is missing %q", want)
				}
			}
			for _, forbidden := range []string{"@WORDS@", "@CLI@", "Invoke-Expression", "eval ", "compadd -Q", "Set-Content", "Add-Content", ".bashrc", ".zshrc", "function TabExpansion2", "Set-ExecutionPolicy", "[Console]::OutputEncoding =", "WindowStyle", "CreateNoWindow", "return $null"} {
				if strings.Contains(script, forbidden) {
					t.Errorf("unexpected completion text %q", forbidden)
				}
			}
		})
	}
}

func TestWorkspaceCompletionUsage(t *testing.T) {
	for _, args := range [][]string{nil, {"fish"}, {"bash", "--install"}} {
		if err := printCompletion(args); err == nil {
			t.Errorf("accepted unsupported completion request %q", args)
		}
	}
}
