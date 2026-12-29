package main

import (
	"errors"
	"strings"
)

const claudeSandboxUsage = `Usage: claude-sandbox [--env <id|name> | --id <id>] [-C /workspace/path] [--no-start] [-- args...]
  -e, --environment                       aliases for --env
  --workdir, --cwd                        aliases for -C
  envs [--json]                           list environments
  status | doctor [--json]                check workspace health
  recover [--repair-active]               inspect or explicitly repair the database pointer
  rebuild <id|name>                       requires the Lee Sandbox desktop window
  completion powershell|bash|zsh          print shell completion
  help | --help                           show this help
Use --env <name> if the environment name matches a command.`

const claudeSandboxCommands = "envs status doctor recover rebuild completion help"
const claudeSandboxOptions = "--env -e --environment --id -C --workdir --cwd --no-start --help"

// Only the dedicated wrapper reserves these first words. In particular,
// "sandbox claude rebuild" and "claude-sandbox --env rebuild" still select
// an environment named rebuild. Never invoke the launcher for a failed query.
func claudeSandboxArgs(args []string) ([]string, error) {
	if len(args) > 0 {
		switch args[0] {
		case "help", "-h", "--help":
			return []string{"help"}, nil
		case "completion", "__complete":
			return args, nil
		case "envs", "status", "doctor":
			if len(args) == 1 || len(args) == 2 && args[1] == "--json" {
				return args, nil
			}
			return nil, errors.New(claudeSandboxUsage)
		case "recover":
			if len(args) == 1 || len(args) == 2 && args[1] == "--repair-active" {
				return args, nil
			}
			return nil, errors.New("usage: claude-sandbox recover [--repair-active]")
		case "rebuild":
			if len(args) != 2 || strings.TrimSpace(args[1]) == "" || strings.HasPrefix(strings.TrimSpace(args[1]), "-") {
				return nil, errors.New("usage: claude-sandbox rebuild <id|name>")
			}
			return args, nil
		}
	}
	return append([]string{"claude"}, args...), nil
}
