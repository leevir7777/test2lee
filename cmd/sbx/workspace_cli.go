package main

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/leevir7777/Lee-sandbox/internal/sbx"
)

type workspaceOptions struct {
	kind, target, cwd string
	arguments         []string
	noStart, idOnly   bool
}

func parseWorkspaceOptions(args []string) (workspaceOptions, error) {
	o := workspaceOptions{kind: "shell"}
	if len(args) > 0 && (args[0] == "shell" || args[0] == "claude") {
		o.kind = args[0]
		args = args[1:]
	}
	for len(args) > 0 {
		a := args[0]
		args = args[1:]
		if a == "--" {
			o.arguments = args
			break
		}
		if a == "--no-start" {
			o.noStart = true
			continue
		}
		key, v, set := strings.Cut(a, "=")
		switch key {
		case "--id", "--env", "--environment", "-e", "-C", "--workdir", "--cwd":
			if !set && len(args) > 0 {
				v = args[0]
				args = args[1:]
			}
			if strings.TrimSpace(v) == "" || strings.HasPrefix(v, "-") {
				return o, fmt.Errorf("missing value for %s", key)
			}
			o.idOnly = o.idOnly || key == "--id"
			if key == "-C" || key == "--cwd" || key == "--workdir" {
				if o.cwd != "" {
					return o, fmt.Errorf("duplicate workdir")
				}
				o.cwd = v
				continue
			}
		default:
			if strings.HasPrefix(a, "-") {
				return o, fmt.Errorf("unknown option %s", a)
			}
			v = a
		}
		if o.target != "" {
			return o, fmt.Errorf("only one environment may be selected")
		}
		o.target = v
	}
	if o.kind == "shell" && len(o.arguments) > 0 {
		return o, fmt.Errorf("extra arguments require claude --")
	}
	return o, nil
}

func runWorkspace(ctx context.Context, svc *sbx.Service, args []string) error {
	o, err := parseWorkspaceOptions(args)
	if err != nil {
		return err
	}
	if o.target == "" {
		boxes, err := svc.Store.ListSandboxes()
		if err != nil {
			return err
		}
		if len(boxes) != 1 {
			return fmt.Errorf("请用 --env 选择一个沙箱，运行 sandbox envs 查看列表")
		}
		o.target = boxes[0].ID
		o.noStart = true
	}
	if o.idOnly {
		if _, err := svc.Store.GetSandbox(o.target); err != nil {
			return err
		}
	}
	return svc.EnterWorkspace(ctx, o.target, o.cwd, false, o.kind == "claude", o.arguments, os.Stdin, os.Stdout, os.Stderr)
}
func listEnvironments(svc *sbx.Service, args []string) error {
	var boxes []*sbx.Sandbox
	var err error
	if args[0] == "__complete" {
		boxes, err = svc.CompletionSandboxes()
	} else {
		boxes, err = svc.Store.ListSandboxes()
	}
	if err != nil {
		return err
	}
	type entry struct {
		ID     string `json:"id"`
		Name   string `json:"name"`
		Status string `json:"status"`
	}
	entries := []entry{}
	for _, s := range boxes {
		entries = append(entries, entry{s.ID, s.Name, string(s.Status)})
	}
	if args[0] == "envs" {
		if len(args) == 2 && args[1] == "--json" {
			return printJSON(entries)
		}
		if len(args) != 1 {
			return fmt.Errorf("usage: sandbox envs [--json]")
		}
		for _, e := range entries {
			fmt.Printf("%s\t%s\t%s\n", e.ID, e.Name, e.Status)
		}
		return nil
	}
	if len(args) >= 2 && args[1] == "dirs" {
		idOnly := len(args) == 5 && args[4] == "--id"
		if len(args) > 4 && !idOnly {
			return fmt.Errorf("usage: sandbox __complete dirs [prefix] [id|name [--id]]")
		}
		prefix, target := "", ""
		if len(args) > 2 {
			prefix = args[2]
		}
		if len(args) > 3 {
			target = args[3]
		}
		var matches []string
		for _, b := range entries {
			if b.ID == target {
				matches = []string{b.ID}
				break
			}
			if !idOnly && (target == "" || strings.EqualFold(b.Name, target)) {
				matches = append(matches, b.ID)
			}
		}
		if len(matches) != 1 && (target != "" || idOnly) {
			return nil
		}
		var id string
		if len(matches) == 1 {
			id = matches[0]
		}
		for _, d := range completionDirectories(svc, id, prefix) {
			fmt.Println(d)
		}
		return nil
	}
	if len(args) < 2 || len(args) > 3 || (args[1] != "ids" && args[1] != "targets") {
		return fmt.Errorf("usage: sandbox __complete ids|targets [prefix]")
	}
	prefix := ""
	if len(args) == 3 {
		prefix = args[2]
	}
	// Match workspace selection: exact IDs take precedence over names and
	// names are case insensitive. Ambiguous names require one of their IDs.
	ids := make(map[string]bool, len(entries))
	names := make(map[string]int, len(entries))
	for _, e := range entries {
		ids[e.ID] = true
		names[strings.ToLower(e.Name)]++
	}
	valid := func(v string) bool {
		return strings.TrimSpace(v) != "" && !strings.HasPrefix(v, "-") && !strings.ContainsAny(v, "\x00\r\n\t")
	}
	folded := strings.ToLower(prefix)
	for _, e := range entries {
		if valid(e.ID) && strings.HasPrefix(e.ID, prefix) {
			fmt.Println(e.ID)
		}
		name := strings.ToLower(e.Name)
		if args[1] == "targets" && valid(e.Name) && !ids[e.Name] && names[name] == 1 && strings.HasPrefix(name, folded) {
			fmt.Println(e.Name)
		}
	}
	return nil
}

const completionWords = "envs status doctor recover rebuild shell claude claude-desktop ssh browser list start stop restart traffic usage lines engine nodes kernel projects tasks sessions prefs backups completion help " + claudeSandboxOptions

func completionText(script, cli string) string {
	return strings.NewReplacer(
		"@WORDS@", completionWords,
		"@LINE_WORDS@", "add remove select mode restart-network",
		"@CLAUDE_WORDS@", claudeSandboxCommands+" "+claudeSandboxOptions,
		"@CLAUDE_OPTIONS@", claudeSandboxOptions,
		"@CLI@", cli,
	).Replace(script)
}

func printCompletion(args []string) error {
	if len(args) > 0 && args[0] == "powershell" {
		return powershellCompletion(args[1:])
	}
	if len(args) != 1 {
		return fmt.Errorf("usage: sandbox completion powershell|bash|zsh")
	}
	var script string
	switch args[0] {
	case "bash":
		script = `_lee_sandbox_complete() {
  local cur="${COMP_WORDS[COMP_CWORD]}" opt="${COMP_WORDS[COMP_CWORD-1]}"
  local head='' target='' selector='' kind='' item escaped i token runner=sandbox
  local -a query choices
  choices=(@WORDS@)
  COMPREPLY=()
  case "${COMP_WORDS[0]##*/}" in
    claude-sandbox|claude-sandbox.exe|claude-sandbox.cmd)
      choices=(@CLAUDE_WORDS@)
      if (( COMP_CWORD > 1 )); then
        case "${COMP_WORDS[1]}" in
          envs|status|doctor) choices=(--json) ;;
          recover) choices=(--repair-active) ;;
          completion) choices=(powershell bash zsh) ;;
          rebuild|help|-h|--help) choices=() ;;
          *) choices=(@CLAUDE_OPTIONS@) ;;
        esac
      fi ;;
    *)
      if (( COMP_CWORD >= 2 )) && [[ ${COMP_WORDS[1]} == lines ]]; then
        [[ $cur == -* ]] && return 0
        case "$COMP_CWORD" in
          2) choices=(@LINE_WORDS@) ;;
          3) case "$opt" in add|remove|select|mode|restart-network) opt=--env ;; *) return 0 ;; esac ;;
          *) return 0 ;;
        esac
      fi ;;
  esac
  # Bash normally tokenizes '=' separately, unless COMP_WORDBREAKS was customized.
  for ((i=1; i<COMP_CWORD; i++)); do
    token=${COMP_WORDS[i]}
    case "$token" in
      --) return 0 ;;
      --env|--environment|-e|--id)
        selector=$token
        if [[ ${COMP_WORDS[i+1]-} == = ]]; then
          target=${COMP_WORDS[i+2]-}
        else
          target=${COMP_WORDS[i+1]-}
        fi ;;
      --env=*|--environment=*|-e=*|--id=*) selector=${token%%=*}; target=${token#*=} ;;
      -*) ;;
      *) if [[ $i == 2 && ( ${COMP_WORDS[1]} == shell || ${COMP_WORDS[1]} == claude ) ]]; then target=$token; fi ;;
    esac
  done
  case "$cur" in
    --env=*|--environment=*|-e=*|--id=*|-C=*|--workdir=*|--cwd=*)
      opt=${cur%%=*}; head=$opt=; cur=${cur#*=} ;;
    =) cur='' ;;
    *) if [[ $opt == = && $COMP_CWORD -gt 1 ]]; then opt=${COMP_WORDS[COMP_CWORD-2]}; fi ;;
  esac
  case "$opt" in
    --id) kind=ids ;;
    -e|--env|--environment) kind=targets ;;
    -C|--workdir|--cwd) kind=dirs ;;
    *)
      for item in "${choices[@]}"; do
        if [[ $item == "$cur"* ]]; then COMPREPLY+=("$item"); fi
      done
      return 0 ;;
  esac
  case "$target" in
    \'*\') target=${target:1:${#target}-2} ;;
    \"*\") target=${target:1:${#target}-2} ;;
    *) target=${target//\\ / } ;;
  esac
  cur=${cur#\'}; cur=${cur#\"}; cur=${cur//\\ / }
  query=(__complete "$kind" "$cur")
  if [[ $kind == dirs && -n $target ]]; then query+=("$target"); fi
  if [[ $kind == dirs && -n $target && $selector == --id ]]; then query+=(--id); fi
  if ! command -v sandbox >/dev/null 2>&1; then runner=sandbox.exe; fi
  while IFS= read -r item; do
    item=${item%$'\r'}
    [[ -n $item && $item != *[[:cntrl:]]* ]] || continue
    printf -v escaped '%q' "$item"
    COMPREPLY+=("$head$escaped")
  done < <(MSYS2_ARG_CONV_EXCL='*' "$runner" "${query[@]}" 2>/dev/null)
  return 0
}
complete -F _lee_sandbox_complete sandbox sandbox.exe sandbox.cmd claude-sandbox claude-sandbox.exe claude-sandbox.cmd`
	case "zsh":
		script = `_lee_sandbox_complete() {
  emulate -L zsh
  local opt="${words[CURRENT-1]}" target='' selector='' kind item i token runner=sandbox
  local -a query items choices
  choices=(@WORDS@)
  case "${words[1]:t}" in
    claude-sandbox|claude-sandbox.exe|claude-sandbox.cmd)
      choices=(@CLAUDE_WORDS@)
      if (( CURRENT > 2 )); then
        case "${words[2]}" in
          envs|status|doctor) choices=(--json) ;;
          recover) choices=(--repair-active) ;;
          completion) choices=(powershell bash zsh) ;;
          rebuild|help|-h|--help) choices=() ;;
          *) choices=(@CLAUDE_OPTIONS@) ;;
        esac
      fi ;;
    *)
      if (( CURRENT >= 3 )) && [[ ${words[2]} == lines ]]; then
        [[ $PREFIX == -* ]] && return 0
        case "$CURRENT" in
          3) choices=(@LINE_WORDS@) ;;
          4) case "$opt" in add|remove|select|mode|restart-network) opt=--env ;; *) return 0 ;; esac ;;
          *) return 0 ;;
        esac
      fi ;;
  esac
  for ((i=2; i<CURRENT; i++)); do
    token=${words[i]}
    case "$token" in
      --) return 0 ;;
      --env|--environment|-e|--id) selector=$token; target=${words[i+1]} ;;
      --env=*|--environment=*|-e=*|--id=*) selector=${token%%=*}; target=${token#*=} ;;
      -*) ;;
      *) if [[ $i == 3 && ( $words[2] == shell || $words[2] == claude ) ]]; then target=$token; fi ;;
    esac
  done
  case "$PREFIX" in
    --env=*|--environment=*|-e=*|--id=*|-C=*|--cwd=*|--workdir=*)
      opt=${PREFIX%%=*}; compset -P "$opt=" ;;
  esac
  case "$opt" in
    --id) kind=ids ;;
    --env|--environment|-e) kind=targets ;;
    -C|--workdir|--cwd) kind=dirs ;;
    *) (( ${#choices} )) && compadd -- "${choices[@]}"; return ;;
  esac
  query=(__complete "$kind" "${(Q)PREFIX}")
  if [[ $kind == dirs && -n $target ]]; then query+=("${(Q)target}"); fi
  if [[ $kind == dirs && -n $target && $selector == --id ]]; then query+=(--id); fi
  if ! command -v sandbox >/dev/null 2>&1; then runner=sandbox.exe; fi
  while IFS= read -r item; do
    item=${item%$'\r'}
    [[ -n $item && $item != *[[:cntrl:]]* ]] || continue
    items+=("$item")
  done < <(MSYS2_ARG_CONV_EXCL='*' "$runner" "${query[@]}" 2>/dev/null)
  (( ${#items} )) && compadd -- "${items[@]}"
}
compdef _lee_sandbox_complete sandbox sandbox.exe sandbox.cmd claude-sandbox claude-sandbox.exe claude-sandbox.cmd`
	default:
		return fmt.Errorf("unknown shell %s", args[0])
	}
	_, err := fmt.Println(completionText(script, ""))
	return err
}

func runRecovery(svc *sbx.Service, args []string) error {
	if len(args) == 0 {
		return printJSON(map[string]any{"recovery_required": svc.StateDBRecoveryRequired(), "recovery": svc.StateDBRecoveryInfo()})
	}
	if len(args) != 1 || args[0] != "--repair-active" {
		return fmt.Errorf("usage: sandbox recover [--repair-active]")
	}
	backup, err := svc.RecoverCommittedDatabase()
	if backup != "" {
		fmt.Println("备份目录", backup)
	}
	if err != nil {
		return err
	}
	fmt.Println("已恢复当前代次并重新核对指针，请重启工作台")
	return nil
}
