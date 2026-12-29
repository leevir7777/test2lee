package main

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

const completionProfileUsage = "usage: sandbox completion powershell [--install|--uninstall --profile <absolute profile.ps1>]"
const completionProfileStart = "# Lee Sandbox CLI completion"
const completionProfileEnd = "# End Lee Sandbox CLI completion"
const completionProfileLimit = 4 << 20

var errCompletionModified = errors.New("Lee Sandbox 补全块已被修改或标记不完整，已保留原文件，请先人工检查该段")
var errCompletionChanged = errors.New("PowerShell 配置在处理期间发生变化，未写入，请检查后重试")

const powerShellStandalone = `[CmdletBinding()]
param([switch]$InstallProfile, [switch]$UninstallProfile)
if ($InstallProfile -or $UninstallProfile) {
  if ($InstallProfile -and $UninstallProfile) { throw 'Choose either InstallProfile or UninstallProfile.' }
  $action = if ($InstallProfile) { '--install' } else { '--uninstall' }
  & @CLI@ completion powershell $action --profile $PROFILE.CurrentUserAllHosts
  if ($LASTEXITCODE -ne 0) { throw 'Lee Sandbox completion profile update failed.' }
  return
}
`

const powerShellRegistration = `Register-ArgumentCompleter -Native -CommandName sbx,sbx.exe,sandbox,sandbox.exe,sandbox.cmd,claude-sandbox,claude-sandbox.exe,claude-sandbox.cmd -ScriptBlock {
  param($word,$ast,$pos)
  $leeCli = @CLI@
  # Windows PowerShell 5.1 throws on a literal null completion. An empty
  # pipeline instead offers arbitrary host files. Keep the edited token
  # unchanged, with a text-only explanation and no filesystem candidates.
  $word = [string]$word
  $noMatch = $null
  if ($PSVersionTable.PSVersion.Major -eq 5) {
    $keep = if ($word) { $word } else { ' ' }
    $noMatch = [System.Management.Automation.CompletionResult]::new($keep,'No Lee Sandbox matches','Text','No Lee Sandbox matches')
  }
  $prior = @($ast.CommandElements | Where-Object { $_.Extent.EndOffset -lt $pos })
  if ($prior.Count -lt 1 -or $prior.Extent.Text -contains '--') { return $noMatch }
  # Inspect only the spelling of the entry point. Never invoke the edited command.
  $entry = $prior[0].Extent.Text.Trim([char]39,[char]34)
  $claudeEntry = $entry -match '(?:^|[\\/])claude-sandbox(?:\.(?:exe|cmd))?$'
  $verb = if ($prior.Count -ge 2) { $prior[1].Extent.Text } else { '' }
  $opt = $prior[-1].Extent.Text
  $head = ''
  $prefix = $word
  if ($word -cmatch '^(--env|--environment|-e|--id|-C|--workdir|--cwd|--backup-root)=(.*)$') {
    $opt = $Matches[1]
    $head = $opt + '='
    $prefix = $Matches[2]
  }
  if ($prefix.StartsWith("'")) {
    $prefix = $prefix.Substring(1)
    if ($prefix.EndsWith("'") -and !$prefix.EndsWith("''")) { $prefix = $prefix.Substring(0,$prefix.Length-1) }
    $prefix = $prefix.Replace("''","'")
  } elseif ($prefix.StartsWith('"')) { $prefix = $prefix.Trim([char]34) }
  $envFlags = @('--env','--environment','-e','--id')
  $cwdFlags = @('-C','--cwd','--workdir')
  $task = !$claudeEntry -and $prior.Count -ge 3 -and $verb -ceq 'tasks' -and $prior[2].Extent.Text -ceq 'start'
  $hostDir = !$claudeEntry -and $verb -ceq 'claude-desktop' -and $opt -ceq '--backup-root'
  $positional = @('shell','claude','claude-desktop','ssh','start','stop','restart','rebuild','browser','traffic','usage')
  if ($claudeEntry) { $positional = @('rebuild') }
  $lines = !$claudeEntry -and $verb -ceq 'lines'
  if ($lines) {
    if ($word.StartsWith('-')) { return $noMatch }
    if ($prior.Count -eq 3 -and $opt -cin '@LINE_WORDS@'.Split(' ')) {
      $opt = '--env'
    } elseif ($prior.Count -gt 2) {
      # An expected egress ID must come from the user's inspected selection.
      return $noMatch
    }
  }
  if ($verb -ceq 'rebuild' -and ($prior.Count -gt 2 -or $word.StartsWith('-'))) { return $noMatch }
  if ($verb -cin @('envs','status','doctor','recover','help','-h','--help','completion')) {
    if ($opt -cin $envFlags -or $opt -cin $cwdFlags) { return $noMatch }
  }
  if ($prior.Count -eq 2 -and $opt -cin $positional -and !$word.StartsWith('-')) { $opt = '--env' }
  if ($task -and $prior.Count -eq 3 -and !$word.StartsWith('-')) { $opt = '--env' }
  if ($opt -cin $envFlags -or $opt -cin $cwdFlags -or $hostDir) {
    if ($PWD.Provider.Name -ne 'FileSystem' -or $PWD.ProviderPath -notmatch '^[A-Za-z]:[\\/]' -or
        $leeCli -notmatch '^[A-Za-z]:[\\/]' -or ![IO.File]::Exists($leeCli)) { return $noMatch }
  }
  if ($hostDir) {
    $query = @('local-dirs', $prefix)
  } elseif ($opt -cin $envFlags) {
    $kind = if ($opt -ceq '--id') { 'ids' } else { 'targets' }
    $query = @($kind, $prefix)
  } elseif ($opt -cin $cwdFlags) {
    $target = ''
    $idOnly = $false
    if ($task) {
      if ($opt -cne '--cwd' -or $prior.Count -lt 4 -or $prior[3] -isnot [Management.Automation.Language.StringConstantExpressionAst]) { return $noMatch }
      $target = $prior[3].Value
      if (!$target -or $target.StartsWith('-')) { return $noMatch }
    } else {
      # When editing in the middle of a command, a selector may follow
      # the workdir. Only inspect literal arguments before the -- marker.
      $selectors = @($prior)
      foreach ($next in $ast.CommandElements) {
        if ($next.Extent.StartOffset -le $pos) { continue }
        if ($next.Extent.Text -ceq '--') { break }
        $selectors += $next
      }
      $start = 1
      if (!$claudeEntry -and $verb -cin @('shell','claude')) { $start=2 }
      for ($i=$start; $i -lt $selectors.Count; $i++) {
        $arg = $selectors[$i].Extent.Text
        if ($arg -ceq '--no-start' -or $arg -cin $cwdFlags) { continue }
        if ($target) { return $noMatch }
        if ($arg -cin $envFlags) {
          $i++
          if ($i -ge $selectors.Count -or $selectors[$i] -isnot [Management.Automation.Language.StringConstantExpressionAst]) { return $noMatch }
          $target = $selectors[$i].Value
          $idOnly = $arg -ceq '--id'
        } elseif ($selectors[$i] -is [Management.Automation.Language.StringConstantExpressionAst]) {
          $target = $selectors[$i].Value
          if ($target -cmatch '^(--env|--environment|--id|-e)=(.+)$') {
            $idOnly = $Matches[1] -ceq '--id'
            $target = $Matches[2]
          }
        } else { return $noMatch }
        if (!$target -or $target.StartsWith('-')) { return $noMatch }
      }
    }
    if ($target -and !$prefix) { $prefix='/' }
    $query = @('dirs', $prefix)
    if ($target) { $query += $target }
    if ($target -and $idOnly) { $query += '--id' }
  } else {
    $choices = '@WORDS@'
    if ($verb -cin @('help','--help','-h')) { return $noMatch }
    if ($lines) {
      $choices = '@LINE_WORDS@'
    } elseif ($verb -cin @('envs','status','doctor','recover')) {
      if ($prior.Count -gt 2) { return $noMatch }
      $choices = if ($verb -ceq 'recover') { '--repair-active' } elseif (!$claudeEntry -and $verb -ceq 'doctor') { '--json --guest-network --sync-guest-network' } else { '--json' }
    } elseif ($verb -ceq 'completion') {
      if ($opt -eq '--profile') { return }
      $choices = if ($prior.Count -eq 2) { 'powershell bash zsh' } elseif ($prior[2].Extent.Text -eq 'powershell') { '--install --uninstall --profile' } else { '' }
    } elseif ($claudeEntry) {
      $choices = if ($prior.Count -eq 1) { '@CLAUDE_WORDS@' } else { '@CLAUDE_OPTIONS@' }
    } elseif ($prior.Count -ge 2 -and $prior[1].Extent.Text -eq 'claude-desktop') {
      if ($opt -in @('--import-msix','--backup-root')) { return }
      $choices = '--audit --import-msix --repair-legacy --backup-root --dry-run --force-stop --revert --json --help'
    } elseif ($prior.Count -ge 2 -and $prior[1].Extent.Text -eq 'ssh') {
      $choices = if ($opt -eq '--user') { 'workspace root' } else { '--user --print' }
    } elseif ($prior.Count -ge 2 -and $prior[1].Extent.Text -eq 'browser') {
      $choices = '--check --check-all'
    } elseif ($task) {
      $choices = '--cwd --prompt --kind --project --session'
    }
    $items = @($choices.Split(' ') | Where-Object { $_ -and $_.StartsWith($word) })
    if (!$items.Count) { return $noMatch }
    return $items
  }
  if ([Console]::OutputEncoding.CodePage -eq 65001) {
    try { $items = @(& $leeCli __complete @query 2>$null) }
    catch { return $noMatch }
  } else {
    # Decode only the CLI pipe as UTF-8. Never change the shared console
    # code page, even if starting the CLI or reading the response fails.
    $child = [Diagnostics.Process]::new()
    try {
      $startInfo = $child.StartInfo
      $startInfo.FileName = $leeCli
      $startInfo.WorkingDirectory = $PWD.ProviderPath
      $startInfo.UseShellExecute = $false
      $startInfo.RedirectStandardOutput = $true
      $startInfo.RedirectStandardError = $true
      $startInfo.StandardOutputEncoding = [Text.UTF8Encoding]::new($false,$true)
      $argv = foreach ($part in $query) {
        # Windows argv quoting. Double backslashes before a quote and
        # at the end of a quoted argument, preserving empty prefixes.
        '"' + (($part -replace '(\\*)"', '$1$1\"') -replace '(\\+)$', '$1$1') + '"'
      }
      $startInfo.Arguments = '__complete ' + ($argv -join ' ')
      if (!$child.Start()) { return $noMatch }
      $errorsRead = $child.StandardError.ReadToEndAsync()
      $response = $child.StandardOutput.ReadToEnd()
      $child.WaitForExit()
      $null = $errorsRead.GetAwaiter().GetResult()
      if ($child.ExitCode -ne 0) { return $noMatch }
      $items = $response -split '\r?\n'
    } catch { return $noMatch }
    finally { $child.Dispose() }
  }
  $found = $false
  foreach($item in $items) {
    if (!$item -or $item -match '[\x00-\x1f\x7f\u2018-\u201b]') { continue }
    $quoted = $head + "'" + $item.Replace("'","''") + "'"
    $found = $true
    if ($hostDir) {
      [System.Management.Automation.CompletionResult]::new($quoted,$item,'ProviderContainer',$item)
    } else {
      [System.Management.Automation.CompletionResult]::new($quoted,$item,'ParameterValue',$item)
    }
  }
  if (!$found) { return $noMatch }
}`

func powerShellText(exe string, standalone bool) (string, error) {
	if !filepath.IsAbs(exe) || !utf8.ValidString(exe) || strings.ContainsAny(exe, "\r\n\x00\u2018\u2019\u201a\u201b") {
		return "", errors.New("无法安全引用补全程序路径")
	}
	script := powerShellRegistration
	if standalone {
		script = powerShellStandalone + script
	}
	// A single-quoted literal keeps whitespace, dollar signs and backticks
	// literal. Never resolve a command supplied by the edited command line.
	quoted := "'" + strings.ReplaceAll(exe, "'", "''") + "'"
	return completionText(script, quoted), nil
}

func powershellCompletion(args []string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if len(args) == 0 {
		text, err := powerShellText(exe, true)
		if err != nil {
			return err
		}
		_, err = fmt.Println(text)
		return err
	}
	var action, profile string
	for i := 0; i < len(args); i++ {
		switch strings.ToLower(args[i]) {
		case "--install", "-installprofile", "--install-profile", "--uninstall", "-uninstallprofile", "--uninstall-profile":
			if action != "" {
				return errors.New(completionProfileUsage)
			}
			action = "install"
			if strings.Contains(strings.ToLower(args[i]), "uninstall") {
				action = "uninstall"
			}
		case "--profile":
			if profile != "" || i+1 >= len(args) || args[i+1] == "" {
				return errors.New(completionProfileUsage)
			}
			i++
			profile = args[i]
		default:
			return errors.New(completionProfileUsage)
		}
	}
	if action == "" || profile == "" {
		return errors.New(completionProfileUsage)
	}
	text, err := powerShellText(exe, false)
	if err != nil {
		return err
	}
	changed, err := updatePowerShellProfile(profile, text, action == "install")
	if err != nil {
		return err
	}
	if !changed {
		fmt.Println("PowerShell 补全配置无需更改。")
	} else if action == "install" {
		fmt.Println("已安装 Lee Sandbox 补全。新开 PowerShell 窗口后生效。")
	} else {
		fmt.Println("已移除 Lee Sandbox 补全。新开 PowerShell 窗口后生效。")
	}
	return nil
}

func completionBlock(text, eol, gap string) string {
	payload := strings.ReplaceAll(text, "\n", eol) + eol
	digest := sha256.Sum256([]byte("v1 " + gap + eol + payload))
	return fmt.Sprintf("%s v1 %s %x%s%s%s%s", completionProfileStart, gap, digest, eol, payload, completionProfileEnd, eol)
}

// Preserve every byte outside our complete, unmodified block. The gap flag
// records whether a missing final newline had to be supplied on installation.
func editCompletionProfile(raw []byte, text string, install bool) ([]byte, error) {
	if len(raw) > completionProfileLimit || !utf8.Valid(raw) || bytes.IndexByte(raw, 0) >= 0 {
		return nil, errors.New("仅支持不超过 4 MiB 的 UTF-8 PowerShell 配置，可带 BOM")
	}
	original := string(raw)
	content := strings.TrimPrefix(original, "\uFEFF")
	bom := original[:len(original)-len(content)]
	if strings.Contains(strings.ToLower(content), "# sig # begin signature block") {
		return nil, errors.New("此 PowerShell 配置已有签名，未修改")
	}
	if strings.Contains(strings.ReplaceAll(content, "\r\n", ""), "\r") {
		return nil, errors.New("不支持单独使用回车符的 PowerShell 配置")
	}
	start := strings.Index(content, completionProfileStart)
	end := strings.Index(content, completionProfileEnd)
	if start < 0 && end < 0 {
		if strings.Contains(content, "$leeCli __complete") || strings.Contains(strings.ToLower(content), "lee sandbox cli completion") {
			return nil, errCompletionModified
		}
		if !install {
			return raw, nil
		}
		eol := "\r\n"
		if i := strings.IndexByte(content, '\n'); i >= 0 && (i == 0 || content[i-1] != '\r') {
			eol = "\n"
		}
		gap := "0"
		if content != "" && !strings.HasSuffix(content, "\n") {
			content += eol
			gap = "1"
		}
		return []byte(bom + content + completionBlock(text, eol, gap)), nil
	}
	if start < 0 || end < start || (start > 0 && content[start-1] != '\n') ||
		strings.Count(content, completionProfileStart) != 1 || strings.Count(content, completionProfileEnd) != 1 {
		return nil, errCompletionModified
	}
	line, rest, ok := strings.Cut(content[start:], "\n")
	if !ok {
		return nil, errCompletionModified
	}
	eol := "\n"
	if strings.HasSuffix(line, "\r") {
		eol = "\r\n"
	}
	startBody := len(content) - len(rest)
	after := end + len(completionProfileEnd) + len(eol)
	if after > len(content) || end <= startBody || !strings.HasSuffix(content[startBody:end], eol) {
		return nil, errCompletionModified
	}
	payload := strings.TrimSuffix(content[startBody:end], eol)
	payload = strings.ReplaceAll(payload, "\r\n", "\n")
	gap := "0"
	if strings.HasPrefix(line, completionProfileStart+" v1 1 ") {
		gap = "1"
	}
	if content[start:after] != completionBlock(payload, eol, gap) ||
		!strings.HasPrefix(payload, "Register-ArgumentCompleter -Native ") {
		return nil, errCompletionModified
	}
	before, tail := content[:start], content[after:]
	if gap == "1" && !strings.HasSuffix(before, eol) {
		return nil, errCompletionModified
	}
	if install {
		return []byte(bom + before + completionBlock(text, eol, gap) + tail), nil
	}
	if gap == "1" && tail == "" {
		before = strings.TrimSuffix(before, eol)
	}
	return []byte(bom + before + tail), nil
}
