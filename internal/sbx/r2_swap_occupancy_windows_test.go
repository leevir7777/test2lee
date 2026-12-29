//go:build windows

package sbx

import (
	"strings"
	"testing"
)

func TestR2SwapAppDirectoryRetryAndExactProcessCleanup(t *testing.T) {
	tests := []struct {
		name       string
		body       string
		wantOutput []string
	}{
		{
			name: "retry succeeds",
			body: `
$global:moveAttempts = 0
$global:failFirst = 2
$global:killedPids = New-Object System.Collections.Generic.List[int]
function Start-Sleep { param([int]$Milliseconds) }
function Move-Item {
  param([string]$LiteralPath, [string]$Destination, [switch]$Force, [string]$ErrorAction)
  $global:moveAttempts++
  if ($global:moveAttempts -le $global:failFirst) { throw 'directory is in use' }
  Microsoft.PowerShell.Management\Move-Item -LiteralPath $LiteralPath -Destination $Destination -Force:$Force
}
$source = Join-Path $env:TEMP ('r2-swap-src-' + [guid]::NewGuid().ToString('N'))
$destination = Join-Path $env:TEMP ('r2-swap-dst-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $source | Out-Null
New-Item -ItemType File -Path (Join-Path $source 'LeeSandbox.exe') | Out-Null
$result = Move-AppDirectoryAsideWithRetry $source $destination 3 0 'C:\LeeSandboxTest\app'
Write-Output ("RESULT=[" + $result + "]")
Write-Output ("ATTEMPTS=" + $global:moveAttempts)
Write-Output ("SOURCE_EXISTS=" + (Test-Path -LiteralPath $source))
Write-Output ("DEST_EXISTS=" + (Test-Path -LiteralPath $destination))
`,
			wantOutput: []string{
				"RESULT=[]",
				"ATTEMPTS=3",
				"SOURCE_EXISTS=False",
				"DEST_EXISTS=True",
			},
		},
		{
			name: "exact app process cleanup then retry succeeds",
			body: `
$global:moveAttempts = 0
$global:killCount = 0
$global:failUntilKill = $true
$global:killedPids = New-Object System.Collections.Generic.List[int]
function Start-Sleep { param([int]$Milliseconds) }
function Get-CimInstance {
  param([string]$ClassName, [string]$Filter, [switch]$ErrorAction)
  if ($Filter -match 'ProcessId=(\d+)') {
    $processId = [int]$Matches[1]
    if ($processId -eq $PID) { return [pscustomobject]@{ ProcessId=$PID; ParentProcessId=999999 } }
    if ($processId -eq 999999) { return [pscustomobject]@{ ProcessId=999999; ParentProcessId=0 } }
    return $null
  }
  return @(
    [pscustomobject]@{ ProcessId=$PID; Name='powershell.exe'; ExecutablePath='C:\LeeSandboxTest\app\powershell.exe'; CommandLine='C:\LeeSandboxTest\app\powershell.exe -File update.ps1' },
    [pscustomobject]@{ ProcessId=999999; Name='LeeSandbox.exe'; ExecutablePath='C:\LeeSandboxTest\app\LeeSandbox.exe'; CommandLine='C:\LeeSandboxTest\app\LeeSandbox.exe' },
    [pscustomobject]@{ ProcessId=12345; Name='msedgewebview2.exe'; ExecutablePath='C:\LeeSandboxTest\app\webview\msedgewebview2.exe'; CommandLine='"C:\LeeSandboxTest\app\webview\msedgewebview2.exe" --browser-subframe' },
    [pscustomobject]@{ ProcessId=23456; Name='sandbox.exe'; ExecutablePath='C:\Windows\System32\cmd.exe'; CommandLine='"C:\LeeSandboxTest\app\sandbox.exe" --worker' },
    [pscustomobject]@{ ProcessId=54321; Name='other.exe'; ExecutablePath='C:\LeeSandboxTest\app2\other.exe'; CommandLine='C:\LeeSandboxTest\app2\other.exe' },
    [pscustomobject]@{ ProcessId=65432; Name='outside.exe'; ExecutablePath='C:\Other\app\outside.exe'; CommandLine='C:\Other\app\outside.exe' }
  )
}
function Stop-Process {
  param([int]$Id, [switch]$Force, [string]$ErrorAction)
  $global:killedPids.Add($Id) | Out-Null
  $global:killCount++
}
function Move-Item {
  param([string]$LiteralPath, [string]$Destination, [switch]$Force, [string]$ErrorAction)
  $global:moveAttempts++
  if ($global:failUntilKill -and $global:killCount -eq 0) { throw 'directory is in use' }
  Microsoft.PowerShell.Management\Move-Item -LiteralPath $LiteralPath -Destination $Destination -Force:$Force
}
$source = Join-Path $env:TEMP ('r2-swap-lock-src-' + [guid]::NewGuid().ToString('N'))
$destination = Join-Path $env:TEMP ('r2-swap-lock-dst-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $source | Out-Null
New-Item -ItemType File -Path (Join-Path $source 'LeeSandbox.exe') | Out-Null
$result = Move-AppDirectoryAsideWithRetry $source $destination 3 0 'C:\LeeSandboxTest\app'
Write-Output ("RESULT=[" + $result + "]")
Write-Output ("ATTEMPTS=" + $global:moveAttempts)
Write-Output ("KILLED=" + ($global:killedPids -join ','))
Write-Output ("SOURCE_EXISTS=" + (Test-Path -LiteralPath $source))
Write-Output ("DEST_EXISTS=" + (Test-Path -LiteralPath $destination))
`,
			wantOutput: []string{
				"RESULT=[]",
				"ATTEMPTS=4",
				"KILLED=12345,23456",
				"SOURCE_EXISTS=False",
				"DEST_EXISTS=True",
			},
		},
		{
			name: "persistent failure does not nest and returns error",
			body: `
$global:moveAttempts = 0
$global:killCount = 0
$global:killedPids = New-Object System.Collections.Generic.List[int]
function Start-Sleep { param([int]$Milliseconds) }
function Get-CimInstance {
  param([string]$ClassName, [string]$Filter, [switch]$ErrorAction)
  if ($Filter -match 'ProcessId=(\d+)') {
    $processId = [int]$Matches[1]
    if ($processId -eq $PID) { return [pscustomobject]@{ ProcessId=$PID; ParentProcessId=999999 } }
    if ($processId -eq 999999) { return [pscustomobject]@{ ProcessId=999999; ParentProcessId=0 } }
    return $null
  }
  return @([pscustomobject]@{ ProcessId=12345; Name='LeeSandbox.exe'; ExecutablePath='C:\LeeSandboxTest\app\LeeSandbox.exe'; CommandLine='C:\LeeSandboxTest\app\LeeSandbox.exe' })
}
function Stop-Process {
  param([int]$Id, [switch]$Force, [string]$ErrorAction)
  $global:killedPids.Add($Id) | Out-Null
  $global:killCount++
}
function Move-Item {
  param([string]$LiteralPath, [string]$Destination, [switch]$Force, [string]$ErrorAction)
  $global:moveAttempts++
  throw 'directory is in use'
}
$source = Join-Path $env:TEMP ('r2-swap-fail-src-' + [guid]::NewGuid().ToString('N'))
$destination = Join-Path $env:TEMP ('r2-swap-fail-dst-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $source | Out-Null
New-Item -ItemType File -Path (Join-Path $source 'LeeSandbox.exe') | Out-Null
$result = Move-AppDirectoryAsideWithRetry $source $destination 2 0 'C:\LeeSandboxTest\app'
Write-Output ("RESULT=[" + $result + "]")
Write-Output ("ATTEMPTS=" + $global:moveAttempts)
Write-Output ("KILLED=" + ($global:killedPids -join ','))
Write-Output ("SOURCE_EXISTS=" + (Test-Path -LiteralPath $source))
Write-Output ("DEST_EXISTS=" + (Test-Path -LiteralPath $destination))
`,
			wantOutput: []string{
				"RESULT=[move current application directory aside failed",
				"ATTEMPTS=12",
				"KILLED=12345",
				"SOURCE_EXISTS=True",
				"DEST_EXISTS=False",
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			svc := newR0TestService(t)
			scriptPath := r2RenderFunctionsScript(t, svc, "swap-occupancy")
			out, err := r2RunPowerShellBody(t, scriptPath, tc.body)
			if err != nil {
				t.Fatalf("PowerShell occupancy test failed: %v\n%s", err, out)
			}
			for _, want := range tc.wantOutput {
				if !strings.Contains(out, want) {
					t.Fatalf("missing %q in output:\n%s", want, out)
				}
			}
		})
	}
}

func TestR2SwapOccupancyTemplateKeepsFailureRecoverySemantics(t *testing.T) {
	script := renderUpdatePowerShell(updateScriptParams{
		Kind:   "rollback",
		OpID:   "swap-occ",
		AppDir: `C:\LeeSandboxTest\app`,
	})
	for _, want := range []string{
		"function Move-AppDirectoryAsideWithRetry",
		"function Get-AppDirectoryLockProcesses",
		"function Stop-AppDirectoryLockProcesses",
		"$moveAsideError = Move-AppDirectoryAsideWithRetry $appDir $oldDir 30 500 $appDir",
		// DB failure restore is mutually exclusive with the isolated and
		// legacy-materialization inverse paths, but still gated on the moved
		// previous app dir and the configured restore-on-failure policy.
		"} elseif (-not $dbRestoreAttempted -and $oldDirMoved -and $restoreDbOnFailure",
		"if ($oldDir -and (Test-Path -LiteralPath $oldDir))",
		"$recoveryHealthErr = Wait-RecoveryHealth",
		"Undo-LegacyDBMaterialization",
		"if ($dbRestoreAttempted -and -not $dbRestored)",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("rendered update script missing %q", want)
		}
	}
	if strings.Contains(script, "Move-Item -LiteralPath $appDir -Destination $oldDir -ErrorAction Stop") {
		t.Fatal("swap still uses the non-retrying direct app->old move")
	}
}
