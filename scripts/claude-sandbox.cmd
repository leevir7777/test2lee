@echo off
setlocal DisableDelayedExpansion
"%~dp0sandbox.exe" --claude-sandbox %*
