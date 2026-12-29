//go:build !windows

package main

// The PowerShell host directory bridge requires the Windows handle checks.
func localCompletionPrefix(string) (string, string, bool) { return "", "", false }
func localCompletionChildren(string, string) []string     { return nil }
