//go:build !linux

package main

import "os"

// The real agent runs only on Linux. Non-Linux builds run portable tests.
func configFileID(*os.File) (string, error) { return "", nil }
