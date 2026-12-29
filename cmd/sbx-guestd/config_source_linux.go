package main

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// Keep this descriptor open in the daemon, so that an old generation's inode
// cannot be recycled while the agent still reports it.
func configFileID(f *os.File) (string, error) {
	st, err := f.Stat()
	if err != nil {
		return "", err
	}
	id, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !st.Mode().IsRegular() {
		return "", errors.New("invalid runtime configuration file")
	}
	return fmt.Sprintf("%d:%d", id.Dev, id.Ino), nil
}
