package main

import (
	"bytes"

	"crypto/cipher"
	"encoding/base64"
	"io"
	"os"
	"strings"
)

// Persist only the fixed presentation events, never input messages, raw URLs,
// process arguments, or sandbox names. Authentication also covers the format.
const appleEventPrefix = "LeeMac1:"

type appleEvents struct {
	cipher cipher.AEAD
	file   io.Writer
}

func (a appleEvents) Write(p []byte) (int, error) {
	event := startupEvent(string(p))
	if event == "" {
		return len(p), nil
	}
	sealed := a.cipher.Seal(nil, nil, []byte(event), []byte(appleEventPrefix))
	line := appleEventPrefix + base64.RawStdEncoding.EncodeToString(sealed) + "\n"
	if n, e := io.WriteString(a.file, line); e != nil {
		return 0, e
	} else if n != len(line) {
		return 0, io.ErrShortWrite
	}
	return len(p), nil
}

func applePreview(c cipher.AEAD, r io.Reader) (string, error) {
	data, e := io.ReadAll(io.LimitReader(r, 2*logMaxSize+1))
	if e != nil || len(data) > 2*logMaxSize {
		return "", os.ErrInvalid
	}
	rows := bytes.Split(bytes.TrimSuffix(data, []byte{'\n'}), []byte{'\n'})
	var events []string
	for _, row := range rows[max(0, len(rows)-16):] {
		raw, ok := bytes.CutPrefix(row, []byte(appleEventPrefix))
		if !ok {
			return "", os.ErrInvalid
		}
		sealed, e := base64.RawStdEncoding.Strict().DecodeString(string(raw))
		if e != nil {
			return "", os.ErrInvalid
		}
		clear, e := c.Open(nil, nil, sealed, []byte(appleEventPrefix))
		if e != nil {
			return "", os.ErrInvalid
		}
		events = append(events, string(clear))
	}
	return strings.Join(events, "\n"), nil
}
