package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"os"
	"strings"
	"testing"
)

func TestAppleStartupEvents(t *testing.T) {
	c, err := appleEventCipher(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	w := appleEvents{c, &out}
	line := []byte("2026/12/29 18:09:43 leesandbox: starting PRIVATE-TEXT\n")
	for range 2 {
		if n, e := w.Write(line); n != len(line) || e != nil {
			t.Fatal(n, e)
		}
	}
	msgs := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(msgs) != 2 || msgs[0] == msgs[1] || strings.Contains(out.String(), "PRIVATE") || strings.Contains(out.String(), "启动") {
		t.Fatal("invalid event encryption")
	}
	value, e := applePreview(c, bytes.NewReader(out.Bytes()))
	if e != nil || strings.Count(value, "启动工作台") != 2 || strings.Contains(value, "PRIVATE") {
		t.Fatal("event preview", e)
	}
	out.Bytes()[10] ^= 1
	if value, e = applePreview(c, &out); e == nil || value != "" {
		t.Fatal("accepted modified record")
	}
}

func appleEventCipher(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, os.ErrInvalid
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}
