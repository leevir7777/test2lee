package main

import (
	"bytes"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestGuestDNS23SOCKSAuth(t *testing.T) {
	for _, tc := range []struct {
		name  string
		reply []byte
		ok    bool
	}{
		{"success", []byte{1, 0}, true},
		{"rejected", []byte{1, 1}, false},
		{"invalid-version", []byte{0, 0}, false},
		{"truncated", []byte{1}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			deadline := time.Now().Add(2 * time.Second)
			client.SetDeadline(deadline)
			server.SetDeadline(deadline)
			done := make(chan bool, 1)
			go func() {
				defer server.Close()
				expect := func(want []byte) bool {
					got := make([]byte, len(want))
					_, err := io.ReadFull(server, got)
					return err == nil && bytes.Equal(got, want)
				}
				if !expect([]byte{5, 1, 2}) {
					done <- false
					return
				}
				server.Write([]byte{5, 2})
				if !expect([]byte{1, 1, 'u', 1, 'p'}) {
					done <- false
					return
				}
				for _, v := range tc.reply {
					if _, err := server.Write([]byte{v}); err != nil {
						done <- false
						return
					}
				}
				if !tc.ok {
					done <- true
					return
				}
				req := append([]byte{5, 1, 0, 4}, net.ParseIP("2001:db8:23:2::53").To16()...)
				if !expect(append(req, 0, 53)) {
					done <- false
					return
				}
				_, err := server.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 1})
				done <- err == nil
			}()
			d := socks5Dialer{username: "u", password: "p"}
			err := d.handshake(client, "2001:db8:23:2::53", "53")
			client.Close()
			if (err == nil) != tc.ok || !<-done {
				t.Fatal("incorrect authenticated DNS proxy exchange")
			}
		})
	}
}

func TestGuestDNS23RejectCredentialOverflow(t *testing.T) {
	d := socks5Dialer{username: "u", password: strings.Repeat("x", 256)}
	if d.handshake(nil, "2001:db8::1", "53") == nil {
		t.Fatal("accepted invalid credential length")
	}
}
