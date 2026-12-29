package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func packGuestDNS(t *testing.T, m *dns.Msg) []byte {
	t.Helper()
	wire, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func guestDNSQuestion() *dns.Msg {
	q := new(dns.Msg).SetQuestion("Mixed.Example.invalid.", dns.TypeAAAA)
	q.CheckingDisabled = true
	q.AuthenticatedData = true
	q.SetEdns0(1232, true)
	q.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_LOCAL{Code: 65001, Data: []byte("do-not-reflect")}}
	return q
}

func checkGuestSERVFAIL(t *testing.T, query *dns.Msg, wire []byte) {
	t.Helper()
	var reply dns.Msg
	if reply.Unpack(wire) != nil || !reply.Response || reply.Id != query.Id || reply.Rcode != dns.RcodeServerFailure ||
		!reply.RecursionDesired || !reply.CheckingDisabled || reply.AuthenticatedData || len(reply.Question) != 1 ||
		reply.Question[0] != query.Question[0] || len(reply.Answer)+len(reply.Ns)+len(reply.Extra) != 0 ||
		bytes.Contains(wire, []byte("do-not-reflect")) {
		t.Fatal("expected a clean SERVFAIL matching the original question")
	}
}

func TestGuestDNSMalformedAndMismatched(t *testing.T) {
	q := guestDNSQuestion()
	raw := packGuestDNS(t, q)
	duplicateOPT := q.Copy()
	duplicateOPT.SetEdns0(1232, false)
	f := &dnsForwarder{}
	for _, bad := range [][]byte{nil, raw[:12], raw[:len(raw)-1], append(bytes.Clone(raw), 0),
		packGuestDNS(t, duplicateOPT), packGuestDNS(t, new(dns.Msg).SetReply(q))} {
		if reply, err := f.exchange(t.Context(), bad); err == nil || len(reply) != 0 {
			t.Fatal("malformed packet elicited a response")
		}
	}
	r := new(dns.Msg).SetReply(q)
	raw = packGuestDNS(t, r)
	for _, bad := range [][]byte{raw[:12], append(bytes.Clone(raw), 0), packGuestDNS(t, q)} {
		if matchesDNSQuestion(q, bad) {
			t.Fatal("accepted invalid response framing")
		}
	}
	for _, change := range []func(*dns.Msg){
		func(m *dns.Msg) { m.Id++ },
		func(m *dns.Msg) { m.Opcode = dns.OpcodeUpdate },
		func(m *dns.Msg) { m.Question[0].Qtype = dns.TypeA },
		func(m *dns.Msg) { m.Question[0].Qclass = dns.ClassCHAOS },
		func(m *dns.Msg) { m.Question[0].Name = "another.invalid." },
	} {
		changed := r.Copy()
		change(changed)
		if matchesDNSQuestion(q, packGuestDNS(t, changed)) {
			t.Fatal("accepted a response to another question")
		}
	}
}

func guestDNSListener(t *testing.T) *net.TCPListener {
	t.Helper()
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

// Act only as a local SOCKS endpoint. Never open the requested connection.
func guestDNSFixture(t *testing.T, target *net.TCPListener, query []byte, replies ...[]byte) socks5Dialer {
	t.Helper()
	l := guestDNSListener(t)
	port := target.Addr().(*net.TCPAddr).Port
	done := make(chan bool, 1)
	go func() {
		ok := false
		defer func() { done <- ok }()
		for _, reply := range replies {
			l.SetDeadline(time.Now().Add(3 * time.Second))
			c, err := l.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(3 * time.Second))
			expect := func(b []byte) bool {
				frame := make([]byte, len(b))
				_, err := io.ReadFull(c, frame)
				return err == nil && bytes.Equal(frame, b)
			}
			if !expect([]byte{5, 1, 2}) {
				return
			}
			if reply == nil {
				c.Write([]byte{5, 255})
				c.Close()
				continue
			}
			c.Write([]byte{5, 2})
			if !expect([]byte{1, 1, 'u', 1, 'p'}) {
				return
			}
			c.Write([]byte{1, 0})
			if !expect(binary.BigEndian.AppendUint16([]byte{5, 1, 0, 1, 127, 0, 0, 1}, uint16(port))) {
				return
			}
			c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 1})
			frame, err := readFrame(c)
			if err != nil || !bytes.Equal(query, frame) || writeFrame(c, reply) != nil {
				return
			}
			c.Close()
		}
		ok = true
	}()
	t.Cleanup(func() {
		l.Close()
		if !<-done {
			t.Error("proxy did not receive the expected DNS exchanges")
		}
		target.SetDeadline(time.Now().Add(30 * time.Millisecond))
		if c, err := target.Accept(); err == nil {
			c.Close()
			t.Error("unexpected direct resolver connection")
		}
	})
	return socks5Dialer{addr: l.Addr().String(), username: "u", password: "p", timeout: time.Second}
}

func TestGuestDNSRetryAndMatch(t *testing.T) {
	q := guestDNSQuestion()
	query := packGuestDNS(t, q)
	r := new(dns.Msg).SetReply(q)
	r.Question[0].Name = "mixed.example.invalid."
	r.Compress = true
	r.Answer = []dns.RR{&dns.CNAME{Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET}, Target: "alias.example.invalid."}}
	r.SetEdns0(1232, true)
	good := packGuestDNS(t, r)
	r.Id++
	bad := packGuestDNS(t, r)
	for _, retry := range []bool{false, true} {
		target := guestDNSListener(t)
		address := target.Addr().String()
		replies := [][]byte{bad}
		f := &dnsForwarder{resolvers: []string{address}, timeout: time.Second}
		if retry {
			replies = append(replies, good)
			f.resolvers = append(f.resolvers, address)
		}
		f.dialer = guestDNSFixture(t, target, query, replies...)
		wire, err := f.exchange(t.Context(), query)
		if err != nil {
			t.Fatal(err)
		}
		if !retry {
			checkGuestSERVFAIL(t, q, wire)
		} else if !bytes.Equal(wire, good) {
			t.Fatal("valid compressed CNAME and EDNS response was changed")
		}
	}
}

func TestGuestDNSSERVFAILUDPAndTCP(t *testing.T) {
	q := guestDNSQuestion()
	query := packGuestDNS(t, q)
	target := guestDNSListener(t)
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	f := &dnsForwarder{udp: udp, tcp: guestDNSListener(t), timeout: dnsExchangeTimeout, resolvers: []string{target.Addr().String()}, dialer: guestDNSFixture(t, target, query, nil, nil)}
	defer f.Close()
	go f.Serve(t.Context())
	go f.serveTCP()
	for _, network := range []string{"udp", "tcp"} {
		endpoint := f.tcp.Addr().String()
		if network == "udp" {
			endpoint = udp.LocalAddr().String()
		}
		c, err := (&net.Dialer{}).DialContext(context.Background(), network, endpoint)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(2 * time.Second))
		var reply []byte
		if network == "udp" {
			if _, err = c.Write(query); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 512)
			n, e := c.Read(buf)
			if e != nil {
				t.Fatal(e)
			}
			reply = buf[:n]
		} else {
			if err = writeFrame(c, query); err != nil {
				t.Fatal(err)
			}
			reply, err = readFrame(c)
			if err != nil {
				t.Fatal(err)
			}
		}
		checkGuestSERVFAIL(t, q, reply)
	}
}
