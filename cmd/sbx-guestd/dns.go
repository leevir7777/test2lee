package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/leevir7777/Lee-sandbox/internal/sbxguest"
	"github.com/miekg/dns"
)

// dnsForwarder answers DNS inside the guest on DNSListen. Every query is
// carried over TCP through the host proxy to one of the configured resolvers,
// where the host sing-box's hijack-dns rule answers it over its own DoH path.
// No packet ever reaches a resolver directly: the firewall drops DNS to
// everywhere but the host proxy, so this forwarder is the only resolver.
type dnsForwarder struct {
	dialer    socks5Dialer
	resolvers []string
	udp       *net.UDPConn
	tcp       net.Listener
	timeout   time.Duration
	once      sync.Once
}

const dnsExchangeTimeout = 10 * time.Second

// usableDNSListen moves the DNS listener to another loopback address when
// something outside the sandbox already owns the configured one. Recent WSL
// releases run their own DNS tunneling on 127.0.0.1:53 inside every
// distribution; 127.0.0.2 and up are this sandbox's to use.
func usableDNSListen(cfg sbxguest.Config) sbxguest.Config {
	cfg = cfg.WithDefaults()
	host, port, err := net.SplitHostPort(cfg.DNSListen)
	if err != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
		return cfg
	}
	for last := 1; last < 10; last++ {
		conn, err := net.ListenPacket("udp", cfg.DNSListen)
		if err == nil {
			conn.Close()
			return cfg
		}
		cfg.DNSListen = net.JoinHostPort(fmt.Sprintf("127.0.0.%d", last+1), port)
	}
	return cfg
}

func newDNSForwarder(cfg sbxguest.Config) (*dnsForwarder, error) {
	cfg = cfg.WithDefaults()
	addr, err := net.ResolveUDPAddr("udp", cfg.DNSListen)
	if err != nil {
		return nil, fmt.Errorf("dns listen %s: %w", cfg.DNSListen, err)
	}
	udp, err := net.ListenUDP("udp", addr)
	if err != nil {
		return nil, fmt.Errorf("dns listen %s: %w", cfg.DNSListen, err)
	}
	lc := net.ListenConfig{}
	tcp, err := lc.Listen(context.Background(), "tcp", cfg.DNSListen)
	if err != nil {
		udp.Close()
		return nil, fmt.Errorf("dns listen %s: %w", cfg.DNSListen, err)
	}
	f := &dnsForwarder{
		dialer:    socks5Dialer{addr: sbxguest.ProxyAddr(cfg), username: cfg.ProxyUsername, password: cfg.ProxyPassword, timeout: dnsExchangeTimeout},
		udp:       udp,
		tcp:       tcp,
		timeout:   dnsExchangeTimeout,
		resolvers: append([]string(nil), cfg.DNSResolvers...),
	}
	go f.serveTCP()
	return f, nil
}

// Close ends both listeners.
func (f *dnsForwarder) Close() {
	f.once.Do(func() {
		f.udp.Close()
		f.tcp.Close()
	})
}

// Serve answers UDP queries until ctx ends or the listener is closed.
func (f *dnsForwarder) Serve(ctx context.Context) {
	buf := make([]byte, 65535)
	for {
		n, client, err := f.udp.ReadFromUDP(buf)
		if err != nil {
			return
		}
		query := make([]byte, n)
		copy(query, buf[:n])
		go func() {
			reply, err := f.exchange(ctx, query)
			if err != nil {
				return
			}
			f.udp.WriteToUDP(reply, client)
		}()
	}
}

func (f *dnsForwarder) serveTCP() {
	// A failed TCP listener is also a failed DNS service. Closing UDP wakes
	// the daemon's Serve loop so systemd can restart the pair together.
	defer f.Close()
	for {
		conn, err := f.tcp.Accept()
		if err != nil {
			return
		}
		go func() {
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(f.timeout))
			query, err := readFrame(conn)
			if err != nil {
				return
			}
			reply, err := f.exchange(context.Background(), query)
			if err != nil {
				return
			}
			conn.SetDeadline(time.Now().Add(f.timeout))
			writeFrame(conn, reply)
		}()
	}
}

// Msg.Unpack tolerates missing records and trailing data. Verify section
// boundaries against the original wire lengths, including compressed names.
func validDNSFrame(wire []byte) bool {
	if len(wire) < 17 || binary.BigEndian.Uint16(wire[4:6]) != 1 || wire[3]&0x40 != 0 {
		return false
	}
	_, end, err := dns.UnpackDomainName(wire, 12)
	if err != nil || end+4 > len(wire) {
		return false
	}
	offset := end + 4
	seenOPT := false
	for _, section := range []int{6, 8, 10} {
		count := int(binary.BigEndian.Uint16(wire[section:]))
		for range count {
			name, end, err := dns.UnpackDomainName(wire, offset)
			if err != nil || end+10 > len(wire) {
				return false
			}
			if binary.BigEndian.Uint16(wire[end:]) == dns.TypeOPT {
				if section != 10 || seenOPT || name != "." {
					return false
				}
				seenOPT = true
			}
			offset = end + 10 + int(binary.BigEndian.Uint16(wire[end+8:]))
			if offset > len(wire) {
				return false
			}
		}
	}
	return offset == len(wire)
}

// Never reflect malformed queries, responses or non-query operations back to
// the local listener.
func parseDNSMessage(wire []byte, response bool) (*dns.Msg, bool) {
	if !validDNSFrame(wire) {
		return nil, false
	}
	var m dns.Msg
	if err := m.Unpack(wire); err != nil || m.Response != response || m.Opcode != dns.OpcodeQuery || len(m.Question) != 1 {
		return nil, false
	}
	if !response && (m.Truncated || m.Authoritative || m.RecursionAvailable || m.Rcode != dns.RcodeSuccess ||
		len(m.Answer) != 0 || m.Question[0].Qtype == 0 || m.Question[0].Qclass == 0) {
		return nil, false
	}
	return &m, true
}

func matchesDNSQuestion(request *dns.Msg, wire []byte) bool {
	reply, ok := parseDNSMessage(wire, true)
	if !ok || reply.Id != request.Id {
		return false
	}
	q, a := request.Question[0], reply.Question[0]
	return a.Qtype == q.Qtype && a.Qclass == q.Qclass && dns.CanonicalName(a.Name) == dns.CanonicalName(q.Name)
}

// Only a matching reply can leave the forwarder. If the proxy is offline,
// construct a fresh SERVFAIL with the original ID and question, without EDNS
// options, credentials, upstream errors or unrelated resource records.
func (f *dnsForwarder) exchange(ctx context.Context, query []byte) ([]byte, error) {
	request, ok := parseDNSMessage(query, false)
	if !ok {
		return nil, errors.New("invalid DNS query")
	}
	for _, resolver := range f.resolvers {
		if ctx.Err() != nil {
			break
		}
		reply, err := f.exchangeWith(ctx, resolver, query)
		if err == nil && matchesDNSQuestion(request, reply) {
			return reply, nil
		}
	}
	failure := new(dns.Msg).SetRcode(request, dns.RcodeServerFailure)
	failure.RecursionAvailable = true
	return failure.Pack()
}

func (f *dnsForwarder) exchangeWith(ctx context.Context, resolver string, query []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, f.timeout)
	defer cancel()
	conn, err := f.dialer.Dial(ctx, resolver)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(f.timeout)); err != nil {
		return nil, err
	}
	if err := writeFrame(conn, query); err != nil {
		return nil, err
	}
	return readFrame(conn)
}

// A DNS-over-TCP frame is the message behind its 16-bit length.
func readFrame(r io.Reader) ([]byte, error) {
	var head [2]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return nil, fmt.Errorf("read dns frame: %w", err)
	}
	frame := make([]byte, binary.BigEndian.Uint16(head[:]))
	if _, err := io.ReadFull(r, frame); err != nil {
		return nil, fmt.Errorf("read dns frame: %w", err)
	}
	return frame, nil
}

func writeFrame(w io.Writer, frame []byte) error {
	if len(frame) > 65535 {
		return errors.New("dns frame is too long")
	}
	head := []byte{byte(len(frame) >> 8), byte(len(frame))}
	if _, err := w.Write(head); err != nil {
		return fmt.Errorf("write dns frame: %w", err)
	}
	if _, err := w.Write(frame); err != nil {
		return fmt.Errorf("write dns frame: %w", err)
	}
	return nil
}
