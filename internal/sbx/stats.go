package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Stats is the overview's resource panel of a running sandbox: how busy its
// CPU is, how much memory it uses, how much its network interface carried and
// how much left through the sandbox proxy in each direction. The totals grow
// from the start; the page turns two samples into rates.
type Stats struct {
	ResourceScope     string  `json:"resource_scope,omitempty"` // Scope of Linux CPU and memory counters.
	ProxySampled      bool    `json:"proxy_sampled"`
	Running           bool    `json:"running"`
	CPU               float64 `json:"cpu"` // percent of all cores, 0..100
	MemUsedMB         uint64  `json:"mem_used_mb"`
	MemTotalMB        uint64  `json:"mem_total_mb"`
	DiskUsedMB        uint64  `json:"disk_used_mb"`
	DiskTotalMB       uint64  `json:"disk_total_mb"`
	ActiveConnections *int    `json:"active_connections"` // nil when no verified connection list was available
	GuestRxBytes      uint64  `json:"guest_rx_bytes"`
	GuestTxBytes      uint64  `json:"guest_tx_bytes"`
	ProxyDownBytes    uint64  `json:"proxy_down_bytes"`
	ProxyUpBytes      uint64  `json:"proxy_up_bytes"`
}

// WSL distributions share a kernel. Each Lima guest has its own kernel.
// Disk counters always refer to the filesystem containing /workspace.
func guestResourceScope() string {
	if usesLima {
		return "lima_vm"
	}
	return "wsl_shared"
}

// guestStatsScript samples the guest once a second apart for the CPU and
// prints key=value lines. Interfaces of containers and the loopback are
// left out: a sandbox's traffic leaves through its first interface.
const guestStatsScript = `first=$(head -n 1 /proc/stat)
sleep 1
echo "cpu_first=$first"
echo "cpu_second=$(head -n 1 /proc/stat)"
grep -E '^(MemTotal|MemAvailable):' /proc/meminfo | tr -d ' ' | sed 's/:/=/'
LC_ALL=C df -k --output=size,used -- /workspace 2>/dev/null | awk 'NR==2 && NF==2 {print "disk_total_kb=" $1; print "disk_used_kb=" $2}'
awk '$1 !~ /^(lo|docker|veth|br-)/ && $1 ~ /:/ {sub(":", "", $1); print "iface_rx_" $1 "=" $2; print "iface_tx_" $1 "=" $10}' /proc/net/dev
`

// GuestStats reads the resource counters of a running distribution.
func (r *Runtime) GuestStats(sb *Sandbox) (Stats, error) {
	if sb.webOnly() {
		return Stats{}, errFullSandboxRequired
	}
	if r.guestStatsHook != nil {
		return r.guestStatsHook(sb)
	}
	// A stale running flag in the database must not wake a stopped distro.
	ctx, cancel := context.WithTimeout(context.Background(), guestQueryBudget)
	defer cancel()
	running, err := r.preflightRunning(ctx, sb)
	if err != nil || !running {
		return Stats{}, err
	}
	out, _, err := r.resourceScript(ctx, sb, guestStatsScript)
	if err != nil {
		return Stats{}, fmt.Errorf("sbx: read guest stats: %w", err)
	}
	return parseGuestStats(out)
}

func parseGuestStats(out string) (Stats, error) {
	st := Stats{Running: true, ResourceScope: guestResourceScope()}
	fields := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok {
			fields[key] = strings.TrimSpace(value)
		}
	}
	counters := func(cpu string) (total, idle uint64, ok bool) {
		parts := strings.Fields(cpu)
		if len(parts) < 5 || parts[0] != "cpu" {
			return 0, 0, false
		}
		// Linux includes guest and guest_nice in user and nice already.
		for i, f := range parts[1:min(len(parts), 9)] {
			n, err := strconv.ParseUint(f, 10, 64)
			if err != nil || n > math.MaxUint64-total {
				return 0, 0, false
			}
			total += n
			if i == 3 || i == 4 {
				idle += n
			}
		}
		return total, idle, true
	}
	t1, i1, firstOK := counters(fields["cpu_first"])
	t2, i2, secondOK := counters(fields["cpu_second"])
	if !firstOK || !secondOK || t2 <= t1 || i2 < i1 || i2-i1 > t2-t1 {
		return Stats{}, errors.New("sbx: guest reported no CPU counters")
	}
	st.CPU = float64((t2-t1)-(i2-i1)) / float64(t2-t1) * 100
	total, totalErr := strconv.ParseUint(fields["disk_total_kb"], 10, 64)
	used, usedErr := strconv.ParseUint(fields["disk_used_kb"], 10, 64)
	if totalErr == nil && usedErr == nil && used <= total {
		st.DiskTotalMB, st.DiskUsedMB = total/1024, used/1024
	}
	mem, memErr := strconv.ParseUint(strings.TrimSuffix(fields["MemTotal"], "kB"), 10, 64)
	avail, availErr := strconv.ParseUint(strings.TrimSuffix(fields["MemAvailable"], "kB"), 10, 64)
	if memErr == nil && availErr == nil && mem >= avail && strings.HasSuffix(fields["MemTotal"], "kB") && strings.HasSuffix(fields["MemAvailable"], "kB") {
		st.MemUsedMB, st.MemTotalMB = (mem-avail)/1024, mem/1024
	}
	for key, value := range fields {
		n, _ := strconv.ParseUint(value, 10, 64)
		if strings.HasPrefix(key, "iface_rx_") && n > st.GuestRxBytes {
			st.GuestRxBytes = n
		}
		if strings.HasPrefix(key, "iface_tx_") && n > st.GuestTxBytes {
			st.GuestTxBytes = n
		}
	}
	return st, nil
}

// clashConnections is what sing-box's control API reports for a proxy.
type clashConnections struct {
	DownloadTotal *uint64         `json:"downloadTotal"`
	UploadTotal   *uint64         `json:"uploadTotal"`
	Connections   json.RawMessage `json:"connections"`
}

// readClashTotals 读宿主代理控制口的累计上下行。代理没在跑、端口不对、答得不像
// 都当没读到。两种内核均要求对应沙箱的控制口令。
func readClashTotals(port int, secret string) (upload, download uint64, ok bool) {
	upload, download, _, ok = readClashSample(port, secret)
	return
}

func readClashSample(port int, secret string) (upload, download uint64, active *int, ok bool) {
	request, err := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/connections", port), nil)
	if err != nil {
		return 0, 0, nil, false
	}
	if secret != "" {
		request.Header.Set("Authorization", "Bearer "+secret)
	}
	client := controllerClient(2 * time.Second)
	res, err := client.Do(request)
	if err != nil {
		return 0, 0, nil, false
	}
	defer res.Body.Close()
	var c clashConnections
	if res.StatusCode != http.StatusOK {
		return 0, 0, nil, false
	}
	const maxSize = 8 << 20
	b, err := io.ReadAll(io.LimitReader(res.Body, maxSize+1))
	if err != nil || len(b) > maxSize || json.Unmarshal(b, &c) != nil || c.UploadTotal == nil || c.DownloadTotal == nil || *c.DownloadTotal > math.MaxInt64 || *c.UploadTotal > math.MaxInt64 {
		return 0, 0, nil, false
	}
	return *c.UploadTotal, *c.DownloadTotal, activeConnectionCount(c.Connections), true
}

// Ignore metadata and destinations. A missing, null or malformed list
// cannot establish zero connections, even when both byte counters are valid.
func activeConnectionCount(raw json.RawMessage) *int {
	var rows []connectionRow
	if json.Unmarshal(raw, &rows) != nil || rows == nil {
		return nil
	}
	n := len(rows)
	return &n
}

type connectionRow struct{}

func (*connectionRow) UnmarshalJSON(b []byte) error {
	if len(b) == 0 || b[0] != '{' {
		return errors.New("invalid controller connection")
	}
	return nil
}

// Stats reads the resource panel of a sandbox. A sandbox that is not running
// reports zeroes.
func (s *Service) Stats(id string) (Stats, error) {
	sb, err := s.lookupSandbox(id)
	if err != nil {
		return Stats{}, err
	}
	if sb.webOnly() {
		return Stats{}, errFullSandboxRequired
	}
	if sb.Status != StatusRunning {
		return Stats{}, nil
	}
	// Stats is a read-only panel: a missing reservation means no proxy port
	// information, but it must not allocate or write ports.json. Corrupt
	// records remain a hard error instead of being silently overwritten.
	ports, err := s.Paths.LookupPorts(sb.ID)
	if err != nil && !errors.Is(err, ErrPortsNotAllocated) {
		return Stats{}, err
	}
	if errors.Is(err, ErrPortsNotAllocated) {
		ports = Ports{}
	}
	st, err := s.runtime.GuestStats(sb)
	if err != nil {
		return Stats{}, err
	}
	if st.Running {
		st.ProxyUpBytes, st.ProxyDownBytes, st.ActiveConnections, st.ProxySampled = s.sampleProxyStats(sb, ports)
	}
	return st, nil
}
