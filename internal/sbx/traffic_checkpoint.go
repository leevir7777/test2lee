package sbx

import (
	"database/sql"
	"encoding/json"
	"errors"
	"math"
	"time"
)

// Counters belong to a controller process, not to a window or an API client.
// Persist the cursor with the bucket so a second workbench cannot count the
// same bytes twice. No address, credentials or connection data are retained.
type trafficInstance struct {
	PID       int
	StartedMS int64
}
type trafficCheckpoint struct {
	Instance     trafficInstance
	Route        string
	Up, Down     uint64
	ObservedNS   int64
	PendingReset *trafficReading
}

type trafficReading struct{ Up, Down uint64 }

var errTrafficSampleOld = errors.New("忽略过期的代理流量采样")
var errTrafficResetPending = errors.New("代理流量计数器下降，等待下一次独立采样确认")

func trafficCheckpointKey(id string) string { return "traffic-checkpoint:" + id }

func (s *Service) trafficInstance(sb *Sandbox, kernel string) (trafficInstance, bool) {
	dir := s.Paths.BrowserDir(sb.ID)
	pidFile := clashPIDPath(dir)
	if kernel == KernelSingbox {
		pidFile = proxyPIDPath(dir)
	}
	rec, err := readProxyPIDRecord(pidFile)
	if err != nil || rec == nil || rec.SandboxID != sb.ID || rec.Generation != proxyGeneration(sb) || rec.PID <= 0 {
		return trafficInstance{}, false
	}
	started := rec.ProcessCreatedAtMS
	if started <= 0 {
		started = processCreationMS(rec.PID)
	}
	if started <= 0 {
		if t, e := time.Parse(time.RFC3339Nano, rec.StartedAt); e == nil {
			started = t.UnixMilli()
		}
	}
	return trafficInstance{PID: rec.PID, StartedMS: started}, started > 0
}

// Never treat an unavailable controller as a zero reading. Snapshot the
// controller identity on both sides of the read to reject mid-sample restarts.
func (s *Service) sampleProxyTraffic(sb *Sandbox, ports Ports) (up, down uint64, ok bool) {
	up, down, _, ok = s.sampleProxyStats(sb, ports)
	return
}

// Connections are observed in the same verified snapshot as the totals.
// Only the totals go through the persistent checkpoint.
func (s *Service) sampleProxyStats(sb *Sandbox, ports Ports) (up, down uint64, active *int, ok bool) {
	if s == nil || s.Store == nil || sb == nil || sb.Status != StatusRunning || ports.ClashAPI <= 0 {
		return
	}
	kernel := s.kernel(sb)
	before, found := s.trafficInstance(sb, kernel)
	if !found || s.verifyLaunchRoute(sb, ports) != nil || !s.proxyIdentityMatches(ports, sb, kernel) {
		return
	}
	started := time.Now()
	up, down, active, ok = readClashSample(ports.ClashAPI, clashSecret(sb))
	observed := time.Now()
	if !ok {
		return
	}
	after, found := s.trafficInstance(sb, kernel)
	if !found || after != before || kernel != s.kernel(sb) || !s.proxyIdentityMatches(ports, sb, kernel) {
		return 0, 0, nil, false
	}
	if kernel == KernelClash {
		name, err := ClashSelected(ports, clashSecret(sb))
		if err != nil || name == "" || name != s.clashNameOf(sb, sb.CustomEgressID) {
			return 0, 0, nil, false
		}
	}
	if err := s.recordProxyTrafficAt(sb, up, down, before, started, observed); err != nil {
		return 0, 0, nil, false
	}
	return
}

func (s *Service) flushProxyTraffic(sb *Sandbox) {
	if sb == nil || sb.Status != StatusRunning {
		return
	}
	if p, err := s.Paths.LookupPorts(sb.ID); err == nil {
		s.sampleProxyTraffic(sb, p)
	}
}

func (s *Service) recordProxyTraffic(sb *Sandbox, up, down uint64, proc trafficInstance) error {
	at := time.Now()
	return s.recordProxyTrafficAt(sb, up, down, proc, at, at)
}

func (s *Service) recordProxyTrafficAt(sb *Sandbox, up, down uint64, proc trafficInstance, started, observed time.Time) error {
	if sb == nil || proc.PID <= 0 || proc.StartedMS <= 0 || up > math.MaxInt64 || down > math.MaxInt64 || observed.Before(started) {
		return errors.New("代理计数或进程信息无效")
	}
	db := s.Store
	if err := db.beginStateWrite(); err != nil {
		return err
	}
	defer db.endStateWrite()
	tx, err := db.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	key := trafficCheckpointKey(sb.ID)
	// Acquire a SQLite write reservation before reading the shared baseline.
	if _, err = tx.Exec("INSERT OR IGNORE INTO settings(key,value) VALUES (?, '')", key); err != nil {
		return err
	}
	var active, raw string
	if err = tx.QueryRow("SELECT custom_egress_id FROM sandboxes WHERE id=?", sb.ID).Scan(&active); err != nil {
		return err
	}
	if active != sb.CustomEgressID {
		return ErrLineRevisionConflict
	}
	if err = tx.QueryRow("SELECT value FROM settings WHERE key=?", key).Scan(&raw); err != nil {
		return err
	}
	cur := trafficCheckpoint{Instance: proc, Route: active, Up: up, Down: down, ObservedNS: observed.UnixNano()}
	du, dd := up, down
	var sampleErr error
	if raw != "" {
		var prev trafficCheckpoint
		if err = json.Unmarshal([]byte(raw), &prev); err != nil || prev.Instance.StartedMS <= 0 || prev.Instance.PID <= 0 {
			return errors.New("代理流量基线损坏，已停止本次记账")
		}
		if proc.StartedMS < prev.Instance.StartedMS || (proc.StartedMS == prev.Instance.StartedMS && proc.PID != prev.Instance.PID) {
			return errors.New("代理进程已更新")
		}
		if proc == prev.Instance {
			if prev.Route == active && prev.Up == up && prev.Down == down && prev.PendingReset == nil {
				return nil
			}
			// Overlapping requests have no reliable order. In particular, a
			// delayed pre-reset high reading must never replay historical bytes.
			if started.UnixNano() < prev.ObservedNS {
				return errTrafficSampleOld
			}
			switch {
			case prev.Route != active:
				// No reliable owner for bytes in a hot-switch gap.
				du, dd = 0, 0
			case up >= prev.Up && down >= prev.Down:
				// A transient zero followed by the old series is not a reset.
				du, dd = up-prev.Up, down-prev.Down
			case prev.PendingReset != nil && up >= prev.PendingReset.Up && down >= prev.PendingReset.Down &&
				(up > prev.PendingReset.Up || down > prev.PendingReset.Down):
				// Two independent readings show a new rising series. Charge
				// only growth since the first low sample, never the unknown gap.
				du, dd = up-prev.PendingReset.Up, down-prev.PendingReset.Down
			case up <= prev.Up && down <= prev.Down:
				cur.Up, cur.Down = prev.Up, prev.Down
				cur.PendingReset = &trafficReading{up, down}
				du, dd, sampleErr = 0, 0, errTrafficResetPending
			default:
				return errTrafficSampleOld
			}
		}
	} else {
		// An upgrade can encounter pre-existing totals with no durable cursor.
		// Establish a baseline once instead of charging the entire process again.
		var prior bool
		if err = tx.QueryRow("SELECT EXISTS(SELECT 1 FROM egress_traffic_buckets WHERE sandbox_id=?)", sb.ID).Scan(&prior); err != nil {
			return err
		}
		if prior {
			du, dd = 0, 0
		}
	}
	// The controller supplies cumulative counts without per-byte timestamps.
	// Attribute growth to the read, not a later database commit or lock wait.
	if err = writeTrafficBucket(tx, sb.ID, active, trafficDayAt(sb, observed), du, dd); err != nil {
		return err
	}
	b, err := json.Marshal(cur)
	if err != nil {
		return err
	}
	if _, err = tx.Exec("UPDATE settings SET value=?,updated_at=? WHERE key=?", string(b), now(), key); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return sampleErr
}

type trafficWriter interface {
	Exec(string, ...any) (sql.Result, error)
}
