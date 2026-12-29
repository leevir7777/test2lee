package sbx

// traffic.go 是 Code Sandbox 0.4.22 的 egresstraffic：宿主代理自己记着自启动以来
// 收发了多少字节，这里每隔几秒取一次累计值，与上一次相减，把差值按天记进
// egress_traffic_buckets。同一个出口上的沙箱共用一条线路，报表因此同时给出按出口
// 汇总的一行（"同一出口的沙箱共用流量"）。

import (
	"errors"
	"fmt"
	"math"
	"time"
)

// trafficRetentionDays 是分桶保留的天数。图表的时间范围不影响总计。
const trafficRetentionDays = 90

// TrafficBucket 是一天的流量：上行是沙箱发出去的字节，下行是沙箱收到的字节。
type TrafficBucket struct {
	Day       string `json:"day"`
	UpBytes   uint64 `json:"up_bytes"`
	DownBytes uint64 `json:"down_bytes"`
}

func (b TrafficBucket) add(up, down uint64) TrafficBucket {
	b.UpBytes += up
	b.DownBytes += down
	return b
}

// TrafficReport 是一个沙箱或一条出口的流量统计。
type TrafficReport struct {
	DayBasis  string          `json:"day_basis"`
	SandboxID string          `json:"sandbox_id,omitempty"`
	EgressID  string          `json:"egress_id"`
	Egress    string          `json:"egress"`
	Running   bool            `json:"running"`
	Today     TrafficBucket   `json:"today"`
	Total     TrafficBucket   `json:"total"`
	Days      []TrafficBucket `json:"days"`
	Shared    bool            `json:"shared"`
	Sandboxes int             `json:"sandboxes"`
	SampledAt string          `json:"sampled_at"`
}

// addTraffic 把一段增量记进当天、出口的分桶。
func (s *Store) addTraffic(sandboxID, egressID, day string, up, down uint64) error {
	return writeTrafficBucket(s.db, sandboxID, egressID, day, up, down)
}
func writeTrafficBucket(db trafficWriter, sandboxID, egressID, day string, up, down uint64) error {
	if up == 0 && down == 0 {
		return nil
	}
	if up > math.MaxInt64 || down > math.MaxInt64 {
		return errors.New("流量计数超出可保存范围")
	}
	result, err := db.Exec(
		`INSERT INTO egress_traffic_buckets (sandbox_id, egress_id, bucket_day, up_bytes, down_bytes, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?)
		 ON CONFLICT(sandbox_id, egress_id, bucket_day) DO UPDATE SET
		   up_bytes = up_bytes + excluded.up_bytes,
		   down_bytes = down_bytes + excluded.down_bytes,
		   updated_at = excluded.updated_at
		 WHERE up_bytes <= 9223372036854775807 - excluded.up_bytes
		   AND down_bytes <= 9223372036854775807 - excluded.down_bytes`,
		sandboxID, egressID, day, int64(up), int64(down), now())
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err == nil && n != 1 {
		return errors.New("流量分桶累计值超出可保存范围")
	}
	return err
}

// trafficBuckets 读出按天汇总的分桶，新的在后。
func (s *Store) trafficBuckets(where string, args ...any) ([]TrafficBucket, error) {
	rows, err := s.db.Query(
		`SELECT bucket_day, COALESCE(SUM(up_bytes), 0), COALESCE(SUM(down_bytes), 0)
		 FROM egress_traffic_buckets WHERE `+where+` GROUP BY bucket_day ORDER BY bucket_day`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TrafficBucket
	for rows.Next() {
		var b TrafficBucket
		var up, down int64
		if err := rows.Scan(&b.Day, &up, &down); err != nil {
			return nil, err
		}
		if up > 0 {
			b.UpBytes = uint64(up)
		}
		if down > 0 {
			b.DownBytes = uint64(down)
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// pruneTraffic 丢掉过期分桶，避免状态库随使用时间无限增长。
func (s *Store) pruneTraffic(before string) error {
	_, err := s.db.Exec(`DELETE FROM egress_traffic_buckets WHERE bucket_day < ?`, before)
	return err
}

// trafficDay 是记进分桶的那一天，按沙箱的时区算：用户看到的"今天"就是这个时区。
func trafficDay(sb *Sandbox) string {
	return trafficDayAt(sb, time.Now())
}

func trafficDayAt(sb *Sandbox, at time.Time) string {
	return at.In(usageLocation(sb)).Format(time.DateOnly)
}

// Traffic 是一个沙箱的流量统计：今天、总计和最近 7 天。
func (s *Service) Traffic(id string) (TrafficReport, error) {
	return s.TrafficDays(id, 7)
}

func validTrafficDays(days int) bool {
	return days == 1 || days == 7 || days == 15 || days == 30
}

// TrafficDays keeps the totals independent of the selected calendar window.
func (s *Service) TrafficDays(id string, days int) (TrafficReport, error) {
	return s.sandboxTrafficAt(id, days, time.Now())
}

func (s *Service) sandboxTrafficAt(id string, days int, at time.Time) (TrafficReport, error) {
	if !validTrafficDays(days) {
		return TrafficReport{}, fmt.Errorf("%w: days 只能是 1、7、15 或 30", ErrInvalid)
	}
	sb, err := s.get(id)
	if err != nil {
		return TrafficReport{}, err
	}
	buckets, err := s.Store.trafficBuckets("sandbox_id = ?", sb.ID)
	if err != nil {
		return TrafficReport{}, err
	}
	report := buildTrafficReport(trafficDayAt(sb, at), buckets, days)
	report.DayBasis = "sandbox_local"
	report.SandboxID, report.EgressID, report.Egress = sb.ID, sb.CustomEgressID, sb.EgressLabel
	report.Running = sb.Status == StatusRunning
	report.SampledAt = at.UTC().Format(time.RFC3339)
	report.Sandboxes = 1
	if sb.CustomEgressID != "" {
		// 一条出口上的沙箱共用这条线路，所以"共用"由用到它的沙箱数量决定。
		all, err := s.Store.ListSandboxes()
		if err == nil {
			n := 0
			for _, other := range all {
				if other.CustomEgressID == sb.CustomEgressID {
					n++
				}
			}
			report.Sandboxes, report.Shared = n, n > 1
		}
	}
	return report, nil
}

// EgressTraffic 是一条出口的流量统计：在它上面的沙箱一起算。
func (s *Service) EgressTraffic(egressID string) (TrafficReport, error) {
	return s.egressTrafficAt(egressID, time.Now())
}

func (s *Service) egressTrafficAt(egressID string, at time.Time) (TrafficReport, error) {
	egress, err := s.Store.GetEgress(egressID)
	if err != nil {
		return TrafficReport{}, fmt.Errorf("%w: egress %q", ErrNotFound, egressID)
	}
	buckets, today, err := s.Store.egressBucketsAt(egressID, at)
	if err != nil {
		return TrafficReport{}, err
	}
	report := buildTrafficReport(today, buckets, 7)
	report.DayBasis = "relative_sandbox_days"
	report.EgressID, report.Egress = egress.ID, egress.EgressLabel
	report.SampledAt = at.UTC().Format(time.RFC3339)
	all, err := s.Store.ListSandboxes()
	if err == nil {
		for _, sb := range all {
			if sb.CustomEgressID == egressID {
				report.Sandboxes++
				report.Running = report.Running || sb.Status == StatusRunning
			}
		}
	}
	report.Shared = report.Sandboxes > 1
	return report, nil
}

// The stored keys are local calendar dates, not UTC timestamps. Offset each
// zone's labels so each sandbox contributes its own "today", "yesterday", etc.
// Use the shared local date as the label when available, UTC otherwise. Do
// arithmetic on midnight UTC labels only, never on real 23/25-hour days.
func (s *Store) egressBucketsAt(id string, at time.Time) ([]TrafficBucket, string, error) {
	rows, err := s.db.Query(`SELECT b.bucket_day, COALESCE(s.timezone, ''), SUM(b.up_bytes), SUM(b.down_bytes)
		FROM egress_traffic_buckets b LEFT JOIN sandboxes s ON s.id = b.sandbox_id
		WHERE b.egress_id = ? GROUP BY b.bucket_day, s.timezone`, id)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	var buckets []TrafficBucket
	var dates []time.Time
	locals := map[string]time.Time{}
	var anchor time.Time
	for rows.Next() {
		var b TrafficBucket
		var zone string
		if err := rows.Scan(&b.Day, &zone, &b.UpBytes, &b.DownBytes); err != nil {
			return nil, "", err
		}
		local, ok := locals[zone]
		if !ok {
			local, err = time.Parse(time.DateOnly, trafficDayAt(&Sandbox{Timezone: zone}, at))
			if err != nil {
				return nil, "", err
			}
			locals[zone] = local
		}
		if anchor.IsZero() {
			anchor = local
		} else if anchor != local {
			anchor = at.UTC().Truncate(24 * time.Hour)
		}
		dates = append(dates, local)
		buckets = append(buckets, b)
	}
	if anchor.IsZero() {
		anchor = at.UTC().Truncate(24 * time.Hour)
	}
	for n := range buckets {
		if offset := anchor.Sub(dates[n]); offset != 0 {
			day, err := time.Parse(time.DateOnly, buckets[n].Day)
			if err != nil {
				return nil, "", err
			}
			buckets[n].Day = day.Add(offset).Format(time.DateOnly)
		}
	}
	return buckets, anchor.Format(time.DateOnly), rows.Err()
}

// buildTrafficReport 把按天的分桶整理成今天、总计和补齐了空白的序列。
func buildTrafficReport(today string, buckets []TrafficBucket, days int) TrafficReport {
	report := TrafficReport{Days: []TrafficBucket{}}
	report.Total = TrafficBucket{Day: today}
	byDay := map[string]TrafficBucket{}
	for _, b := range buckets {
		report.Total = report.Total.add(b.UpBytes, b.DownBytes)
		combined := byDay[b.Day].add(b.UpBytes, b.DownBytes)
		combined.Day = b.Day
		byDay[b.Day] = combined
	}
	report.Today = TrafficBucket{Day: today}
	if b, ok := byDay[today]; ok {
		report.Today = b
	}
	var order []string
	if t, err := time.Parse("2006-01-02", today); err == nil {
		for i := days - 1; i >= 0; i-- {
			order = append(order, t.AddDate(0, 0, -i).Format("2006-01-02"))
		}
	}
	for _, day := range order {
		b := TrafficBucket{Day: day}
		if filled, ok := byDay[day]; ok {
			b = filled
		}
		report.Days = append(report.Days, b)
	}
	return report
}
