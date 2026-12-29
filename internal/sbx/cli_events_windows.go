package sbx

import (
	"context"
	"encoding/xml"
	"fmt"
	"net/netip"
	"runtime"
	"strconv"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Corroboration only. A missing audit record never proves a connection
// was allowed and must not grant a firewall exception.
var (
	cliEventDLL  = windows.NewLazySystemDLL("wevtapi.dll")
	cliEvtQuery  = cliEventDLL.NewProc("EvtQuery")
	cliEvtNext   = cliEventDLL.NewProc("EvtNext")
	cliEvtRender = cliEventDLL.NewProc("EvtRender")
	cliEvtClose  = cliEventDLL.NewProc("EvtClose")
	cliEventSlot = make(chan struct{}, 1)
)

type cliDropWindow struct {
	source, host string
	port         int
	start, end   time.Time
}

func (w cliDropWindow) query() string {
	source, e1 := netip.ParseAddr(w.source)
	host, e2 := netip.ParseAddr(w.host)
	if e1 != nil || e2 != nil || !source.Is4() || !host.Is4() || source == host ||
		!source.IsPrivate() || !host.IsPrivate() || w.port < 1 || w.port > 65535 ||
		w.start.IsZero() || !w.end.After(w.start) || w.end.Sub(w.start) > 30*time.Second {
		return ""
	}
	// Filter inside Windows. Never enumerate unrelated Security events.
	const stamp = "2006-01-02T15:04:05.000Z"
	return fmt.Sprintf("*[System[Provider[@Name='Microsoft-Windows-Security-Auditing'] and (EventID=5152 or EventID=5157) and TimeCreated[@SystemTime >= '%s' and @SystemTime <= '%s']] and EventData[Data[@Name='SourceAddress']='%s' and Data[@Name='DestAddress']='%s' and Data[@Name='DestPort']='%d' and Data[@Name='Protocol']='6']]",
		w.start.UTC().Format(stamp), w.end.UTC().Add(time.Millisecond).Format(stamp), source, host, w.port)
}

func (w cliDropWindow) parse(raw string) cliEventEvidence {
	var evt struct {
		ID       int `xml:"System>EventID"`
		Provider struct {
			Name string `xml:"Name,attr"`
		} `xml:"System>Provider"`
		Time struct {
			Stamp string `xml:"SystemTime,attr"`
		} `xml:"System>TimeCreated"`
		Data []struct {
			Name  string `xml:"Name,attr"`
			Value string `xml:",chardata"`
		} `xml:"EventData>Data"`
	}
	if xml.Unmarshal([]byte(raw), &evt) != nil || evt.Provider.Name != "Microsoft-Windows-Security-Auditing" || (evt.ID != 5152 && evt.ID != 5157) {
		return cliEventEvidence{}
	}
	when, err := time.Parse(time.RFC3339Nano, evt.Time.Stamp)
	if err != nil || when.Before(w.start) || when.After(w.end) {
		return cliEventEvidence{}
	}
	values := map[string]string{}
	for _, pair := range evt.Data {
		if _, duplicate := values[pair.Name]; duplicate {
			return cliEventEvidence{}
		}
		values[pair.Name] = pair.Value
	}
	if values["SourceAddress"] != w.source || values["DestAddress"] != w.host || values["DestPort"] != strconv.Itoa(w.port) || values["Protocol"] != "6" {
		return cliEventEvidence{}
	}
	// FilterOrigin can contain arbitrary names. Publish only known categories.
	msg := fmt.Sprintf("检测期间，Windows 筛选平台记录了相同来源和目标端口的 TCP 拦截（事件 %d）。", evt.ID)
	switch values["FilterOrigin"] {
	case "Quarantine Default":
		msg += "记录显示接口临时隔离。"
	case "Query User Default":
		msg += "记录显示系统询问应用入站权限时使用的默认阻止策略。"
	case "Boot Time Default":
		msg += "记录显示系统启动期间的默认阻止策略。"
	}
	return cliEventEvidence{true, msg}
}

func cliDropEvidence(ctx context.Context, source string, spec GuestProxySpec, start, end time.Time) cliEventEvidence {
	w := cliDropWindow{source, spec.Host, spec.Port, start, end}
	query := w.query()
	if query == "" || ctx.Err() != nil {
		return cliEventEvidence{text: "没有可与审计记录比对的有效探测时间或地址。"}
	}
	select {
	case cliEventSlot <- struct{}{}:
	default:
		return cliEventEvidence{text: "上一次拦截记录查询尚未结束。"}
	}
	run, cancel := context.WithTimeout(ctx, 1800*time.Millisecond)
	defer cancel()
	result := make(chan cliEventEvidence, 1)
	go func() {
		defer func() { <-cliEventSlot }()
		result <- w.lookup(run, query)
	}()
	select {
	case e := <-result:
		return e
	case <-run.Done():
		return cliEventEvidence{text: "拦截记录查询超时或已取消。"}
	}
}

func (w cliDropWindow) lookup(ctx context.Context, query string) cliEventEvidence {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	path, _ := windows.UTF16PtrFromString("Security")
	filter, _ := windows.UTF16PtrFromString(query)
	h, _, err := cliEvtQuery.Call(0, uintptr(unsafe.Pointer(path)), uintptr(unsafe.Pointer(filter)), 0x201) // channel, newest first
	if h == 0 {
		if err == windows.ERROR_ACCESS_DENIED {
			return cliEventEvidence{text: "当前账户无权读安全审计，无法确认是否有丢包事件。这项权限与读取防火墙规则分开。"}
		}
		return cliEventEvidence{text: fmt.Sprintf("安全审计查询未完成（%v）。", err)}
	}
	defer cliEvtClose.Call(h)
	for i := 0; i < 8 && ctx.Err() == nil; i++ {
		var handle uintptr
		var count uint32
		ok, _, err := cliEvtNext.Call(h, 1, uintptr(unsafe.Pointer(&handle)), 250, 0, uintptr(unsafe.Pointer(&count)))
		if ok == 0 && err == windows.ERROR_NO_MORE_ITEMS && i == 0 {
			return cliEventEvidence{text: "未查到探测期间匹配的 5152/5157 记录。未开启审计时也会如此。"}
		}
		if ok == 0 || count != 1 || handle == 0 {
			break
		}
		buf := make([]uint16, 32768)
		var used, n uint32
		ok, _, _ = cliEvtRender.Call(0, handle, 1, uintptr(2*len(buf)), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&n)))
		cliEvtClose.Call(handle)
		if ok != 0 && used > 0 && used <= uint32(len(buf))*2 {
			if evidence := w.parse(windows.UTF16ToString(buf)); evidence.matched {
				return evidence
			}
		}
	}
	return cliEventEvidence{text: "本次没有可确认的安全审计结果。"}
}
