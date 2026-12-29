package sbx

// cdp_tz.go applies the sandbox's chosen IANA timezone to every page of the
// sandbox browser through the Chrome DevTools Protocol
// (Emulation.setTimezoneOverride). The fingerprint engine has no command line
// switch for timezone on Windows, so this is what makes
// Intl.DateTimeFormat().resolvedOptions().timeZone and new Date() report the
// selected country's zone.

import (
	"encoding/json"
	"fmt"
	"sync"
	"time"
)

type browserTransport interface {
	ReadMessage() (int, []byte, error)
	WriteJSON(any) error
	Close() error
}
type tzReply struct {
	result json.RawMessage
	code   int
}
type tzPage struct {
	resumeBlank                bool
	startupErr                 error
	mu                         sync.Mutex
	timezone, locale           string
	targetID, kind, initialURL string
}
type tzCDP struct {
	ready   chan struct{}
	done    chan struct{}
	pages   map[string]*tzPage
	mu      sync.Mutex
	ws      browserTransport
	nextID  int
	pending map[int]chan tzReply
	closed  bool
	key     string
	tz      string
	locale  string
}

func (s *tzCDP) update(tz, locale string) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return fmt.Errorf("sbx: browser closed")
	}
	s.tz, s.locale = firstNonEmpty(tz, s.tz), firstNonEmpty(locale, s.locale)
	pages := make(map[string]*tzPage, len(s.pages))
	for id, page := range s.pages {
		pages[id] = page
	}
	s.mu.Unlock()
	results := make(chan error, len(pages))
	for id, page := range pages {
		go func() { results <- s.applyToSession(id, page) }()
	}
	var first error
	for range pages {
		if err := <-results; err != nil && first == nil {
			first = err
		}
	}
	return first
}

func (s *tzCDP) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

func (s *tzCDP) close() {
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		s.ws.Close()
	}
	s.mu.Unlock()
}

func (s *tzCDP) readLoop() {
	defer close(s.done)
	for {
		_, data, err := s.ws.ReadMessage()
		if err != nil {
			s.mu.Lock()
			s.closed = true
			for id, ch := range s.pending {
				close(ch)
				delete(s.pending, id)
			}
			s.mu.Unlock()
			s.ws.Close()
			return
		}
		var msg struct {
			ID     int                 `json:"id"`
			Result json.RawMessage     `json:"result"`
			Error  *struct{ Code int } `json:"error"`
			Method string              `json:"method"`
			Params json.RawMessage     `json:"params"`
		}
		if json.Unmarshal(data, &msg) != nil {
			continue
		}
		if msg.ID != 0 {
			s.mu.Lock()
			ch := s.pending[msg.ID]
			delete(s.pending, msg.ID)
			s.mu.Unlock()
			if ch != nil {
				var reply tzReply
				if msg.Error != nil {
					reply.code = msg.Error.Code
				} else {
					reply.result = msg.Result
				}
				ch <- reply
			}
			continue
		}
		if msg.Method == "Target.attachedToTarget" || msg.Method == "Target.detachedFromTarget" {
			var p struct {
				SessionID  string `json:"sessionId"`
				Waiting    bool   `json:"waitingForDebugger"`
				TargetInfo struct {
					TargetID, Type, URL string
				} `json:"targetInfo"`
			}
			if json.Unmarshal(msg.Params, &p) != nil || p.SessionID == "" {
				continue
			}
			if msg.Method == "Target.detachedFromTarget" {
				s.mu.Lock()
				delete(s.pages, p.SessionID)
				s.mu.Unlock()
				continue
			}
			page := &tzPage{targetID: p.TargetInfo.TargetID, kind: p.TargetInfo.Type, initialURL: p.TargetInfo.URL}
			complete := s.beginPageAttach(p.SessionID, page, p.Waiting)
			go complete()
		}
	}
}

// A target created with a URL can run its first inline script even when
// Chromium reported waitingForDebugger. Send the settings in this dispatch,
// before yielding to another goroutine. Only the receipts must run elsewhere
// because the dispatch loop itself reads their replies.
func (s *tzCDP) beginPageAttach(id string, page *tzPage, waiting bool) func() {
	early := waiting && page.kind == "page" && page.initialURL == "about:blank"
	page.resumeBlank = early
	// Lock before publishing this new page. A concurrent settings update or
	// startup navigation must see the result of its first commands.
	page.mu.Lock()
	s.mu.Lock()
	s.pages[id] = page
	s.mu.Unlock()
	finish := s.beginPageSettings(id, page)
	return func() {
		if !early {
			defer s.sendSession(id, "Runtime.runIfWaitingForDebugger", nil)
		}
		defer page.mu.Unlock()
		_ = finish()
	}
}

func (s *tzCDP) send(method string, params any) json.RawMessage {
	return s.sendSession("", method, params)
}

func (s *tzCDP) sendSession(sessionID, method string, params any) json.RawMessage {
	return s.queue(sessionID, method, params)()
}

// Send both settings before waiting for a renderer round-trip. A newly
// attached target can begin navigation before the first reply returns.
func (s *tzCDP) queue(sessionID, method string, params any) func() json.RawMessage {
	wait, _ := s.enqueue(sessionID, method, params)
	return wait
}

func (s *tzCDP) enqueue(sessionID, method string, params any) (func() json.RawMessage, error) {
	wait, err := s.request(sessionID, method, params)
	return func() json.RawMessage { v, _ := wait(time.Now().Add(2500 * time.Millisecond)); return v }, err
}

// Only the command and numeric rejection code are retained. CDP error
// messages can include page or profile details.
func (s *tzCDP) request(sessionID, method string, params any) (func(time.Time) (json.RawMessage, error), error) {
	failed := func(time.Time) (json.RawMessage, error) { return nil, fmt.Errorf("%s write failed", method) }
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return failed, fmt.Errorf("sbx: browser closed")
	}
	s.nextID++
	id := s.nextID
	ch := make(chan tzReply, 1)
	s.pending[id] = ch
	msg := map[string]any{"id": id, "method": method}
	if params != nil {
		msg["params"] = params
	}
	if sessionID != "" {
		msg["sessionId"] = sessionID
	}
	if d, ok := s.ws.(interface{ SetWriteDeadline(time.Time) error }); ok {
		_ = d.SetWriteDeadline(time.Now().Add(2 * time.Second))
	}
	err := s.ws.WriteJSON(msg)
	s.mu.Unlock()
	if err != nil {
		s.mu.Lock()
		delete(s.pending, id)
		s.mu.Unlock()
		return failed, err
	}
	return func(until time.Time) (json.RawMessage, error) {
		timer := time.NewTimer(max(0, time.Until(until)))
		defer timer.Stop()
		select {
		case reply, ok := <-ch:
			if !ok {
				return nil, fmt.Errorf("%s disconnected", method)
			}
			if len(reply.result) == 0 || string(reply.result) == "null" {
				return nil, fmt.Errorf("%s rejected (%d)", method, reply.code)
			}
			return reply.result, nil
		case <-timer.C:
			s.mu.Lock()
			delete(s.pending, id)
			s.mu.Unlock()
			return nil, fmt.Errorf("%s timeout", method)
		}
	}, nil
}

func (s *tzCDP) applyToSession(id string, page *tzPage) error {
	page.mu.Lock()
	defer page.mu.Unlock()
	return s.beginPageSettings(id, page)()
}

// The caller holds page.mu until the returned completion has run. The
// deadline starts at dispatch, so a late waiter cannot extend it.
func (s *tzCDP) beginPageSettings(id string, page *tzPage) func() error {
	s.mu.Lock()
	tz, locale, active := s.tz, s.locale, s.pages[id] == page
	s.mu.Unlock()
	if !active {
		return func() error { return nil }
	}
	if page.startupErr != nil {
		return func() error { return page.startupErr }
	}
	blank := page.kind == "page" && (page.initialURL == "" || page.initialURL == "about:blank")
	window := 2500 * time.Millisecond
	if blank {
		window = 8 * time.Second
	}
	until := time.Now().Add(window)
	type receipt struct {
		wait  func(time.Time) (json.RawMessage, error)
		dest  *string
		value string
	}
	var sent []receipt
	send := func(method string, params any, dest *string, value string) {
		wait, _ := s.request(id, method, params)
		sent = append(sent, receipt{wait, dest, value})
	}
	if locale != "" && locale != page.locale {
		send("Emulation.setLocaleOverride", map[string]any{"locale": locale}, &page.locale, locale)
	}
	if tz != "" && tz != page.timezone {
		send("Emulation.setTimezoneOverride", map[string]any{"timezoneId": tz}, &page.timezone, tz)
	}
	// Only an explicitly paused about:blank target may need to resume
	// before replying. Both settings are already queued on the same socket.
	// Loading any requested URL still requires all three replies.
	if page.resumeBlank {
		page.resumeBlank = false
		send("Runtime.runIfWaitingForDebugger", nil, nil, "")
	}
	return func() error {
		var first error
		for _, op := range sent {
			_, err := op.wait(until)
			if err != nil {
				if first == nil {
					first = err
				}
				continue
			}
			if op.dest != nil {
				*op.dest = op.value
			}
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.pages[id] != page {
			return nil
		}
		if first != nil {
			if blank && s.key == "" {
				page.startupErr = first
			}
			return first
		}
		if locale != page.locale || tz != page.timezone {
			return fmt.Errorf("sbx: browser did not apply locale or timezone")
		}
		return nil
	}
}

func (s *tzCDP) applyInitial() error {
	// Auto-attach includes existing pages. Explicit attachToTarget would
	// install two competing sessions per renderer.
	filter := []map[string]any{{"type": "page"}, {"type": "webview"}, {"type": "iframe"}, {"exclude": true}}
	wait, err := s.request("", "Target.setAutoAttach", map[string]any{"autoAttach": true, "waitForDebuggerOnStart": true, "flatten": true, "filter": filter})
	if err != nil {
		return err
	}
	if _, err := wait(time.Now().Add(15 * time.Second)); err != nil {
		return fmt.Errorf("sbx: browser auto-attach failed")
	}
	return s.update("", "")
}
