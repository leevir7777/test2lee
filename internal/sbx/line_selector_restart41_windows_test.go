//go:build windows

package sbx

import (
	"context"
	"errors"
	"fmt"
	"net"
	"testing"
	"time"
)

func TestSelector41ListenerDrain(t *testing.T) {
	for _, scenario := range []string{"delayed", "canceled", "occupied", "replaced"} {
		t.Run(scenario, func(t *testing.T) {
			f := selector40(t)
			c, _ := f.transaction()
			owner, err := c.owner()
			r34must(t, err)
			r34must(t, c.stop(t.Context(), owner))
			ln, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", f.ports.BrowserSocks))
			r34must(t, err)
			defer ln.Close()
			if _, err = c.owner(); err != errLinePortsBusy {
				t.Fatal("vacant while browser port was still listening")
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			released := make(chan struct{})
			switch scenario {
			case "delayed":
				time.AfterFunc(110*time.Millisecond, func() { close(released); _ = ln.Close() })
			case "canceled":
				time.AfterFunc(70*time.Millisecond, cancel)
			case "replaced":
				f.publish(f.sb, 900001)
			}
			err = c.waitVacant(ctx)
			switch scenario {
			case "delayed":
				r34must(t, err)
				select {
				case <-released:
				default:
					t.Fatal("continued before release")
				}
			case "canceled":
				if !errors.Is(err, context.Canceled) {
					t.Fatal("ignored cancellation")
				}
			case "occupied":
				if err != errLinePortsBusy {
					t.Fatal("unconfirmed release")
				}
			case "replaced":
				if err != ErrProxyIdentityUnknown || f.main != 900001 {
					t.Fatal("replacement was not protected")
				}
			}
			if len(f.kills) != 1 || f.kills[0] != owner.main.PID {
				t.Fatal("unexpected stop")
			}
		})
	}
}
