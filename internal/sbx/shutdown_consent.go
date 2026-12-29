package sbx

import (
	"context"
	"fmt"
)

// The private callback can only be installed by a native desktop host.
// Browser-supplied JSON, query parameters and headers cannot supply consent.
type stopConfirmationKey struct{ browser bool }

func (s *Server) stopContext(ctx context.Context) context.Context {
	if s.desktop == nil {
		return ctx
	}
	for _, browser := range []bool{false, true} {
		parent := ctx
		ctx = context.WithValue(ctx, stopConfirmationKey{browser}, func(name string) bool {
			name = dialogLabel(name)
			d := Dialog{Kind: "confirm", English: s.dialogEnglish(), Title: "客户端仍在运行", Action: "强制结束", Text: fmt.Sprintf("「%s」的客户端或辅助进程仍在运行。强制结束已核实的相关进程可能丢失未保存的工作。是否继续？", name)}
			if d.English {
				d.Title = "Client still running"
				d.Action = "Force quit"
				d.Text = fmt.Sprintf("A client or helper for “%s” is still running. Force quit the verified processes? Unsaved work may be lost.", name)
			}
			if browser {
				if d.English {
					d.Title = "Browser still running"
				} else {
					d.Title = "浏览器仍在运行"
				}
			} else {
				d.Title = "Claude Desktop"
			}
			answer, err := s.askDialog(parent, d)
			return err == nil && answer.Accepted && parent.Err() == nil
		})
	}
	return ctx
}
