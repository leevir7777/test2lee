package sbx

import (
	"context"
	"errors"
	"fmt"
	"strings"

	ole "github.com/go-ole/go-ole"
	"github.com/go-ole/go-ole/oleutil"
)

// The Automation error may be DISP_E_EXCEPTION with WMI's HRESULT in
// EXCEPINFO. Neither its localized description nor the query is printable.
func cliOLECode(err error) uint32 {
	var failure *ole.OleError
	if !errors.As(err, &failure) {
		return 0
	}
	if info, ok := failure.SubError().(interface{ SCODE() uint32 }); ok && info.SCODE() != 0 {
		return info.SCODE()
	}
	return uint32(failure.Code())
}

func cliOLEIssue(err error) string {
	switch cliOLECode(err) {
	case 0x80070005, 0x80041003:
		return "denied"
	}
	return "read"
}

func cliInventoryMessage(decision string) string {
	if decision == "block-scoped" {
		return "入站阻止规则初筛匹配，另有账户或服务限制，尚未证实实际拦截。请联系管理员核对规则适用范围。未添加规则。"
	}
	code, detail, ok := strings.Cut(decision, ":")
	if !ok || code != "inventory" {
		return ""
	}
	stage, reason, _ := strings.Cut(detail, ":")
	what := map[string]string{
		"ActiveStore":     "生效规则重名检查",
		"PersistentStore": "本地规则重名检查",
		"blocks":          "入站阻止规则清单",
		"Application":     "阻止规则的程序范围",
		"ProtocolPort":    "阻止规则的协议与端口",
		"Address":         "阻止规则的来源与目标地址",
	}[stage]
	if what == "" {
		return ""
	}
	switch reason {
	case "denied":
		return "Windows 拒绝读取" + what + "。请联系管理员检查 WMI 和防火墙读取权限。未添加规则。"
	case "missing":
		return "Windows 未返回" + what + "，请检查防火墙策略后重新检测。未添加规则。"
	case "multiple":
		return what + "返回的记录数量异常，无法确认规则范围。未添加规则。"
	case "identity":
		return what + "与规则标识不一致，请重新检测。未添加规则。"
	case "timeout":
		return "读取" + what + "超时或已取消，请重新检测。未添加规则。"
	case "entry":
		return what + "含无法核实的属性，请检查 Windows 防火墙策略。未添加规则。"
	default:
		return "Windows 无法读取" + what + "。请检查 WMI 与防火墙服务后重新检测。未添加规则。"
	}
}

// A rule is a conjunction of filters. One independently verified mismatch
// excludes that rule. If no such mismatch exists, any unsuccessful read
// prevents authorizing the exception.
func cliBlockFilters(test func(kind string) (bool, string)) string {
	verdict := "block"
	for _, kind := range []string{"ProtocolPort", "Application", "Address"} {
		applies, issue := test(kind)
		if issue != "" {
			if verdict == "block" {
				verdict = "inventory:" + kind + ":" + issue
			}
			continue
		}
		if !applies {
			return "eligible"
		}
	}
	return verdict
}

// Extra constraints qualify the diagnostic only. Do not approximate a
// Windows access check with the current user's token or ignore a block.
func (store activeStore) cliAdditionalScope(rule *ole.IDispatch) bool {
	id := policyString(rule, "InstanceID")
	if id == "" {
		return false
	}
	for _, field := range []struct{ kind, key string }{{"NetworkLayerSecurity", "LocalUsers"}, {"Service", "ServiceName"}} {
		limited := false
		issue := store.cliTypedAssociation(rule, field.kind, func(filter *ole.IDispatch) bool {
			if policyString(filter, "InstanceID") != id {
				return false
			}
			value := policyString(filter, field.key)
			limited = value != "" && !strings.EqualFold(value, "any")
			return true
		})
		if issue == "" && limited {
			return true
		}
	}
	return false
}

func (store activeStore) cliFilter(rule *ole.IDispatch, kind string, visit func(*ole.IDispatch) bool) bool {
	return store.readCLIFilter(rule, kind, visit) == ""
}

func (store activeStore) readCLIFilter(rule *ole.IDispatch, kind string, visit func(*ole.IDispatch) bool) string {
	return store.readCLIQuery(rule, kind, cliAssociations(rule), visit)
}

func (store activeStore) readCLIQuery(rule *ole.IDispatch, kind, query string, visit func(*ole.IDispatch) bool) string {
	switch kind {
	case "Application", "ProtocolPort", "Address":
	default:
		return "entry"
	}
	id := policyString(rule, "InstanceID")
	if id == "" {
		return "identity"
	}
	mismatch := false
	checked := func(filter *ole.IDispatch) bool {
		// WMI must prove the relationship. Matching a program or port is
		// insufficient to link filters back to their original rule.
		if policyString(filter, "InstanceID") != id {
			mismatch = true
			return false
		}
		return visit(filter)
	}
	issue := "path"
	if query != "" {
		issue = store.readRows(query+kind, 1, 1, checked)
	}
	if mismatch {
		issue = "identity"
	}
	store.note("assoc."+kind, issue)
	if issue != "missing" && issue != "read" && issue != "path" || store.ctx.Err() != nil {
		return issue
	}
	// Ask the original WMI object for a typed relationship. This avoids
	// rebuilding a path from an InstanceID containing WQL metacharacters.
	// Never switch policy stores or query all filters without an owner.
	issue = store.cliTypedAssociation(rule, kind, checked)
	if mismatch {
		issue = "identity"
	}
	store.note("typed."+kind, issue)
	return issue
}

func (store activeStore) cliTypedAssociation(rule *ole.IDispatch, kind string, visit func(*ole.IDispatch) bool) string {
	set, err := oleutil.CallMethod(rule, "Associators_", "", "MSFT_Net"+kind+"Filter", "", "", false, false, "", "", 0, store.options)
	return store.visitRows(set, err, 1, 1, visit)
}

type cliInventoryTraceKey struct{}
type cliInventoryLog struct {
	order []string
	count map[string]int
}

func (store activeStore) note(stage, issue string) {
	log, _ := store.ctx.Value(cliInventoryTraceKey{}).(*cliInventoryLog)
	if log == nil {
		return
	}
	if issue == "" {
		issue = "ok"
	}
	key := store.name + "." + stage + "=" + issue
	if log.count[key] == 0 {
		log.order = append(log.order, key)
	}
	log.count[key]++
}

func (store activeStore) oleIssue(err error) string {
	store.note("HRESULT", fmt.Sprintf("0x%08X", cliOLECode(err)))
	return cliOLEIssue(err)
}

// Diagnostics follow the production inventory path without evaluating a
// firewall grant, opening a connection or changing any Windows setting.
func cliInventoryTrace(parent context.Context, g cliGrant) string {
	result := cliPolicyRead(parent, func(ctx context.Context) string {
		log := &cliInventoryLog{count: make(map[string]int)}
		ctx = context.WithValue(ctx, cliInventoryTraceKey{}, log)
		var b strings.Builder
		if !cliSafeRuleName(g.name) {
			g.name = "LeeSandbox-WSL-ReadOnly-Example"
			b.WriteString("prefix=fixture ")
		}
		for _, name := range []string{"ActiveStore", "PersistentStore"} {
			status := withCLIStore(ctx, name, func(store activeStore) string {
				prefix := store.checkPrefix(g)
				if name == "ActiveStore" {
					blocks := store.cliBlocks(g)
					if prefix == "eligible" {
						return blocks
					}
				}
				return prefix
			})
			if status == "" {
				status = "provider"
			}
			fmt.Fprintf(&b, "%s=%s ", name, status)
		}
		for _, key := range log.order {
			fmt.Fprintf(&b, "%s(x%d) ", key, log.count[key])
		}
		return strings.TrimSpace(b.String())
	})
	if result == "" {
		return "inventory=timeout"
	}
	return result
}
