package sbx

import (
	"context"
	"time"
)

const cliServiceWaitBudget = 210 * time.Second

type cliLaunchLockHeld struct{}

// Only an already-authorized installation may start a check on launch.
// scheduleCLI joins a matching startup check, reuses recent evidence or
// schedules a new check for this sandbox. Waiting never authorizes launch.
func cliWaitForService(ctx context.Context, status cliServiceStatus, schedule func() *cliCheck, waiting func()) error {
	if ctx.Err() != nil || !status.Supported || status.State != "ready" {
		return ctx.Err()
	}
	c := schedule()
	if c == nil {
		return ctx.Err()
	}
	select {
	case <-c.done:
		return ctx.Err()
	default:
		waiting()
	}
	_, err := cliWaitJoin(ctx, c)
	return err
}

// A dashboard refresh can replace the check between the initial wait
// and acquiring the operation lock. Never wait for its writer while
// holding that lock. The caller will run its own pinned probe instead.
func cliWaitJoin(ctx context.Context, c *cliCheck) (bool, error) {
	if ctx.Value(cliLaunchLockHeld{}) == true {
		select {
		case <-c.done:
			return true, ctx.Err()
		default:
			return false, ctx.Err()
		}
	}
	select {
	case <-ctx.Done():
		return false, ctx.Err()
	case <-c.done:
		return true, ctx.Err()
	}
}
