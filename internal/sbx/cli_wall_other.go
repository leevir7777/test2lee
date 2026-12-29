//go:build !windows

package sbx

import (
	"context"
	"time"
)

func cliDropEvidence(context.Context, string, GuestProxySpec, time.Time, time.Time) cliEventEvidence {
	return cliEventEvidence{}
}

func (*Service) firewallCandidate(context.Context, *Sandbox, *claudeGuestPin, string) (*cliGrant, string) {
	return nil, ""
}
func openCLIWall() error           { return ErrDesktopRequired }
func RunCLIInspector(string) error { return ErrDesktopRequired }
func DispatchCLINetworkService(args []string) (bool, error) {
	if len(args) > 1 && (args[1] == "__lee-network-service" || args[1] == "__lee-network-install" || args[1] == "__lee-network-remove") {
		return true, ErrDesktopRequired
	}
	return false, nil
}
func cliNetworkStatus() cliServiceStatus                             { return cliServiceStatus{State: "unavailable"} }
func manageCLINetworkService(context.Context, string) error          { return ErrDesktopRequired }
func (s *Service) autoCLIService(context.Context, string, *cliCheck) {}
func (*Service) allowCLI(context.Context, *Sandbox, *cliCheck) error { return ErrDesktopRequired }
