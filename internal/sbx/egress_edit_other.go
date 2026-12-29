//go:build !windows && !darwin

package sbx

func idleEditPorts(Ports) bool { return false }
