//go:build !windows

package sbx

func (p *egressProcess) nodeSample(string) func() bool { return nil }
