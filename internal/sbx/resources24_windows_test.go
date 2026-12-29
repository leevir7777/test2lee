package sbx

import (
	"context"
	"os"
	"testing"
	"time"
)

func TestWSLResources24WSL(t *testing.T) {
	if os.Getenv("LEE_TEST_PRIVATE_NETNS") != "1" {
		t.Skip("requires disposable WSL integration fixture")
	}
	s, sb := r34Sandbox(t)
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	for i := 1; i <= 2; i++ {
		res, err := s.Resources(ctx, sb.ID)
		if err != nil || !res.ActualAvailable || res.ProbeStatus != "available" ||
			res.CPUs < 1 || res.MemoryMB < 1 || res.DiskTotalMB < 1 ||
			res.MemoryAvailable > res.MemoryMB || res.DiskUsedMB+res.DiskFreeMB > res.DiskTotalMB ||
			res.Configured != "{}" {
			t.Fatalf("resource snapshot %d did not validate (status %s)", i, res.ProbeStatus)
		}
		t.Logf("sample %d: visible logical CPUs=%d memory=%d MiB workspace filesystem=%d MiB", i, res.CPUs, res.MemoryMB, res.DiskTotalMB)
	}
}
