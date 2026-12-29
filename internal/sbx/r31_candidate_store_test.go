package sbx

import (
	"testing"
)

func TestR31CandidateStateWriteWaitGroupBalanced(t *testing.T) {
	s := newV030Service(t)
	t.Setenv("LEE_SANDBOX_CANDIDATE", "1")
	// Begin/end bypass in candidate mode must still be balanced. Before this
	// regression fix, any state write after an upgrade (for example deleting
	// an egress marker) panicked with "sync: negative WaitGroup counter".
	if err := s.Store.DeleteEgress("missing-egress"); err != nil {
		t.Fatalf("candidate DeleteEgress: %v", err)
	}
}
