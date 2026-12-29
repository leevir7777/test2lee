package sbx

import (
	"errors"
	"strings"
	"testing"
)

// A03: every update job binds one immutable ReleaseIdentity; the accepted
// sequence is a single-transaction monotonic CAS; a later Check/Download must
// not rewrite the in-flight job's trust fields.

func a03Identity(version, commit string, seq int64, zipDigest string) *ReleaseIdentity {
	return &ReleaseIdentity{
		KeyID:          "key-" + version,
		Version:        version,
		GitCommit:      commit,
		ReleaseSeq:     seq,
		ZIPURL:         "https://example.test/" + version + ".zip",
		ZIPSHA256:      zipDigest,
		ManifestSHA256: "manifest-" + zipDigest,
		ZIPSize:        1000 + seq,
		EnvelopeBytes:  []byte(`{"version":"` + version + `","seq":` + strings.Repeat("0", 1) + `}`),
		Signature:      make([]byte, 64),
	}
}

func TestA03JobIdentityBindImmutableAndIdempotent(t *testing.T) {
	s := newV030Service(t)
	ctl, err := s.UpdateControl()
	if err != nil {
		t.Fatal(err)
	}
	idA := a03Identity("0.2.31", "commit-a", 5, strings.Repeat("a", 64))

	row, err := ctl.BindJobReleaseIdentity("op-a", idA)
	if err != nil {
		t.Fatalf("first bind: %v", err)
	}
	if row.IdentityHash == "" || row.ReleaseSeq != 5 || row.Version != "0.2.31" {
		t.Fatalf("bad bound row: %+v", row)
	}

	// Same canonical identity is idempotent and does not change the row.
	row2, err := ctl.BindJobReleaseIdentity("op-a", idA)
	if err != nil {
		t.Fatalf("idempotent rebind: %v", err)
	}
	if row2.IdentityHash != row.IdentityHash {
		t.Fatal("idempotent bind changed hash")
	}

	// A later discovery (download A -> check B) must not overwrite the job.
	idB := a03Identity("0.2.32", "commit-b", 9, strings.Repeat("b", 64))
	if _, err := ctl.BindJobReleaseIdentity("op-a", idB); !errors.Is(err, ErrJobIdentityMismatch) {
		t.Fatalf("different identity must be rejected, got %v", err)
	}
	got, err := ctl.GetJobReleaseIdentity("op-a")
	if err != nil || got == nil {
		t.Fatalf("bound row missing: %v", err)
	}
	if got.Version != "0.2.31" || got.ReleaseSeq != 5 || got.GitCommit != "commit-a" ||
		got.ZIPSHA256 != strings.Repeat("a", 64) {
		t.Fatalf("immutable identity was rewritten by Check B: %+v", got)
	}

	// Reconstruction round-trips and detects tampering.
	reconstructed, _, err := ctl.JobBoundReleaseIdentity("op-a")
	if err != nil || reconstructed == nil {
		t.Fatalf("reconstruct: %v", err)
	}
	if reconstructed.GitCommit != "commit-a" || reconstructed.ReleaseSeq != 5 {
		t.Fatalf("reconstructed identity mismatch: %+v", reconstructed)
	}
}

func TestA03SeqCASMonotonicAndSameSeqDigest(t *testing.T) {
	s := newV030Service(t)
	ctl, err := s.UpdateControl()
	if err != nil {
		t.Fatal(err)
	}

	seq, changed, err := ctl.AcceptReleaseSeqCAS(BuildChannel, 5, "digest-a")
	if err != nil || !changed || seq != 5 {
		t.Fatalf("accept 5: seq=%d changed=%v err=%v", seq, changed, err)
	}
	// Same seq + same digest: idempotent, no change.
	seq, changed, err = ctl.AcceptReleaseSeqCAS(BuildChannel, 5, "digest-a")
	if err != nil || changed || seq != 5 {
		t.Fatalf("same seq/digest should be idempotent: seq=%d changed=%v err=%v", seq, changed, err)
	}
	// Same seq but different digest: hard reject.
	if _, _, err := ctl.AcceptReleaseSeqCAS(BuildChannel, 5, "digest-b"); !errors.Is(err, ErrSeqReplay) {
		t.Fatalf("same seq different digest must reject, got %v", err)
	}
	// Older seq: replay reject.
	if _, _, err := ctl.AcceptReleaseSeqCAS(BuildChannel, 4, "digest-old"); !errors.Is(err, ErrSeqReplay) {
		t.Fatalf("older seq must reject, got %v", err)
	}
	// Newer seq advances.
	seq, changed, err = ctl.AcceptReleaseSeqCAS(BuildChannel, 7, "digest-c")
	if err != nil || !changed || seq != 7 {
		t.Fatalf("accept 7: seq=%d changed=%v err=%v", seq, changed, err)
	}
	persisted, err := ctl.AcceptedReleaseSeq(BuildChannel)
	if err != nil || persisted != 7 {
		t.Fatalf("persisted seq = %d err=%v", persisted, err)
	}
}

func TestA03SeqCASReadWriteErrorFailsClosed(t *testing.T) {
	s := newV030Service(t)
	ctl, err := s.UpdateControl()
	if err != nil {
		t.Fatal(err)
	}
	if err := ctl.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ctl.AcceptReleaseSeqCAS(BuildChannel, 9, "d"); err == nil {
		t.Fatal("closed control DB must make seq CAS fail, not silently succeed")
	}
}

func TestA03MergeCacheDoesNotAdoptNewTrustFields(t *testing.T) {
	// Job A is actively downloading/applying; a fresh Check discovers B.
	jobA := UpdateInfo{
		State: "downloading", OperationID: "op-a", ApplyOpID: "op-a",
		LatestVersion: "0.2.31", Trusted: true,
		ReleaseKeyID: "key-a", ReleaseSeq: 5,
		ManifestSHA256: "manifest-a", EnvelopePath: "/a/env.json",
		EnvelopeSigPath: "/a/env.sig", DownloadURL: "https://a.zip",
		SHA256: "zip-a",
	}
	checkB := UpdateInfo{
		State: "idle", LatestVersion: "0.2.32", Trusted: true,
		ReleaseKeyID: "key-b", ReleaseSeq: 9,
		ManifestSHA256: "manifest-b", EnvelopePath: "/b/env.json",
		EnvelopeSigPath: "/b/env.sig", DownloadURL: "https://b.zip",
		SHA256: "zip-b",
	}
	merged := mergeReleaseCache(jobA, checkB)

	// Non-trust display metadata may refresh to the newly discovered release.
	if merged.LatestVersion != "0.2.32" {
		t.Fatalf("LatestVersion should refresh to B, got %q", merged.LatestVersion)
	}
	// The active job's trust identity and download artifact are preserved.
	if merged.ReleaseKeyID != "key-a" || merged.ReleaseSeq != 5 ||
		merged.ManifestSHA256 != "manifest-a" || merged.EnvelopePath != "/a/env.json" ||
		merged.EnvelopeSigPath != "/a/env.sig" {
		t.Fatalf("trust fields must stay bound to job A: %+v", merged)
	}
	if merged.DownloadURL != "https://a.zip" || merged.SHA256 != "zip-a" {
		t.Fatalf("download artifact must stay job A: url=%s sha=%s", merged.DownloadURL, merged.SHA256)
	}
	if merged.OperationID != "op-a" || merged.State != "downloading" {
		t.Fatalf("active job state/op must be preserved: %+v", merged)
	}
}

func TestA03SameVersionDifferentDigestStillImmutable(t *testing.T) {
	s := newV030Service(t)
	ctl, err := s.UpdateControl()
	if err != nil {
		t.Fatal(err)
	}
	id1 := a03Identity("0.2.31", "commit-x", 1, strings.Repeat("1", 64))
	if _, err := ctl.BindJobReleaseIdentity("op-samever", id1); err != nil {
		t.Fatal(err)
	}
	// Same version string but a different zip/manifest digest and seq.
	id2 := a03Identity("0.2.31", "commit-y", 2, strings.Repeat("2", 64))
	if _, err := ctl.BindJobReleaseIdentity("op-samever", id2); !errors.Is(err, ErrJobIdentityMismatch) {
		t.Fatalf("same version different digest must not overwrite job, got %v", err)
	}
	got, _ := ctl.GetJobReleaseIdentity("op-samever")
	if got.GitCommit != "commit-x" || got.ReleaseSeq != 1 {
		t.Fatalf("original identity changed: %+v", got)
	}
}
