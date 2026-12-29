package sbx

import (
	"bytes"
	"crypto/rand"
	"testing"
)

// Never write to a developer's login Keychain or prompt a CI runner.
func init() {
	var archive, log [32]byte
	rand.Read(archive[:])
	rand.Read(log[:])
	macSecretProvider = func(out *[32]byte, diagnostics, create bool) error {
		*out = log
		if diagnostics {
			*out = archive
		}
		return nil
	}
}
func TestMacArchiveAndLogKeyIsolation(t *testing.T) {
	event, err := MacStartupCipher(true)
	if err != nil {
		t.Fatal(err)
	}
	const name = "sample.zip"
	a, e := protectDiagnosticFile(name, []byte("one"))
	if e != nil {
		t.Fatal(e)
	}
	b, e := protectDiagnosticFile(name, []byte("one"))
	if e != nil || bytes.Equal(a, b) {
		t.Fatal("non-unique sealed records")
	}
	raw := a[len(diagnosticStoragePrefix):]
	if _, e = event.Open(nil, nil, raw, diagnosticContext(name)); e == nil {
		t.Fatal("archive key reused for logs")
	}
	if _, e = unprotectDiagnosticFile("another.zip", raw); e == nil {
		t.Fatal("archive rename accepted")
	}
	cloned := bytes.Clone(raw)
	cloned[len(cloned)-1] ^= 1
	if _, e = unprotectDiagnosticFile(name, cloned); e == nil {
		t.Fatal("tamper accepted")
	}
	got, e := unprotectDiagnosticFile(name, raw)
	if e != nil || string(got) != "one" {
		t.Fatal("invalid roundtrip")
	}
}
