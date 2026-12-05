package doctor

import (
	"strings"
	"sync"
	"testing"

	"filippo.io/age"
)

var (
	hybridIdentityOnce sync.Once
	hybridIdentity     *age.HybridIdentity
	hybridIdentityErr  error
)

// testHybridIdentity generates one hybrid/PQ identity for the package.
// ML-KEM keygen is non-trivial and test-race runs suites twice.
func testHybridIdentity(t *testing.T) *age.HybridIdentity {
	t.Helper()
	hybridIdentityOnce.Do(func() {
		hybridIdentity, hybridIdentityErr = age.GenerateHybridIdentity()
	})
	if hybridIdentityErr != nil {
		t.Fatalf("GenerateHybridIdentity: %v", hybridIdentityErr)
	}
	return hybridIdentity
}

type stubIdentity struct{}

func (stubIdentity) Unwrap([]*age.Stanza) ([]byte, error) {
	return nil, age.ErrIncorrectIdentity
}

func TestPublicRecipientsFromHybridIdentity(t *testing.T) {
	id := testHybridIdentity(t)
	publics, err := publicRecipientsFromIdentities([]age.Identity{id})
	if err != nil {
		t.Fatalf("publicRecipientsFromIdentities: %v", err)
	}
	if len(publics) != 1 {
		t.Fatalf("expected one public recipient, got %#v", publics)
	}
	if !strings.HasPrefix(publics[0], "age1pq1") {
		t.Fatalf("expected age1pq1 recipient, got %q", publics[0])
	}
	if publics[0] != id.Recipient().String() {
		t.Fatalf("public recipient mismatch: got %q want %q", publics[0], id.Recipient().String())
	}
}

func TestPublicRecipientsFromIdentitiesRejectsUnknownType(t *testing.T) {
	_, err := publicRecipientsFromIdentities([]age.Identity{stubIdentity{}})
	if err == nil {
		t.Fatal("expected unsupported identity type to fail closed")
	}
	if !strings.Contains(err.Error(), "unsupported identity type") {
		t.Fatalf("unexpected error: %v", err)
	}
}
