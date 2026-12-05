package doctor_test

import (
	"strings"
	"sync"
	"testing"

	"filippo.io/age"
	"github.com/jrpbuilds/keyseal/internal/doctor"
)

var (
	hybridFixtureOnce sync.Once
	hybridPrivateKey  string
	hybridPublicKey   string
	hybridFixtureErr  error
)

// hybridAgeFixture generates one disposable hybrid/PQ identity for the
// package. Kept separate from legacy X25519 fixtures on purpose.
func hybridAgeFixture(t *testing.T) (privateKey, publicKey string) {
	t.Helper()
	hybridFixtureOnce.Do(func() {
		id, err := age.GenerateHybridIdentity()
		if err != nil {
			hybridFixtureErr = err
			return
		}
		hybridPrivateKey = id.String()
		hybridPublicKey = id.Recipient().String()
	})
	if hybridFixtureErr != nil {
		t.Fatalf("GenerateHybridIdentity: %v", hybridFixtureErr)
	}
	if !strings.HasPrefix(hybridPublicKey, "age1pq1") {
		t.Fatalf("expected age1pq1 recipient, got %q", hybridPublicKey)
	}
	if !strings.HasPrefix(hybridPrivateKey, "AGE-SECRET-KEY-PQ-1") {
		t.Fatalf("expected AGE-SECRET-KEY-PQ-1 identity, got prefix of %q", hybridPrivateKey)
	}
	return hybridPrivateKey, hybridPublicKey
}

func TestDoctorIdentityProfileHybridRecipientMatch(t *testing.T) {
	privateKey, publicKey := hybridAgeFixture(t)

	dir := t.TempDir()
	writeDoctorConfig(t, dir, "missing-sops", "0600")
	writeSOPSConfig(t, dir, "creation_rules:\n  - path_regex: .*\\.enc\\.yaml$\n    age: age1realrecipient\n")
	// Legacy X25519 ciphertext cannot decrypt with the hybrid identity; the
	// identity-profile check still succeeds when the public recipient matches.
	writeEncryptedSecret(t, dir, "controller/website.enc.yaml")
	appendAccessProfiles(t, dir, `access_profiles:
  controller:
    include:
      - controller/**
    recipients:
      - `+publicKey+`
`)
	clearAgeKeyDoctorEnv(t)
	t.Setenv("SOPS_AGE_KEY", privateKey)

	result, err := doctor.Run(dir, doctor.Options{IdentityProfile: "controller"})
	if err != nil {
		t.Fatalf("Run returned error: %v", err)
	}
	identity := findCheck(t, result, "identity controller")
	if identity.Status != doctor.StatusOK {
		t.Fatalf("expected hybrid identity match, got %#v", identity)
	}
}
