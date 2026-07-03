package state

import "testing"

func TestFingerprint(t *testing.T) {
	got := Fingerprint("secret-token")
	if got == "" {
		t.Fatal("Fingerprint returned empty string")
	}
	if len(got) != 16 {
		t.Fatalf("Fingerprint length = %d, want 16", len(got))
	}
	if got != Fingerprint("secret-token") {
		t.Fatal("Fingerprint is not stable")
	}
	if got == Fingerprint("another-token") {
		t.Fatal("Fingerprint should differ for different input")
	}
}

func TestSetTokenTracksHistoryAndFingerprints(t *testing.T) {
	st := &State{}
	SetToken(st, TokenState{AccessToken: "access-1", RefreshToken: "refresh-1"})
	if st.Token == nil {
		t.Fatal("Token was not set")
	}
	if st.Token.AccessFingerprint == "" || st.Token.RefreshFingerprint == "" {
		t.Fatal("token fingerprints were not populated")
	}

	firstFingerprint := st.Token.AccessFingerprint
	SetToken(st, TokenState{AccessToken: "access-2", RefreshToken: "refresh-2"})
	if len(st.TokenHistory) != 1 {
		t.Fatalf("TokenHistory length = %d, want 1", len(st.TokenHistory))
	}
	if st.TokenHistory[0].AccessFingerprint != firstFingerprint {
		t.Fatalf("history fingerprint = %q, want %q", st.TokenHistory[0].AccessFingerprint, firstFingerprint)
	}
}
