package secretbox

import "testing"

func TestEncryptDecryptAndLast4(t *testing.T) {
	key := "control-plane-master-key"
	plain := "sk-live-secret-9876"
	enc, err := Encrypt(plain, key)
	if err != nil {
		t.Fatalf("encrypt failed: %v", err)
	}
	dec, err := Decrypt(enc, key)
	if err != nil {
		t.Fatalf("decrypt failed: %v", err)
	}
	if dec != plain {
		t.Fatalf("expected %q, got %q", plain, dec)
	}
	if Last4(plain) != "9876" {
		t.Fatalf("expected 9876, got %q", Last4(plain))
	}
}
