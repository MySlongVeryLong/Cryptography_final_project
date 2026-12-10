package token

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

func TestIssueAndValidate(t *testing.T) {
	secret := []byte(strings.Repeat("x", 32))
	raw, err := Issue("student", secret, time.Minute)
	if err != nil {
		t.Fatal(err)
	}

	username, err := Validate(raw, secret)
	if err != nil {
		t.Fatal(err)
	}
	if username != "student" {
		t.Fatalf("Validate() username = %q, want student", username)
	}
}

func TestValidateRejectsModifiedSignature(t *testing.T) {
	secret := []byte(strings.Repeat("x", 32))
	raw, err := Issue("student", secret, time.Minute)
	if err != nil {
		t.Fatal(err)
	}

	parts := strings.Split(raw, ".")
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	signature[0] ^= 0x01
	parts[2] = base64.RawURLEncoding.EncodeToString(signature)
	modified := strings.Join(parts, ".")
	if _, err := Validate(modified, secret); err == nil {
		t.Fatal("Validate() accepted a token with a modified signature")
	}
}

func TestValidateRejectsWrongSecret(t *testing.T) {
	secret := []byte(strings.Repeat("x", 32))
	raw, err := Issue("student", secret, time.Minute)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := Validate(raw, []byte(strings.Repeat("y", 32))); err == nil {
		t.Fatal("Validate() accepted a token signed with a different secret")
	}
}
