package token

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestIssueAndValidate(t *testing.T) {
	secret := []byte(strings.Repeat("x", 32))
	raw, err := Issue("student", RoleUser, secret, time.Minute)
	if err != nil {
		t.Fatal(err)
	}

	identity, err := Validate(raw, secret)
	if err != nil {
		t.Fatal(err)
	}
	if identity.Username != "student" || identity.Role != RoleUser {
		t.Fatalf("Validate() identity = %+v, want student/user", identity)
	}
}

func TestValidateRejectsModifiedSignature(t *testing.T) {
	secret := []byte(strings.Repeat("x", 32))
	raw, err := Issue("student", RoleUser, secret, time.Minute)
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
	raw, err := Issue("student", RoleUser, secret, time.Minute)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := Validate(raw, []byte(strings.Repeat("y", 32))); err == nil {
		t.Fatal("Validate() accepted a token signed with a different secret")
	}
}

func TestValidateRejectsExpiredToken(t *testing.T) {
	secret := []byte(strings.Repeat("x", 32))
	now := time.Now()
	expired := claims{
		Identity: Identity{Username: "student", Role: RoleUser},
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    issuer,
			Audience:  jwt.ClaimStrings{"jwt-demo"},
			IssuedAt:  jwt.NewNumericDate(now.Add(-2 * time.Minute)),
			ExpiresAt: jwt.NewNumericDate(now.Add(-time.Minute)),
		},
	}
	raw, err := jwt.NewWithClaims(jwt.SigningMethodHS256, expired).SignedString(secret)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Validate(raw, secret); err == nil {
		t.Fatal("Validate() accepted an expired token")
	}
}

func noneToken(username, role string) string {
	payload, _ := json.Marshal(Identity{Username: username, Role: role})
	return b64([]byte(`{"alg":"none","typ":"JWT"}`)) + "." + b64(payload) + "."
}

func TestValidateRejectsNoneAlgorithm(t *testing.T) {
	if _, err := Validate(noneToken("student", RoleAdmin), []byte(strings.Repeat("x", 32))); err == nil {
		t.Fatal("Validate() accepted an alg=none admin token")
	}
}

func TestVulnerableAcceptsRoleEscalation(t *testing.T) {
	identity, err := ValidateVulnerable(noneToken("student", RoleAdmin))
	if err != nil || identity.Username != "student" || identity.Role != RoleAdmin {
		t.Fatalf("ValidateVulnerable() = %+v, %v; want student/admin", identity, err)
	}
}

func TestVulnerableAcceptsWeakSecretAndExpiredToken(t *testing.T) {
	payload, _ := json.Marshal(map[string]any{"username": "student", "role": RoleAdmin, "exp": 1})
	data := b64([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + b64(payload)
	forged := data + "." + signWeak(data)

	identity, err := ValidateVulnerable(forged)
	if err != nil || identity.Role != RoleAdmin {
		t.Fatalf("ValidateVulnerable() = %+v, %v; want forged admin role accepted", identity, err)
	}
	if _, err := Validate(forged, []byte(strings.Repeat("x", 32))); err == nil {
		t.Fatal("Validate() accepted a token forged with the weak secret")
	}
}
