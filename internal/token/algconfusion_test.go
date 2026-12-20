package token

import "testing"

func TestAlgConfusionForge(t *testing.T) {
	legit, err := IssueRS256("student", RoleUser)
	if err != nil {
		t.Fatal(err)
	}
	if id, err := ValidateConfusable(legit); err != nil || id.Role != RoleUser {
		t.Fatalf("ValidateConfusable(legit) = %+v, %v; want student/user", id, err)
	}

	pub, err := PublicKeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	forged := ForgeAlgConfusionToken("student", RoleAdmin, pub)
	if id, err := ValidateConfusable(forged); err != nil || id.Role != RoleAdmin {
		t.Fatalf("ValidateConfusable(forged) = %+v, %v; want forged admin accepted", id, err)
	}
	if _, err := ValidateRS256Strict(forged); err == nil {
		t.Fatal("ValidateRS256Strict accepted an HS256 forgery")
	}
	if id, err := ValidateRS256Strict(legit); err != nil || id.Role != RoleUser {
		t.Fatalf("ValidateRS256Strict(legit) = %+v, %v; want student/user", id, err)
	}
}

func TestAlgConfusionRejectsWrongKeyBytes(t *testing.T) {
	pub, err := PublicKeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	wrong := append([]byte(nil), pub...)
	wrong[len(wrong)/2] ^= 1
	if _, err := ValidateConfusable(ForgeAlgConfusionToken("student", RoleAdmin, wrong)); err == nil {
		t.Fatal("ValidateConfusable accepted a forgery signed with different key bytes")
	}
}
