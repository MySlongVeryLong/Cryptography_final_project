package token

import (
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"sync"
)

type demoKey struct {
	private   *rsa.PrivateKey
	publicPEM []byte
}

// getDemoKey lazily creates the demo RSA key pair and its PKIX public-key PEM.
var getDemoKey = sync.OnceValues(func() (*demoKey, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, err
	}
	return &demoKey{
		private:   key,
		publicPEM: pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}),
	}, nil
})

// PublicKeyPEM returns the RSA public key published at /api/pubkey.
func PublicKeyPEM() ([]byte, error) {
	key, err := getDemoKey()
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), key.publicPEM...), nil
}

// IssueRS256 signs a token with the RSA private key, like an honest server.
func IssueRS256(username, role string) (string, error) {
	key, err := getDemoKey()
	if err != nil {
		return "", err
	}
	input := tokenInput("RS256", username, role)
	digest := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key.private, crypto.SHA256, digest[:])
	if err != nil {
		return "", err
	}
	return input + "." + b64(sig), nil
}

// ForgeAlgConfusionToken forges an HS256 token using only the public key PEM.
func ForgeAlgConfusionToken(username, role string, publicKeyPEM []byte) string {
	input := tokenInput("HS256", username, role)
	mac := hmac.New(sha256.New, publicKeyPEM)
	mac.Write([]byte(input))
	return input + "." + b64(mac.Sum(nil))
}

func verifyRS256(input, encodedSig string) bool {
	key, err := getDemoKey()
	if err != nil {
		return false
	}
	sig, err := base64.RawURLEncoding.DecodeString(encodedSig)
	if err != nil {
		return false
	}
	digest := sha256.Sum256([]byte(input))
	return rsa.VerifyPKCS1v15(&key.private.PublicKey, crypto.SHA256, digest[:], sig) == nil
}

// ValidateConfusable is the vulnerable verifier: it trusts the alg header.
// For HS256 it reuses the RSA public key PEM as the HMAC secret.
func ValidateConfusable(raw string) (Identity, error) {
	h, parts, err := splitToken(raw)
	if err != nil {
		return Identity{}, err
	}
	input := parts[0] + "." + parts[1]

	switch h.Alg {
	case "RS256":
		if !verifyRS256(input, parts[2]) {
			return Identity{}, ErrInvalidToken
		}
	case "HS256":
		key, err := getDemoKey()
		if err != nil {
			return Identity{}, ErrInvalidToken
		}
		mac := hmac.New(sha256.New, key.publicPEM)
		mac.Write([]byte(input))
		sig, err := base64.RawURLEncoding.DecodeString(parts[2])
		if err != nil || !hmac.Equal(sig, mac.Sum(nil)) {
			return Identity{}, ErrInvalidToken
		}
	default:
		return Identity{}, ErrInvalidToken
	}

	return decodeIdentity(parts[1])
}

// ValidateRS256Strict is the fix: pin the algorithm to RS256.
func ValidateRS256Strict(raw string) (Identity, error) {
	h, parts, err := splitToken(raw)
	if err != nil || h.Alg != "RS256" {
		return Identity{}, ErrInvalidToken
	}
	if !verifyRS256(parts[0]+"."+parts[1], parts[2]) {
		return Identity{}, ErrInvalidToken
	}
	return decodeIdentity(parts[1])
}
