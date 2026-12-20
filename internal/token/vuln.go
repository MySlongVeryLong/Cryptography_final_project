package token

import (
	"crypto/hmac"
	"crypto/sha256"
)

// The vulnerable mode intentionally uses a guessable key.
const weakSecret = "secret"

func signWeak(data string) string {
	mac := hmac.New(sha256.New, []byte(weakSecret))
	mac.Write([]byte(data))
	return b64(mac.Sum(nil))
}

func IssueVulnerable(username, role string) (string, error) {
	data := tokenInput("HS256", username, role)
	return data + "." + signWeak(data), nil
}

// ValidateVulnerable shows three classic JWT bugs:
// it accepts alg "none", trusts a weak secret, and ignores expiry.
func ValidateVulnerable(raw string) (Identity, error) {
	h, parts, err := splitToken(raw)
	if err != nil {
		return Identity{}, err
	}

	switch h.Alg {
	case "none":
		// BUG: no signature required.
	case "HS256":
		if !hmac.Equal([]byte(parts[2]), []byte(signWeak(parts[0]+"."+parts[1]))) {
			return Identity{}, ErrInvalidToken
		}
	default:
		return Identity{}, ErrInvalidToken
	}

	// BUG: expiry is never checked.
	return decodeIdentity(parts[1])
}
