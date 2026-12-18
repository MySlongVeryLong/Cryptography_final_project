package token

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
)

// The vulnerable mode intentionally uses a guessable key.
const weakSecret = "secret"

type header struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
}

func b64(data []byte) string {
	return base64.RawURLEncoding.EncodeToString(data)
}

func signWeak(data string) string {
	mac := hmac.New(sha256.New, []byte(weakSecret))
	mac.Write([]byte(data))
	return b64(mac.Sum(nil))
}

func IssueVulnerable(username, role string) (string, error) {
	h, _ := json.Marshal(header{Alg: "HS256", Typ: "JWT"})
	p, _ := json.Marshal(Identity{Username: username, Role: role})
	data := b64(h) + "." + b64(p)
	return data + "." + signWeak(data), nil
}

// ValidateVulnerable shows three classic JWT bugs:
// it accepts alg "none", trusts a weak secret, and ignores expiry.
func ValidateVulnerable(raw string) (Identity, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return Identity{}, ErrInvalidToken
	}

	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return Identity{}, ErrInvalidToken
	}
	var h header
	if json.Unmarshal(headerJSON, &h) != nil {
		return Identity{}, ErrInvalidToken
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

	payloadJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return Identity{}, ErrInvalidToken
	}
	var c struct {
		Identity
		Exp int64 `json:"exp"`
	}
	if json.Unmarshal(payloadJSON, &c) != nil || c.Username == "" || c.Role == "" {
		return Identity{}, ErrInvalidToken
	}
	// BUG: c.Exp is never checked.
	return c.Identity, nil
}
