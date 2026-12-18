package token

import (
	"errors"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	issuer    = "jwt-demo"
	RoleUser  = "user"
	RoleAdmin = "admin"
)

var ErrInvalidToken = errors.New("invalid token")

type Identity struct {
	Username string `json:"username"`
	Role     string `json:"role"`
}

type claims struct {
	Identity
	jwt.RegisteredClaims
}

func validRole(role string) bool {
	return role == RoleUser || role == RoleAdmin
}

func Issue(username, role string, secret []byte, ttl time.Duration) (string, error) {
	if username == "" || !validRole(role) {
		return "", errors.New("username and valid role are required")
	}
	if len(secret) < 32 {
		return "", errors.New("JWT secret must be at least 32 bytes")
	}
	if ttl <= 0 {
		return "", errors.New("token lifetime must be positive")
	}

	now := time.Now()
	tokenClaims := claims{
		Identity: Identity{Username: username, Role: role},
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    issuer,
			Audience:  jwt.ClaimStrings{"jwt-demo"},
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(ttl)),
		},
	}

	return jwt.NewWithClaims(jwt.SigningMethodHS256, tokenClaims).SignedString(secret)
}

func Validate(raw string, secret []byte) (Identity, error) {
	if len(secret) < 32 {
		return Identity{}, ErrInvalidToken
	}

	tokenClaims := &claims{}
	parsed, err := jwt.ParseWithClaims(raw, tokenClaims, func(parsed *jwt.Token) (any, error) {
		if parsed.Method != jwt.SigningMethodHS256 {
			return nil, ErrInvalidToken
		}
		return secret, nil
	},
		jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
		jwt.WithIssuer(issuer),
		jwt.WithAudience("jwt-demo"),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
	)
	if err != nil || parsed == nil || !parsed.Valid || tokenClaims.Username == "" ||
		!validRole(tokenClaims.Role) || tokenClaims.IssuedAt == nil {
		return Identity{}, ErrInvalidToken
	}

	return tokenClaims.Identity, nil
}
