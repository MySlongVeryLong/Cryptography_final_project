package token

import (
	"errors"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const issuer = "jwt-demo"

var ErrInvalidToken = errors.New("invalid token")

type claims struct {
	Username string `json:"username"`
	jwt.RegisteredClaims
}

func Issue(username string, secret []byte, ttl time.Duration) (string, error) {
	if username == "" {
		return "", errors.New("username is required")
	}
	if len(secret) < 32 {
		return "", errors.New("JWT secret must be at least 32 bytes")
	}
	if ttl <= 0 {
		return "", errors.New("token lifetime must be positive")
	}

	now := time.Now()
	tokenClaims := claims{
		Username: username,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    issuer,
			Audience:  jwt.ClaimStrings{"jwt-demo"},
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(ttl)),
		},
	}

	return jwt.NewWithClaims(jwt.SigningMethodHS256, tokenClaims).SignedString(secret)
}

func Validate(raw string, secret []byte) (string, error) {
	if len(secret) < 32 {
		return "", ErrInvalidToken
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
	if err != nil || parsed == nil || !parsed.Valid || tokenClaims.Username == "" {
		return "", ErrInvalidToken
	}

	return tokenClaims.Username, nil
}
