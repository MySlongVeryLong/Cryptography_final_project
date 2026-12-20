package middleware

import (
	"context"
	"net/http"
	"strings"

	"jwt-demo/internal/token"
)

type identityKey struct{}

<<<<<<< HEAD
// Server modes: secure is correct; the others are intentionally vulnerable.
const (
	ModeSecure     = "secure"
	ModeVulnerable = "vulnerable"
	ModeConfusion  = "confusion"
)

func RequireToken(secret []byte, mode string, next http.Handler) http.Handler {
=======
func RequireToken(secret []byte, vulnerable bool, next http.Handler) http.Handler {
>>>>>>> 9f39da7c6fcd9d86cffe9a3ba7e82a6100ca93e2
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fields := strings.Fields(r.Header.Get("Authorization"))
		if len(fields) != 2 || !strings.EqualFold(fields[0], "Bearer") {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		var identity token.Identity
		var err error
<<<<<<< HEAD
		switch mode {
		case ModeVulnerable:
			identity, err = token.ValidateVulnerable(fields[1])
		case ModeConfusion:
			identity, err = token.ValidateConfusable(fields[1])
		default:
=======
		if vulnerable {
			identity, err = token.ValidateVulnerable(fields[1])
		} else {
>>>>>>> 9f39da7c6fcd9d86cffe9a3ba7e82a6100ca93e2
			identity, err = token.Validate(fields[1], secret)
		}
		if err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		ctx := context.WithValue(r.Context(), identityKey{}, identity)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func Identity(ctx context.Context) (token.Identity, bool) {
	identity, ok := ctx.Value(identityKey{}).(token.Identity)
	return identity, ok
}
