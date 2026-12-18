package middleware

import (
	"context"
	"net/http"
	"strings"

	"jwt-demo/internal/token"
)

type identityKey struct{}

func RequireToken(secret []byte, vulnerable bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fields := strings.Fields(r.Header.Get("Authorization"))
		if len(fields) != 2 || !strings.EqualFold(fields[0], "Bearer") {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		var identity token.Identity
		var err error
		if vulnerable {
			identity, err = token.ValidateVulnerable(fields[1])
		} else {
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
