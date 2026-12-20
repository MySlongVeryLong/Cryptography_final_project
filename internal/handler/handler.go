package handler

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"time"

	"jwt-demo/internal/middleware"
	"jwt-demo/internal/token"
)

type User struct {
	Username string `json:"username"`
	Password string `json:"password"`
	Role     string `json:"role"`
}

type API struct {
	users    map[string]User
	secret   []byte
	tokenTTL time.Duration
	mode     string
}

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func NewAPI(users []User, secret []byte, tokenTTL time.Duration, mode string) *API {
	byName := make(map[string]User, len(users))
	for _, user := range users {
		byName[user.Username] = user
	}
	return &API{
		users:    byName,
		secret:   secret,
		tokenTTL: tokenTTL,
		mode:     mode,
	}
}

func (api *API) Login() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var request loginRequest
		if err := decodeJSON(w, r, &request); err != nil {
			http.Error(w, "invalid JSON request", http.StatusBadRequest)
			return
		}

		user, ok := api.users[request.Username]
		usernameOK := 0
		if ok {
			usernameOK = subtle.ConstantTimeCompare([]byte(request.Username), []byte(user.Username))
		}
		passwordOK := subtle.ConstantTimeCompare([]byte(request.Password), []byte(user.Password))
		if usernameOK != 1 || passwordOK != 1 {
			http.Error(w, "invalid credentials", http.StatusUnauthorized)
			return
		}

		var rawToken string
		var err error
		switch api.mode {
		case middleware.ModeVulnerable:
			rawToken, err = token.IssueVulnerable(user.Username, user.Role)
		case middleware.ModeConfusion:
			rawToken, err = token.IssueRS256(user.Username, user.Role)
		default:
			rawToken, err = token.Issue(user.Username, user.Role, api.secret, api.tokenTTL)
		}
		if err != nil {
			http.Error(w, "could not create session", http.StatusInternalServerError)
			return
		}

		writeJSON(w, http.StatusOK, struct {
			Token string `json:"token"`
		}{Token: rawToken})
	}
}

func (api *API) Profile() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		identity, ok := middleware.Identity(r.Context())
		if !ok {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		writeJSON(w, http.StatusOK, identity)
	})
}

func (api *API) Admin() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		identity, ok := middleware.Identity(r.Context())
		if !ok {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if identity.Role != token.RoleAdmin {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{
			"message":  "admin panel",
			"username": identity.Username,
		})
	})
}

// PublicKey serves the RSA public key in confusion mode, like a JWKS endpoint.
func (api *API) PublicKey() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		pub, err := token.PublicKeyPEM()
		if err != nil {
			http.Error(w, "could not load public key", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/x-pem-file")
		if _, err := w.Write(pub); err != nil {
			log.Printf("write public key: %v", err)
		}
	}
}

func decodeJSON(w http.ResponseWriter, r *http.Request, destination any) error {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("request must contain one JSON value")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(value); err != nil {
		log.Printf("write JSON response: %v", err)
	}
}
