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
	users      map[string]User
	secret     []byte
	tokenTTL   time.Duration
	vulnerable bool
}

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func NewAPI(users []User, secret []byte, tokenTTL time.Duration, vulnerable bool) *API {
	byName := make(map[string]User, len(users))
	for _, user := range users {
		byName[user.Username] = user
	}
	return &API{
		users:      byName,
		secret:     secret,
		tokenTTL:   tokenTTL,
		vulnerable: vulnerable,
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
		if api.vulnerable {
			rawToken, err = token.IssueVulnerable(user.Username, user.Role)
		} else {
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
