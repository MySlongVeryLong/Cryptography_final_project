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

type API struct {
	username string
	password string
	secret   []byte
	tokenTTL time.Duration
}

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func NewAPI(username, password string, secret []byte, tokenTTL time.Duration) *API {
	return &API{
		username: username,
		password: password,
		secret:   secret,
		tokenTTL: tokenTTL,
	}
}

func (api *API) Login() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var request loginRequest
		if err := decodeJSON(w, r, &request); err != nil {
			http.Error(w, "invalid JSON request", http.StatusBadRequest)
			return
		}

		usernameOK := subtle.ConstantTimeCompare([]byte(request.Username), []byte(api.username))
		passwordOK := subtle.ConstantTimeCompare([]byte(request.Password), []byte(api.password))
		if usernameOK != 1 || passwordOK != 1 {
			http.Error(w, "invalid credentials", http.StatusUnauthorized)
			return
		}

		rawToken, err := token.Issue(api.username, api.secret, api.tokenTTL)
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
		username, ok := middleware.Username(r.Context())
		if !ok {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		writeJSON(w, http.StatusOK, struct {
			Username string `json:"username"`
		}{Username: username})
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
