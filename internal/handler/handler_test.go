package handler

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"jwt-demo/internal/middleware"
)

func TestLoginCreatesSessionForProtectedProfile(t *testing.T) {
	secret := []byte(strings.Repeat("s", 32))
	api := NewAPI("student", "demo-password", secret, time.Minute)
	login := httptest.NewRecorder()
	api.Login().ServeHTTP(login, httptest.NewRequest(
		http.MethodPost,
		"/api/login",
		bytes.NewBufferString(`{"username":"student","password":"demo-password"}`),
	))
	if login.Code != http.StatusOK {
		t.Fatalf("login status = %d, want %d", login.Code, http.StatusOK)
	}

	var response struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(login.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.Token == "" {
		t.Fatal("login response did not contain a token")
	}

	profile := httptest.NewRecorder()
	protected := middleware.RequireToken(secret, api.Profile())
	request := httptest.NewRequest(http.MethodGet, "/api/profile", nil)
	request.Header.Set("Authorization", "Bearer "+response.Token)
	protected.ServeHTTP(profile, request)
	if profile.Code != http.StatusOK {
		t.Fatalf("profile status = %d, want %d", profile.Code, http.StatusOK)
	}
	if !strings.Contains(profile.Body.String(), `"username":"student"`) {
		t.Fatalf("profile response = %q, want student username", profile.Body.String())
	}
}

func TestProfileRequiresValidToken(t *testing.T) {
	secret := []byte(strings.Repeat("s", 32))
	api := NewAPI("student", "demo-password", secret, time.Minute)
	profile := httptest.NewRecorder()
	middleware.RequireToken(secret, api.Profile()).ServeHTTP(
		profile,
		httptest.NewRequest(http.MethodGet, "/api/profile", nil),
	)
	if profile.Code != http.StatusUnauthorized {
		t.Fatalf("profile status = %d, want %d", profile.Code, http.StatusUnauthorized)
	}
}
