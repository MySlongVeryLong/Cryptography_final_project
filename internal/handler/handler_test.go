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
	"jwt-demo/internal/token"
)

func testAPI(secret []byte, mode string) *API {
	users := []User{{Username: "student", Password: "demo-password", Role: "user"}}
	return NewAPI(users, secret, time.Minute, mode)
}

func TestLoginCreatesSessionForProtectedProfile(t *testing.T) {
	secret := []byte(strings.Repeat("s", 32))
	api := testAPI(secret, middleware.ModeSecure)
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
	protected := middleware.RequireToken(secret, middleware.ModeSecure, api.Profile())
	request := httptest.NewRequest(http.MethodGet, "/api/profile", nil)
	request.Header.Set("Authorization", "Bearer "+response.Token)
	protected.ServeHTTP(profile, request)
	if profile.Code != http.StatusOK {
		t.Fatalf("profile status = %d, want %d", profile.Code, http.StatusOK)
	}
	if !strings.Contains(profile.Body.String(), `"username":"student"`) ||
		!strings.Contains(profile.Body.String(), `"role":"user"`) {
		t.Fatalf("profile response = %q, want student/user", profile.Body.String())
	}
}

func TestProfileRequiresValidToken(t *testing.T) {
	secret := []byte(strings.Repeat("s", 32))
	api := testAPI(secret, middleware.ModeSecure)
	profile := httptest.NewRecorder()
	middleware.RequireToken(secret, middleware.ModeSecure, api.Profile()).ServeHTTP(
		profile,
		httptest.NewRequest(http.MethodGet, "/api/profile", nil),
	)
	if profile.Code != http.StatusUnauthorized {
		t.Fatalf("profile status = %d, want %d", profile.Code, http.StatusUnauthorized)
	}
}

func TestVulnerableAdminAcceptsForgedAdminRole(t *testing.T) {
	api := testAPI(nil, middleware.ModeVulnerable)
	forged := "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJ1c2VybmFtZSI6InN0dWRlbnQiLCJyb2xlIjoiYWRtaW4ifQ."
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/api/admin", nil)
	request.Header.Set("Authorization", "Bearer "+forged)
	middleware.RequireToken(nil, middleware.ModeVulnerable, api.Admin()).ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"username":"student"`) {
		t.Fatalf("admin = %d %q, want forged admin role accepted", response.Code, response.Body.String())
	}
}

func TestConfusionAdminAcceptsForgedAdminRole(t *testing.T) {
	api := testAPI(nil, middleware.ModeConfusion)
	pub, err := token.PublicKeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	forged := token.ForgeAlgConfusionToken("student", token.RoleAdmin, pub)
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/api/admin", nil)
	request.Header.Set("Authorization", "Bearer "+forged)
	middleware.RequireToken(nil, middleware.ModeConfusion, api.Admin()).ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"username":"student"`) {
		t.Fatalf("admin = %d %q, want forged admin role accepted", response.Code, response.Body.String())
	}
}
