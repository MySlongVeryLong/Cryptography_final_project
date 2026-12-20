package main

import (
	"errors"
	"log"
	"net/http"
	"os"
	"time"

	"jwt-demo/internal/handler"
	"jwt-demo/internal/middleware"
	"jwt-demo/internal/token"
)

func main() {
	userPassword, err := requiredEnv("DEMO_PASSWORD")
	if err != nil {
		log.Fatal(err)
	}
	adminPassword, err := requiredEnv("ADMIN_PASSWORD")
	if err != nil {
		log.Fatal(err)
	}

	mode := os.Getenv("MODE")
	if mode == "" {
		mode = middleware.ModeSecure
	}
	switch mode {
	case middleware.ModeSecure, middleware.ModeVulnerable, middleware.ModeConfusion:
	default:
		log.Fatalf("MODE must be %q, %q, or %q", middleware.ModeSecure, middleware.ModeVulnerable, middleware.ModeConfusion)
	}

	var secret []byte
	if mode == middleware.ModeSecure {
		value, err := requiredEnv("JWT_SECRET")
		if err != nil {
			log.Fatal(err)
		}
		if len(value) < 32 {
			log.Fatal("JWT_SECRET must be at least 32 bytes")
		}
		secret = []byte(value)
	}

	users := []handler.User{
		{Username: "student", Password: userPassword, Role: token.RoleUser},
		{Username: "admin", Password: adminPassword, Role: token.RoleAdmin},
	}
	api := handler.NewAPI(users, secret, 15*time.Minute, mode)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/login", api.Login())
	mux.Handle("GET /api/profile", middleware.RequireToken(secret, mode, api.Profile()))
	mux.Handle("GET /api/admin", middleware.RequireToken(secret, mode, api.Admin()))
	if mode == middleware.ModeConfusion {
		mux.HandleFunc("GET /api/pubkey", api.PublicKey())
	}
	mux.Handle("GET /", http.FileServer(http.Dir("web")))

	addr := os.Getenv("ADDR")
	if addr == "" {
		addr = ":8080"
	}
	server := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	log.Printf("JWT demo (%s mode) listening on %s", mode, addr)
	log.Fatal(server.ListenAndServe())
}

func requiredEnv(name string) (string, error) {
	value, ok := os.LookupEnv(name)
	if !ok || value == "" {
		return "", errors.New(name + " must be set")
	}
	return value, nil
}
