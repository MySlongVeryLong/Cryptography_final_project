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

	vulnerable := os.Getenv("MODE") == "vulnerable"
	var secret []byte
	if !vulnerable {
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
	api := handler.NewAPI(users, secret, 15*time.Minute, vulnerable)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/login", api.Login())
	mux.Handle("GET /api/profile", middleware.RequireToken(secret, vulnerable, api.Profile()))
	mux.Handle("GET /api/admin", middleware.RequireToken(secret, vulnerable, api.Admin()))
	mux.Handle("GET /", http.FileServer(http.Dir("web")))

	addr := os.Getenv("ADDR")
	if addr == "" {
		addr = ":8080"
	}
	mode := "secure"
	if vulnerable {
		mode = "vulnerable"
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
