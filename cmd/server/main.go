package main

import (
	"errors"
	"log"
	"net/http"
	"os"
	"time"

	"jwt-demo/internal/handler"
	"jwt-demo/internal/middleware"
)

func main() {
	username, err := requiredEnv("DEMO_USERNAME")
	if err != nil {
		log.Fatal(err)
	}
	password, err := requiredEnv("DEMO_PASSWORD")
	if err != nil {
		log.Fatal(err)
	}
	secret, err := requiredEnv("JWT_SECRET")
	if err != nil {
		log.Fatal(err)
	}
	if len(secret) < 32 {
		log.Fatal("JWT_SECRET must be at least 32 bytes")
	}

	api := handler.NewAPI(username, password, []byte(secret), 15*time.Minute)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/login", api.Login())
	mux.Handle("GET /api/profile", middleware.RequireToken([]byte(secret), api.Profile()))

	server := &http.Server{
		Addr:              ":8080",
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	log.Println("JWT demo listening on :8080")
	log.Fatal(server.ListenAndServe())
}

func requiredEnv(name string) (string, error) {
	value, ok := os.LookupEnv(name)
	if !ok || value == "" {
		return "", errors.New(name + " must be set")
	}
	return value, nil
}
