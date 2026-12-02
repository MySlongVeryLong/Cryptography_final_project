package main

import (
	
	"fmt"
	"net/http"
	"encoding/json"
)

func homeHandler(w http.ResponseWriter, r *http.Request){
	
	fmt.Fprintln(w,"Hello from /")
}

func registerHandler(w http.ResponseWriter, r *http.Request){

	fmt.Fprintln(w, " Hello from register")
	
}

func loginHandler(w http.ResponseWriter, r *http.Request){
	
	fmt.Fprintln(w, "Hell from login")
}

func main() {

  http.HandleFunc("/", homeHandler)
  http.HandleFunc("/register", registerHandler)
  http.HandleFunc("/login", loginHandler)

  fmt.Println("Server running on port:8080")

  err := http.ListenAndServe(":8080", nil)

  if err != nil {
	
	  fmt.Println("Error starting server:", err)
  }
}
