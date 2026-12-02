package main

import (
    "fmt"
    "net/http" 
    "encoding/json" // convert data into JSON
)

//Message(name of struct), Text(field of struct)
type Message struct {
 
	Text string `json:"text"`
}

// receive data in JSON format
type User struct {
        // Name is expected field	
	Name string `json:"name"` 

}

func homeHandler(w http.ResponseWriter, r *http.Request) { 

    w.Header().Set("Content-Type", "application/json")

    response := Message{
	Text: "Hello there!",
    }
    
    json.NewEncoder(w).Encode(response)

    
    fmt.Fprintln(w, "Hello from Go!")

}

func aboutHandler(w http.ResponseWriter, r *http.Request) {
    fmt.Fprintln(w, "This is the about page.")
}

func userHandler(w http.ResponseWriter, r *http.Request) {
	var user User
	// r.Body read http request which contain json data
	// Decode(&user) convert json back into struct
	// &user, & mean the memory address of a variable
	err := json.NewDecoder(r.Body).Decode(&user) 
	if err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
	}

	fmt.Fprintf(w, "Hello, %s!\n", user.Name)
}

func main() {

    http.HandleFunc("/", homeHandler)
    http.HandleFunc("/about", aboutHandler)
    http.HandleFunc("/user", userHandler)

    fmt.Println("Server running on :8080")

    err := http.ListenAndServe(":8080", nil)
    if err != nil {
        fmt.Println("Error starting server:", err)
    }// r.body read http request which contain json data
}
