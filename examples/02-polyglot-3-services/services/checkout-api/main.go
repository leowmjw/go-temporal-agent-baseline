// checkout-api: Go HTTP service with contract tests. Profile: profile-go-api.
package main

import (
	"encoding/json"
	"net/http"
)

type checkout struct {
	CartID string  `json:"cart_id"`
	Total  float64 `json:"total"`
	Risk   float64 `json:"risk"`
}

func main() {
	http.HandleFunc("/checkout", func(w http.ResponseWriter, r *http.Request) {
		var c checkout
		if err := json.NewDecoder(r.Body).Decode(&c); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		status := "accepted"
		if c.Risk > 0.8 {
			status = "review"
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"status": status, "cart_id": c.CartID})
	})
	_ = http.ListenAndServe(":8090", nil)
}
