package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCheckoutContract(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"status": "accepted", "cart_id": "c1"})
	}))
	defer srv.Close()
	resp, err := http.Post(srv.URL+"/checkout", "application/json",
		bytes.NewBufferString(`{"cart_id":"c1","total":10,"risk":0.1}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]string
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if out["status"] != "accepted" {
		t.Fatalf("unexpected status %q", out["status"])
	}
}
