package main

import "testing"

func TestBucket(t *testing.T) {
	b := NewBucket(2)
	if !b.Allow() || !b.Allow() {
		t.Fatal("first two requests should pass")
	}
	if b.Allow() {
		t.Fatal("bucket should be empty")
	}
}
