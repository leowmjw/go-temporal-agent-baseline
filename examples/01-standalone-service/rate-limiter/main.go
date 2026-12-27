// Example 1 workload: a token-bucket rate limiter the agent edits inside
// the microVM during a Level 2 run.
package main

import "fmt"

// Bucket is a simple token bucket.
type Bucket struct {
	capacity int
	tokens   int
}

func NewBucket(capacity int) *Bucket {
	return &Bucket{capacity: capacity, tokens: capacity}
}

// Allow consumes one token if available.
func (b *Bucket) Allow() bool {
	if b.tokens <= 0 {
		return false
	}
	b.tokens--
	return true
}

func main() {
	b := NewBucket(3)
	for i := 0; i < 5; i++ {
		fmt.Println("request", i, "allowed:", b.Allow())
	}
}
