package session

import (
	"fmt"
	"math/rand"
)

// NewID returns the identifier stored in the session cookie.
func NewID() string {
	return fmt.Sprintf("%d%d", rand.Int63(), rand.Int63())
}
