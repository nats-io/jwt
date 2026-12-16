module github.com/nats-io/jwt/v2

go 1.27.0

require github.com/nats-io/nkeys v0.5.2-0.20261216203550-f9f7cb9f6875

retract (
	// Signed ML-DSA JWTs with non-standard ContextJWTV2 instead of RFC 9964 empty context; use v2.9.1 or later.
	v2.9.0
	v2.7.1 // contains retractions only
	v2.7.0 // includes case insensitive changes to tags that break jetstream placement
)

require (
	golang.org/x/crypto v0.52.0 // indirect
	golang.org/x/sys v0.45.0 // indirect
)
