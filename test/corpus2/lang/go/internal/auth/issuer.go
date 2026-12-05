// Package auth mints and checks the short-lived tokens build agents present
// to the attestd API.
package auth

import (
	"crypto/ecdsa"
	"errors"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const issuerName = "attestd"

// signingMethod is the only algorithm we mint or accept.
var signingMethod = jwt.SigningMethodES256

// ErrUnauthorized is what handlers map to a 401.
var ErrUnauthorized = errors.New("auth: token rejected")

// Issuer owns the token signing key.
type Issuer struct {
	key *ecdsa.PrivateKey
	kid string
	ttl time.Duration
}

// NewIssuer parses the PEM key delivered by the secrets operator.
func NewIssuer(pemKey []byte, kid string, ttl time.Duration) (*Issuer, error) {
	key, err := jwt.ParseECPrivateKeyFromPEM(pemKey)
	if err != nil {
		return nil, fmt.Errorf("auth: parse signing key: %w", err)
	}
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	return &Issuer{key: key, kid: kid, ttl: ttl}, nil
}

// Mint returns a signed token for one agent.
func (i *Issuer) Mint(agentID string, audience ...string) (string, error) {
	now := time.Now()
	claims := jwt.RegisteredClaims{
		Issuer:    issuerName,
		Subject:   agentID,
		Audience:  audience,
		IssuedAt:  jwt.NewNumericDate(now),
		NotBefore: jwt.NewNumericDate(now.Add(-30 * time.Second)),
		ExpiresAt: jwt.NewNumericDate(now.Add(i.ttl)),
	}
	tok := jwt.NewWithClaims(signingMethod, claims)
	tok.Header["kid"] = i.kid
	return tok.SignedString(i.key)
}

// Check validates a presented token and returns its claims.
func (i *Issuer) Check(raw, audience string) (*jwt.RegisteredClaims, error) {
	claims := &jwt.RegisteredClaims{}
	_, err := jwt.ParseWithClaims(raw, claims,
		func(t *jwt.Token) (any, error) { return &i.key.PublicKey, nil },
		jwt.WithValidMethods([]string{signingMethod.Alg()}),
		jwt.WithIssuer(issuerName),
		jwt.WithAudience(audience),
		jwt.WithExpirationRequired(),
		jwt.WithLeeway(30*time.Second),
	)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnauthorized, err)
	}
	return claims, nil
}
