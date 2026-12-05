// Package attest produces signed build statements: "this artifact, with this
// digest, was built by this builder at this time".
package attest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"time"
)

// ErrBadSignature is returned when an envelope does not verify.
var ErrBadSignature = errors.New("attest: signature does not verify")

// Statement is a minimal in-toto style statement.
type Statement struct {
	Subject string            `json:"subject"`
	Digest  map[string]string `json:"digest"`
	Builder string            `json:"builder"`
	BuiltAt time.Time         `json:"builtAt"`
}

// Envelope carries the exact payload bytes that were signed.
type Envelope struct {
	Payload   []byte `json:"payload"`
	Signature []byte `json:"signature"`
	KeyID     string `json:"keyid"`
}

// Signer holds one signing key. Keys are per-builder and rotated weekly.
type Signer struct {
	key   *ecdsa.PrivateKey
	keyID string
}

// NewSigner generates a fresh builder key.
func NewSigner() (*Signer, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("attest: generate key: %w", err)
	}
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		return nil, err
	}
	fp := sha256.Sum256(der)
	return &Signer{key: k, keyID: hex.EncodeToString(fp[:8])}, nil
}

// DigestArtifact streams an artifact and returns its hex digest for Statement.Digest.
func DigestArtifact(r io.Reader) (string, error) {
	h := sha256.New()
	if _, err := io.Copy(h, r); err != nil {
		return "", fmt.Errorf("attest: read artifact: %w", err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Sign serialises the statement and signs the serialised bytes.
func (s *Signer) Sign(st Statement) (*Envelope, error) {
	payload, err := json.Marshal(st)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(payload)
	sig, err := ecdsa.SignASN1(rand.Reader, s.key, digest[:])
	if err != nil {
		return nil, fmt.Errorf("attest: sign: %w", err)
	}
	return &Envelope{Payload: payload, Signature: sig, KeyID: s.keyID}, nil
}

// PublicKeyPEM exports the verification key for the trust bundle.
func (s *Signer) PublicKeyPEM() ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(&s.key.PublicKey)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}

// Verify checks an envelope against a builder's public key and returns the statement.
func Verify(pub *ecdsa.PublicKey, env *Envelope) (*Statement, error) {
	if pub == nil || pub.Curve != elliptic.P256() {
		return nil, errors.New("attest: unexpected key type")
	}
	digest := sha256.Sum256(env.Payload)
	if !ecdsa.VerifyASN1(pub, digest[:], env.Signature) {
		return nil, ErrBadSignature
	}
	var st Statement
	if err := json.Unmarshal(env.Payload, &st); err != nil {
		return nil, fmt.Errorf("attest: payload: %w", err)
	}
	return &st, nil
}
