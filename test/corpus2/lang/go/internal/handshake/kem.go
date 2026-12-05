// Package handshake runs the key setup between attestd and its build agents.
//
// The agent publishes an encapsulation key; the server encapsulates to it and
// both sides stretch the shared secret into one key per direction. The
// transcript (both hellos) is the salt, so a replayed offer yields new keys.
package handshake

import (
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/sha256"
	"errors"
	"fmt"
)

const (
	labelClientToServer = "attestd/v2 c2s"
	labelServerToClient = "attestd/v2 s2c"
	sessionKeyLen       = 32
)

// Keys are the two directional session keys.
type Keys struct {
	ClientToServer []byte
	ServerToClient []byte
}

// Agent holds the agent's decapsulation key for one session.
type Agent struct {
	dk *mlkem.DecapsulationKey768
}

// NewAgent creates a fresh key pair; call once per connection.
func NewAgent() (*Agent, error) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, fmt.Errorf("handshake: generate: %w", err)
	}
	return &Agent{dk: dk}, nil
}

// Offer is what the agent sends first.
func (a *Agent) Offer() []byte {
	return a.dk.EncapsulationKey().Bytes()
}

// Accept runs on the server: it encapsulates to the agent's offer.
func Accept(offer, transcript []byte) ([]byte, *Keys, error) {
	ek, err := mlkem.NewEncapsulationKey768(offer)
	if err != nil {
		return nil, nil, fmt.Errorf("handshake: bad offer: %w", err)
	}
	shared, ciphertext := ek.Encapsulate()
	keys, err := derive(shared, transcript)
	if err != nil {
		return nil, nil, err
	}
	return ciphertext, keys, nil
}

// Finish runs on the agent with the server's ciphertext.
func (a *Agent) Finish(ciphertext, transcript []byte) (*Keys, error) {
	if len(ciphertext) != mlkem.CiphertextSize768 {
		return nil, errors.New("handshake: ciphertext has the wrong length")
	}
	shared, err := a.dk.Decapsulate(ciphertext)
	if err != nil {
		return nil, fmt.Errorf("handshake: decapsulate: %w", err)
	}
	return derive(shared, transcript)
}

func derive(shared, transcript []byte) (*Keys, error) {
	c2s, err := hkdf.Key(sha256.New, shared, transcript, labelClientToServer, sessionKeyLen)
	if err != nil {
		return nil, err
	}
	s2c, err := hkdf.Key(sha256.New, shared, transcript, labelServerToClient, sessionKeyLen)
	if err != nil {
		return nil, err
	}
	return &Keys{ClientToServer: c2s, ServerToClient: s2c}, nil
}
