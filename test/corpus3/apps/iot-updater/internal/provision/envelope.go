// Package provision delivers first-boot secrets (Wi-Fi credentials, the fleet
// enrolment token) from the factory station to a new device.
//
// On first power-up the device makes a key pair and prints the public half on the
// USB console. The station encapsulates to it, seals the secrets under the shared
// key, and writes the envelope back over the same console.
package provision

import (
	"crypto/mlkem"
	"crypto/rand"
	"errors"
	"fmt"

	"golang.org/x/crypto/chacha20poly1305"
)

// Envelope is what the station writes back to the device.
type Envelope struct {
	KEMCiphertext []byte `json:"kem_ct"`
	Nonce         []byte `json:"nonce"`
	Sealed        []byte `json:"sealed"`
}

var ErrOpen = errors.New("provision: envelope did not open")

// SealForDevice runs on the factory station.
func SealForDevice(devicePublic []byte, deviceSerial string, secrets []byte) (*Envelope, error) {
	ek, err := mlkem.NewEncapsulationKey768(devicePublic)
	if err != nil {
		return nil, fmt.Errorf("provision: device public key: %w", err)
	}
	shared, kemCT := ek.Encapsulate()

	aead, err := chacha20poly1305.New(shared)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, chacha20poly1305.NonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}

	return &Envelope{
		KEMCiphertext: kemCT,
		Nonce:         nonce,
		Sealed:        aead.Seal(nil, nonce, secrets, []byte(deviceSerial)),
	}, nil
}

// DeviceKey runs on the device. The seed is kept in the secure element between boots.
type DeviceKey struct {
	dk *mlkem.DecapsulationKey768
}

func NewDeviceKey() (*DeviceKey, error) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	return &DeviceKey{dk: dk}, nil
}

func RestoreDeviceKey(seed []byte) (*DeviceKey, error) {
	dk, err := mlkem.NewDecapsulationKey768(seed)
	if err != nil {
		return nil, fmt.Errorf("provision: stored seed: %w", err)
	}
	return &DeviceKey{dk: dk}, nil
}

// Public is what the device prints on the console.
func (d *DeviceKey) Public() []byte { return d.dk.EncapsulationKey().Bytes() }

// Seed is what the device writes to the secure element.
func (d *DeviceKey) Seed() []byte { return d.dk.Bytes() }

func (d *DeviceKey) Open(env *Envelope, deviceSerial string) ([]byte, error) {
	shared, err := d.dk.Decapsulate(env.KEMCiphertext)
	if err != nil {
		return nil, ErrOpen
	}
	aead, err := chacha20poly1305.New(shared)
	if err != nil {
		return nil, err
	}
	if len(env.Nonce) != aead.NonceSize() {
		return nil, ErrOpen
	}
	out, err := aead.Open(nil, env.Nonce, env.Sealed, []byte(deviceSerial))
	if err != nil {
		return nil, ErrOpen
	}
	return out, nil
}
