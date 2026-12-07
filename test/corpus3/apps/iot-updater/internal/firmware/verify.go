// Package firmware checks an update bundle before the updater hands it to the bootloader.
//
// A bundle is three files: manifest.json, manifest.sig (64 raw bytes) and image.bin.
// The manifest is signed by a release key; the image is pinned by the digest that
// the manifest carries.
package firmware

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
)

// Release keys, newest first. Public halves only; the private halves live in the release HSM.
var releaseKeys = []string{
	"8c1f4e7a2b90d36e5f17a4c8b2e09d6f3a7c15e84b2d90f6a1e3c7b5d8f02a49",
	"e47b0c9d2f5a183e6b0d4c7f9a2e15b8c3d6f09e1a4b7c2d5e8f0a3b6c9d1e24",
}

// Manifest describes one image.
type Manifest struct {
	Product     string `json:"product"`
	Version     string `json:"version"`
	MinBoot     string `json:"min_boot"`
	ImageSize   int64  `json:"image_size"`
	ImageSHA256 string `json:"image_sha256"`
}

var (
	ErrUntrusted   = errors.New("firmware: manifest not signed by a release key")
	ErrImageDigest = errors.New("firmware: image digest does not match manifest")
	ErrImageSize   = errors.New("firmware: image size does not match manifest")
)

func trustedKeys() ([]ed25519.PublicKey, error) {
	keys := make([]ed25519.PublicKey, 0, len(releaseKeys))
	for i, h := range releaseKeys {
		b, err := hex.DecodeString(h)
		if err != nil || len(b) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("firmware: release key %d malformed", i)
		}
		keys = append(keys, ed25519.PublicKey(b))
	}
	return keys, nil
}

// VerifyManifest checks the detached signature and then parses the manifest.
func VerifyManifest(raw, sig []byte) (*Manifest, error) {
	if len(sig) != ed25519.SignatureSize {
		return nil, ErrUntrusted
	}
	keys, err := trustedKeys()
	if err != nil {
		return nil, err
	}

	trusted := false
	for _, k := range keys {
		if ed25519.Verify(k, raw, sig) {
			trusted = true
			break
		}
	}
	if !trusted {
		return nil, ErrUntrusted
	}

	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("firmware: manifest: %w", err)
	}
	return &m, nil
}

// VerifyImage streams the image through the hash and compares it with the pinned digest.
func VerifyImage(path string, m *Manifest) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return fmt.Errorf("firmware: reading image: %w", err)
	}
	if n != m.ImageSize {
		return ErrImageSize
	}

	want, err := hex.DecodeString(m.ImageSHA256)
	if err != nil || len(want) != sha256.Size {
		return ErrImageDigest
	}
	if subtle.ConstantTimeCompare(h.Sum(nil), want) != 1 {
		return ErrImageDigest
	}
	return nil
}
