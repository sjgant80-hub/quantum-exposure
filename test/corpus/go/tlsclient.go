package client

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"net/http"
)

func NewPQClient() *http.Client {
	cfg := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}
	return &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}}
}

// WrapKey encrypts a data-encryption key for the key service.
func WrapKey(pub *rsa.PublicKey, dek []byte) ([]byte, error) {
	return rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, dek, []byte("dek-v1"))
}
