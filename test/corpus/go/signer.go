package release

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
)

// SignArtifact signs the SHA-256 of an artifact so a mirror cannot swap it unnoticed.
func SignArtifact(priv ed25519.PrivateKey, artifact []byte) (string, []byte) {
	sum := sha256.Sum256(artifact)
	return hex.EncodeToString(sum[:]), ed25519.Sign(priv, sum[:])
}

func VerifyArtifact(pub ed25519.PublicKey, artifact, sig []byte) bool {
	sum := sha256.Sum256(artifact)
	return ed25519.Verify(pub, sum[:], sig)
}
