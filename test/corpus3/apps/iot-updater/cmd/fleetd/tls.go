package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"os"
)

// Defaults point at the dev certificate and key checked in under certs/ so that
// `go run ./cmd/fleetd` works on a fresh clone. Production sets all three paths
// through the environment.
const (
	defaultCertFile = "certs/fleetd-dev.crt"
	defaultKeyFile  = "certs/fleetd-dev.key"
	defaultCAFile   = "certs/device-ca-dev.pem"
)

func envOr(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}

// serverTLSConfig builds the listener config for the device API.
// Devices on firmware 4.1 and later negotiate the hybrid group; older boards fall back.
func serverTLSConfig(log *slog.Logger) (*tls.Config, error) {
	certFile := envOr("FLEETD_TLS_CERT", defaultCertFile)
	keyFile := envOr("FLEETD_TLS_KEY", defaultKeyFile)

	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("fleetd: loading server certificate: %w", err)
	}

	caPEM, err := os.ReadFile(envOr("FLEETD_DEVICE_CA", defaultCAFile))
	if err != nil {
		return nil, fmt.Errorf("fleetd: reading device CA: %w", err)
	}
	devices := x509.NewCertPool()
	if !devices.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("fleetd: device CA file holds no certificates")
	}

	cfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{pair},
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768,
			tls.X25519,
			tls.CurveP256,
		},
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs:  devices,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("fleetd: device presented no certificate")
			}
			log.Debug("device connected",
				"cn", cs.PeerCertificates[0].Subject.CommonName,
				"version", tls.VersionName(cs.Version))
			return nil
		},
	}
	return cfg, nil
}
