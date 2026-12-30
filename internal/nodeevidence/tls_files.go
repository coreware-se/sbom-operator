package nodeevidence

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"time"
)

func loadTLSFiles(certFile, keyFile, caFile string) (tls.Certificate, *x509.CertPool, error) {
	var cert tls.Certificate
	var err error
	if certFile == keyFile {
		bundle, readErr := os.ReadFile(certFile)
		if readErr != nil {
			return cert, nil, fmt.Errorf("read credential bundle: %w", readErr)
		}
		cert, err = tls.X509KeyPair(bundle, bundle)
	} else {
		cert, err = tls.LoadX509KeyPair(certFile, keyFile)
	}
	if err != nil {
		return cert, nil, fmt.Errorf("load TLS certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return cert, nil, fmt.Errorf("parse TLS certificate: %w", err)
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return cert, nil, fmt.Errorf("TLS certificate is not currently valid")
	}
	ca, err := os.ReadFile(caFile)
	if err != nil {
		return cert, nil, fmt.Errorf("read TLS CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return cert, nil, fmt.Errorf("invalid TLS CA")
	}
	return cert, pool, nil
}

// AgentTLSConfigFromFiles reloads the certificate bundle and trust roots on each handshake.
func AgentTLSConfigFromFiles(certFile, keyFile, caFile, clientURI string) (*tls.Config, error) {
	load := func() (*tls.Config, error) {
		cert, pool, err := loadTLSFiles(certFile, keyFile, caFile)
		if err != nil {
			return nil, err
		}
		return AgentTLSConfig(cert, pool, clientURI)
	}
	if _, err := load(); err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			return load()
		},
	}, nil
}
