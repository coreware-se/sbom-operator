package nodeevidence

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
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
