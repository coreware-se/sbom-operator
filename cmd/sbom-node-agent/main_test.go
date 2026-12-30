package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ckotzbauer/sbom-operator/internal/nodeevidence"
	"github.com/stretchr/testify/require"
)

type readinessReader struct{}

func (readinessReader) Resolve(context.Context, string) (string, error) {
	return "sha256:" + strings.Repeat("a", 64), nil
}

func writeReadinessCredentials(t *testing.T, dir string, notBefore, notAfter time.Time) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: notBefore, NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	bundle := append(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), certPEM...)
	bundleFile, caFile := filepath.Join(dir, "bundle.pem"), filepath.Join(dir, "ca.pem")
	require.NoError(t, os.WriteFile(bundleFile, bundle, 0600))
	require.NoError(t, os.WriteFile(caFile, certPEM, 0600))
	return bundleFile, caFile
}

func TestReadinessRequiresSocketAndListener(t *testing.T) {
	dir, err := os.MkdirTemp("", "sbom-ready-")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, os.Remove(dir)) })
	socket := filepath.Join(dir, "containerd.sock")
	unixListener, err := net.Listen("unix", socket)
	require.NoError(t, err)
	server := nodeevidence.ProxyHTTPServer(readinessReader{}, func(context.Context) error { return nil })
	go func() { _ = server.Serve(unixListener) }()
	t.Cleanup(func() { require.NoError(t, server.Close()) })
	tcpListener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	address := tcpListener.Addr().String()
	now := time.Now()
	bundle, ca := writeReadinessCredentials(t, dir, now.Add(-time.Hour), now.Add(time.Hour))
	t.Cleanup(func() {
		require.NoError(t, os.Remove(bundle))
		require.NoError(t, os.Remove(ca))
	})
	check := func(ctx context.Context, socket string) error {
		return checkReadiness(ctx, socket, address, bundle, bundle, ca, "spiffe://example/operator")
	}

	require.NoError(t, check(context.Background(), socket))
	require.ErrorContains(t, check(context.Background(), "relative.sock"), "absolute clean path")
	require.ErrorContains(t, check(context.Background(), filepath.Join(dir, "missing.sock")), "evidence proxy unavailable")

	require.NoError(t, os.WriteFile(bundle, []byte("invalid"), 0600))
	require.ErrorContains(t, check(context.Background(), socket), "agent TLS credentials unavailable")
	writeReadinessCredentials(t, dir, now.Add(-time.Hour), now.Add(time.Hour))
	require.NoError(t, os.WriteFile(ca, []byte("invalid"), 0600))
	require.ErrorContains(t, check(context.Background(), socket), "agent TLS credentials unavailable")
	writeReadinessCredentials(t, dir, now.Add(-2*time.Hour), now.Add(-time.Hour))
	require.ErrorContains(t, check(context.Background(), socket), "not currently valid")
	writeReadinessCredentials(t, dir, now.Add(time.Hour), now.Add(2*time.Hour))
	require.ErrorContains(t, check(context.Background(), socket), "not currently valid")
	writeReadinessCredentials(t, dir, now.Add(-time.Hour), now.Add(time.Hour))
	require.NoError(t, check(context.Background(), socket))

	require.NoError(t, tcpListener.Close())
	require.ErrorContains(t, check(context.Background(), socket), "agent listener unavailable")

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.Error(t, check(ctx, socket))
}
