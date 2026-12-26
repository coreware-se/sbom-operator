package nodeevidence

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type agentReader struct{}

func (agentReader) Resolve(_ context.Context, id string) (string, error) {
	if strings.HasPrefix(id, "b") {
		return "", errors.New("private-fixture")
	}
	return "sha256:" + strings.Repeat("a", 64), nil
}

func agentTestCertificates(t *testing.T, clientURI string) (tls.Certificate, tls.Certificate, *x509.CertPool, []byte) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	now := time.Now()
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	ca, err = x509.ParseCertificate(caDER)
	require.NoError(t, err)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	issue := func(template *x509.Certificate) tls.Certificate {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		template.NotBefore, template.NotAfter = now.Add(-time.Hour), now.Add(time.Hour)
		template.KeyUsage = x509.KeyUsageDigitalSignature
		der, err := x509.CreateCertificate(rand.Reader, template, ca, &key.PublicKey, caKey)
		require.NoError(t, err)
		keyDER, err := x509.MarshalPKCS8PrivateKey(key)
		require.NoError(t, err)
		pair, err := tls.X509KeyPair(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
			pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
		require.NoError(t, err)
		return pair
	}
	uri, err := url.Parse(clientURI)
	require.NoError(t, err)
	return issue(&x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{"node.example"}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}),
		issue(&x509.Certificate{SerialNumber: big.NewInt(3), URIs: []*url.URL{uri}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}), pool,
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
}

func TestAgentMutualTLS(t *testing.T) {
	serverCert, clientCert, pool, _ := agentTestCertificates(t, "spiffe://example/operator")
	config, err := AgentTLSConfig(serverCert, pool, "spiffe://example/operator")
	require.NoError(t, err)
	reader := fixtureContainerdReader(t)
	server := httptest.NewUnstartedServer(AgentHandler(reader))
	server.TLS = config
	server.StartTLS()
	t.Cleanup(server.Close)
	address := strings.TrimPrefix(server.URL, "https://")
	client, err := NewAgentClient(clientCert, pool, map[string]string{"node.example": address, "other.example": address})
	require.NoError(t, err)
	digest, err := client.Resolve(context.Background(), "node.example", strings.Repeat("a", 64))
	require.NoError(t, err)
	require.Equal(t, "sha256:"+strings.Repeat("a", 64), digest)
	_, err = client.Resolve(context.Background(), "node.example", strings.Repeat("b", 64))
	require.Error(t, err)
	require.NotContains(t, err.Error(), "private-fixture")
	_, err = client.Resolve(context.Background(), "other.example", strings.Repeat("a", 64))
	require.Error(t, err)
	_, err = client.Resolve(context.Background(), "missing", strings.Repeat("a", 64))
	require.Error(t, err)
	_, otherClient, otherCA, _ := agentTestCertificates(t, "spiffe://example/operator")
	untrusted, err := NewAgentClient(otherClient, otherCA, map[string]string{"node.example": address})
	require.NoError(t, err)
	_, err = untrusted.Resolve(context.Background(), "node.example", strings.Repeat("a", 64))
	require.Error(t, err)

	wrongIdentity, err := AgentTLSConfig(serverCert, pool, "spiffe://example/other")
	require.NoError(t, err)
	otherServer := httptest.NewUnstartedServer(AgentHandler(agentReader{}))
	otherServer.TLS = wrongIdentity
	otherServer.StartTLS()
	t.Cleanup(otherServer.Close)
	refused, err := NewAgentClient(clientCert, pool, map[string]string{"node.example": strings.TrimPrefix(otherServer.URL, "https://")})
	require.NoError(t, err)
	_, err = refused.Resolve(context.Background(), "node.example", strings.Repeat("a", 64))
	require.Error(t, err)
}

func TestAgentReloadsRotatedCredentials(t *testing.T) {
	dir := t.TempDir()
	serverFile := filepath.Join(dir, "server.pem")
	clientFile := filepath.Join(dir, "client.pem")
	caFile := filepath.Join(dir, "ca.pem")
	write := func(serverCert, clientCert tls.Certificate, ca []byte) {
		writeBundle := func(path string, cert tls.Certificate) {
			key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
			require.NoError(t, err)
			bundle := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})
			for _, der := range cert.Certificate {
				bundle = append(bundle, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
			}
			require.NoError(t, os.WriteFile(path, bundle, 0600))
		}
		writeBundle(serverFile, serverCert)
		writeBundle(clientFile, clientCert)
		require.NoError(t, os.WriteFile(caFile, ca, 0600))
	}
	serverCert, clientCert, _, ca := agentTestCertificates(t, "spiffe://example/operator")
	write(serverCert, clientCert, ca)
	config, err := AgentTLSConfigFromFiles(serverFile, serverFile, caFile, "spiffe://example/operator")
	require.NoError(t, err)
	server := httptest.NewUnstartedServer(AgentHandler(agentReader{}))
	server.TLS = config
	server.StartTLS()
	t.Cleanup(server.Close)
	address := strings.TrimPrefix(server.URL, "https://")
	client, err := AgentClientFromSettings(clientFile, clientFile, caFile, func(context.Context, string) (string, error) {
		return address, nil
	})
	require.NoError(t, err)
	_, err = client.Resolve(context.Background(), "node.example", strings.Repeat("a", 64))
	require.NoError(t, err)

	serverCert, clientCert, _, ca = agentTestCertificates(t, "spiffe://example/operator")
	write(serverCert, clientCert, ca)
	_, err = client.Resolve(context.Background(), "node.example", strings.Repeat("a", 64))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(clientFile, []byte("invalid"), 0600))
	_, err = client.Resolve(context.Background(), "node.example", strings.Repeat("a", 64))
	require.Error(t, err)
}

func TestAgentRejectsUnexpectedRequests(t *testing.T) {
	for _, body := range []string{
		`{}`, `{"containerID":"` + strings.Repeat("a", 64) + `","unknown":true}`,
		`{"containerID":"` + strings.Repeat("a", 64) + `"} {}`, strings.Repeat("x", 300),
	} {
		request := httptest.NewRequest(http.MethodPost, "/v1/evidence", strings.NewReader(body))
		result := httptest.NewRecorder()
		AgentHandler(agentReader{}).ServeHTTP(result, request)
		require.Equal(t, http.StatusBadRequest, result.Code)
	}
}
