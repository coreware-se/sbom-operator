package kubernetes

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	libk8s "github.com/ckotzbauer/libk8soci/pkg/kubernetes"
	"github.com/ckotzbauer/sbom-operator/internal/nodeevidence"
	"github.com/stretchr/testify/require"
	authv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	k8s "k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

type agentPipelineReader struct{}

func (agentPipelineReader) Resolve(_ context.Context, id string) (string, error) {
	if id != strings.Repeat("a", 64) {
		return "", fmt.Errorf("container unavailable")
	}
	return "sha256:" + strings.Repeat("b", 64), nil
}

func agentPipelineCertificates(t *testing.T, serverName, clientURI string) (string, string, string, *tls.Config) {
	t.Helper()
	now := time.Now()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &key.PublicKey, key)
	require.NoError(t, err)
	ca, err = x509.ParseCertificate(caDER)
	require.NoError(t, err)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.pem")
	require.NoError(t, os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0600))
	issue := func(template *x509.Certificate, name string) (string, tls.Certificate) {
		t.Helper()
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		template.NotBefore, template.NotAfter = now.Add(-time.Hour), now.Add(time.Hour)
		template.KeyUsage = x509.KeyUsageDigitalSignature
		der, err := x509.CreateCertificate(rand.Reader, template, ca, &k.PublicKey, key)
		require.NoError(t, err)
		private, err := x509.MarshalPKCS8PrivateKey(k)
		require.NoError(t, err)
		bundle := append(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}),
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
		file := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(file, bundle, 0600))
		cert, err := tls.X509KeyPair(bundle, bundle)
		require.NoError(t, err)
		return file, cert
	}
	serverFile, serverCert := issue(&x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{serverName},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, "server.pem")
	uri, err := url.Parse(clientURI)
	require.NoError(t, err)
	clientFile, _ := issue(&x509.Certificate{SerialNumber: big.NewInt(3), URIs: []*url.URL{uri},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}, "client.pem")
	config, err := nodeevidence.AgentTLSConfig(serverCert, pool, clientURI)
	require.NoError(t, err)
	return serverFile, clientFile, caFile, config
}

func TestPodAgentTokenReviewIntegration(t *testing.T) {
	f := newAgentIdentityFixture()
	serverName := "agent-abc.security.pod.cluster.local"
	serverFile, clientFile, caFile, tlsConfig := agentPipelineCertificates(t, serverName, "spiffe://test/operator")
	var replaced atomic.Bool
	var mu sync.Mutex
	var issuedAudience string
	apiServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/api/v1/namespaces/security/pods":
			_ = json.NewEncoder(w).Encode(corev1.PodList{Items: []corev1.Pod{*f.pod}})
		case r.URL.Path == "/api/v1/namespaces/security/pods/agent-abc":
			pod := f.pod.DeepCopy()
			if replaced.Load() {
				pod.UID = "replacement"
			}
			_ = json.NewEncoder(w).Encode(pod)
		case r.URL.Path == "/api/v1/nodes/worker3":
			_ = json.NewEncoder(w).Encode(f.node)
		case r.URL.Path == "/api/v1/namespaces/security/serviceaccounts/agent":
			_ = json.NewEncoder(w).Encode(f.account)
		case r.URL.Path == "/apis/apps/v1/namespaces/security/daemonsets/agent":
			_ = json.NewEncoder(w).Encode(f.ds)
		case r.URL.Path == "/api/v1/namespaces/security/serviceaccounts/agent/token":
			var request authv1.TokenRequest
			if json.NewDecoder(r.Body).Decode(&request) != nil || len(request.Spec.Audiences) != 1 ||
				request.Spec.BoundObjectRef == nil || request.Spec.BoundObjectRef.Name != f.expected.PodName ||
				request.Spec.BoundObjectRef.UID != f.expected.PodUID {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			issuedAudience = request.Spec.Audiences[0]
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(authv1.TokenRequest{Status: authv1.TokenRequestStatus{Token: "synthetic-token"}})
		case r.URL.Path == "/apis/authentication.k8s.io/v1/tokenreviews":
			var request authv1.TokenReview
			mu.Lock()
			audience := issuedAudience
			mu.Unlock()
			if json.NewDecoder(r.Body).Decode(&request) != nil || len(request.Spec.Audiences) != 1 ||
				request.Spec.Audiences[0] != audience || request.Spec.Token != "synthetic-token" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			result := f.review.DeepCopy()
			result.Status.Audiences = []string{audience}
			_ = json.NewEncoder(w).Encode(result)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(apiServer.Close)
	clientset, err := k8s.NewForConfig(&rest.Config{Host: apiServer.URL, ContentConfig: rest.ContentConfig{ContentType: "application/json"}})
	require.NoError(t, err)
	client := &KubeClient{Client: &libk8s.KubeClient{Client: clientset}}
	source, err := nodeevidence.AgentTokenSource(clientset.CoreV1().ServiceAccounts("security"), "agent", "agent-abc", f.expected.PodUID, serverFile)
	require.NoError(t, err)
	agent := httptest.NewUnstartedServer(nodeevidence.AgentHandlerWithIdentity(agentPipelineReader{}, source))
	agent.TLS = tlsConfig
	agent.StartTLS()
	t.Cleanup(agent.Close)
	resolver, err := nodeevidence.NewPodAgentClient(clientFile, clientFile, caFile, func(ctx context.Context, node string) (nodeevidence.AgentEndpoint, error) {
		endpoint, err := client.NodeAgentEndpoint(ctx, "security", node, "agent", "agent", "cluster.local")
		if err == nil {
			endpoint.Address = strings.TrimPrefix(agent.URL, "https://")
		}
		return endpoint, err
	})
	require.NoError(t, err)

	digest, err := resolver.Resolve(context.Background(), "worker3", strings.Repeat("a", 64))
	require.NoError(t, err)
	require.Equal(t, "sha256:"+strings.Repeat("b", 64), digest)
	replaced.Store(true)
	_, err = resolver.Resolve(context.Background(), "worker3", strings.Repeat("a", 64))
	require.Error(t, err)
	require.NotContains(t, err.Error(), "synthetic-token")
}
