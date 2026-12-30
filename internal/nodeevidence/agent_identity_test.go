package nodeevidence

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	containers "github.com/containerd/containerd/api/services/containers/v1"
	"github.com/go-logr/logr/funcr"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	authv1 "k8s.io/api/authentication/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/klog/v2"
)

func writeIdentityBundle(t *testing.T, path string, cert tls.Certificate) {
	t.Helper()
	key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	require.NoError(t, err)
	bundle := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})
	for _, der := range cert.Certificate {
		bundle = append(bundle, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	require.NoError(t, os.WriteFile(path, bundle, 0600))
}

func TestAgentTokenSourceBindsAudienceAndPod(t *testing.T) {
	cert, _, _, _ := agentTestCertificates(t, "spiffe://example/operator")
	file := filepath.Join(t.TempDir(), "server.pem")
	writeIdentityBundle(t, file, cert)
	audience, err := certificateAudience(file)
	require.NoError(t, err)
	api := fake.NewClientset()
	api.PrependReactor("create", "serviceaccounts", func(action ktesting.Action) (bool, runtime.Object, error) {
		require.Equal(t, "token", action.GetSubresource())
		request := action.(ktesting.CreateAction).GetObject().(*authv1.TokenRequest)
		require.Equal(t, []string{audience}, request.Spec.Audiences)
		require.EqualValues(t, 600, *request.Spec.ExpirationSeconds)
		require.Equal(t, "Pod", request.Spec.BoundObjectRef.Kind)
		require.Equal(t, "agent-pod", request.Spec.BoundObjectRef.Name)
		require.EqualValues(t, "pod-uid", request.Spec.BoundObjectRef.UID)
		return true, &authv1.TokenRequest{Status: authv1.TokenRequestStatus{Token: "synthetic-token"}}, nil
	})
	source, err := AgentTokenSource(api.CoreV1().ServiceAccounts("security"), "agent", "agent-pod", "pod-uid", file)
	require.NoError(t, err)
	token, err := source(context.Background())
	require.NoError(t, err)
	require.Equal(t, "synthetic-token", token)
}

func TestPodAgentClientBindsTokenToTLSPeer(t *testing.T) {
	serverCert, clientCert, pool, ca := agentTestCertificates(t, "spiffe://example/operator")
	config, err := AgentTLSConfig(serverCert, pool, "spiffe://example/operator")
	require.NoError(t, err)
	dir := t.TempDir()
	serverFile := filepath.Join(dir, "server.pem")
	clientFile := filepath.Join(dir, "client.pem")
	caFile := filepath.Join(dir, "ca.pem")
	writeIdentityBundle(t, serverFile, serverCert)
	writeIdentityBundle(t, clientFile, clientCert)
	require.NoError(t, os.WriteFile(caFile, ca, 0600))
	api := fake.NewClientset()
	var tokenRequests atomic.Int32
	api.PrependReactor("create", "serviceaccounts", func(action ktesting.Action) (bool, runtime.Object, error) {
		request := action.(ktesting.CreateAction).GetObject().(*authv1.TokenRequest)
		tokenRequests.Add(1)
		return true, &authv1.TokenRequest{Status: authv1.TokenRequestStatus{Token: "synthetic-" + request.Spec.Audiences[0]}}, nil
	})
	source, err := AgentTokenSource(api.CoreV1().ServiceAccounts("security"), "agent", "agent-pod", "pod-uid", serverFile)
	require.NoError(t, err)
	socketDir, err := os.MkdirTemp("", "sbom-agent-socket-")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, os.Remove(socketDir)) })
	socketPath := filepath.Join(socketDir, "containerd.sock")
	listener, err := net.Listen("unix", socketPath)
	require.NoError(t, err)
	runtimeServer := grpc.NewServer()
	containers.RegisterContainersServer(runtimeServer, containerdFixture{})
	go func() { _ = runtimeServer.Serve(listener) }()
	t.Cleanup(func() { runtimeServer.Stop(); _ = listener.Close() })
	reader, err := NewContainerdReader(socketPath)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, reader.Close()) })
	server := httptest.NewUnstartedServer(AgentHandlerWithIdentity(reader, source))
	server.TLS = config
	server.StartTLS()
	t.Cleanup(server.Close)
	address := strings.TrimPrefix(server.URL, "https://")
	name := "node.example"
	verify := func(_ context.Context, audience, token string) error {
		if token != "synthetic-"+audience {
			return errors.New("synthetic credential must not be exposed")
		}
		return nil
	}
	client, err := NewPodAgentClient(clientFile, clientFile, caFile, func(context.Context, string) (AgentEndpoint, error) {
		return AgentEndpoint{Address: address, ServerName: name, Verify: verify}, nil
	})
	require.NoError(t, err)
	digest, err := client.Resolve(context.Background(), "worker3", strings.Repeat("a", 64))
	require.NoError(t, err)
	require.Equal(t, "sha256:"+strings.Repeat("a", 64), digest)
	require.EqualValues(t, 1, tokenRequests.Load())
	_, err = client.Resolve(context.Background(), "worker3", strings.Repeat("b", 64))
	require.Error(t, err)
	require.NotContains(t, err.Error(), "private-fixture")
	require.EqualValues(t, 1, tokenRequests.Load())

	otherCert, _, _, _ := agentTestCertificates(t, "spiffe://example/operator")
	writeIdentityBundle(t, serverFile, otherCert)
	_, err = client.Resolve(context.Background(), "worker3", strings.Repeat("a", 64))
	require.Error(t, err)
	require.NotContains(t, err.Error(), "synthetic-")
	name = "other.example"
	_, err = client.Resolve(context.Background(), "worker3", strings.Repeat("a", 64))
	require.Error(t, err)
}

func TestPodAgentClientRotatesCredentialsAndIdentity(t *testing.T) {
	dir := t.TempDir()
	serverFile := filepath.Join(dir, "server.pem")
	tokenCertFile := filepath.Join(dir, "token-cert.pem")
	clientFile := filepath.Join(dir, "client.pem")
	caFile := filepath.Join(dir, "ca.pem")
	serverCert, clientCert, _, ca := agentTestCertificates(t, "spiffe://example/operator")
	writeIdentityBundle(t, serverFile, serverCert)
	writeIdentityBundle(t, tokenCertFile, serverCert)
	writeIdentityBundle(t, clientFile, clientCert)
	require.NoError(t, os.WriteFile(caFile, ca, 0600))

	api := fake.NewClientset()
	api.PrependReactor("create", "serviceaccounts", func(action ktesting.Action) (bool, runtime.Object, error) {
		request := action.(ktesting.CreateAction).GetObject().(*authv1.TokenRequest)
		return true, &authv1.TokenRequest{Status: authv1.TokenRequestStatus{Token: "synthetic-" + request.Spec.Audiences[0]}}, nil
	})
	source, err := AgentTokenSource(api.CoreV1().ServiceAccounts("security"), "agent", "agent-pod", "pod-uid", tokenCertFile)
	require.NoError(t, err)
	config, err := AgentTLSConfigFromFiles(serverFile, serverFile, caFile, "spiffe://example/operator")
	require.NoError(t, err)
	server := httptest.NewUnstartedServer(AgentHandlerWithIdentity(agentReader{}, source))
	server.TLS = config
	server.StartTLS()
	t.Cleanup(server.Close)
	client, err := NewPodAgentClient(clientFile, clientFile, caFile, func(context.Context, string) (AgentEndpoint, error) {
		return AgentEndpoint{
			Address: strings.TrimPrefix(server.URL, "https://"), ServerName: "node.example",
			Verify: func(_ context.Context, audience, token string) error {
				if token != "synthetic-"+audience {
					return errors.New("identity does not match TLS peer")
				}
				return nil
			},
		}, nil
	})
	require.NoError(t, err)
	resolve := func() (string, error) {
		return client.Resolve(context.Background(), "worker3", strings.Repeat("a", 64))
	}
	digest, err := resolve()
	require.NoError(t, err)
	require.Equal(t, "sha256:"+strings.Repeat("a", 64), digest)

	newServerCert, newClientCert, _, newCA := agentTestCertificates(t, "spiffe://example/operator")
	writeIdentityBundle(t, serverFile, newServerCert)
	writeIdentityBundle(t, tokenCertFile, newServerCert)
	_, err = resolve()
	require.Error(t, err)
	require.NotContains(t, err.Error(), "synthetic-")

	writeIdentityBundle(t, clientFile, newClientCert)
	require.NoError(t, os.WriteFile(caFile, newCA, 0600))
	digest, err = resolve()
	require.NoError(t, err)
	require.Equal(t, "sha256:"+strings.Repeat("a", 64), digest)

	writeIdentityBundle(t, tokenCertFile, serverCert)
	_, err = resolve()
	require.ErrorContains(t, err, "identity verification failed")
	require.NotContains(t, err.Error(), "synthetic-")
	writeIdentityBundle(t, tokenCertFile, newServerCert)
	_, err = resolve()
	require.NoError(t, err)
}

func TestAgentHandlerWithIdentityFailsClosed(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/v1/evidence",
		strings.NewReader(`{"containerID":"`+strings.Repeat("a", 64)+`"}`))
	response := httptest.NewRecorder()
	AgentHandlerWithIdentity(agentReader{}, nil).ServeHTTP(response, request)
	require.Equal(t, http.StatusServiceUnavailable, response.Code)
	require.NotContains(t, response.Body.String(), "sha256:")
}

func TestAgentTokenSourceDoesNotLogTokenResponse(t *testing.T) {
	cert, _, _, _ := agentTestCertificates(t, "spiffe://example/operator")
	file := filepath.Join(t.TempDir(), "server.pem")
	writeIdentityBundle(t, file, cert)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"apiVersion":"authentication.k8s.io/v1","kind":"TokenRequest","status":{"token":"synthetic-sensitive-token"}}`))
	}))
	t.Cleanup(server.Close)
	api, err := kubernetes.NewForConfig(&rest.Config{Host: server.URL, ContentConfig: rest.ContentConfig{ContentType: "application/json"}})
	require.NoError(t, err)
	source, err := AgentTokenSource(api.CoreV1().ServiceAccounts("security"), "agent", "agent-pod", "pod-uid", file)
	require.NoError(t, err)
	var logs strings.Builder
	logger := funcr.New(func(prefix, args string) { logs.WriteString(prefix + args) }, funcr.Options{Verbosity: 10})
	ctx := klog.NewContext(context.Background(), logger)
	_, err = source(ctx)
	require.NoError(t, err)
	require.NotContains(t, logs.String(), "synthetic-sensitive-token")
}
