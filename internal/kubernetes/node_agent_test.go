package kubernetes

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	libk8s "github.com/ckotzbauer/libk8soci/pkg/kubernetes"
	"github.com/go-logr/logr/funcr"
	"github.com/stretchr/testify/require"
	authv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8s "k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/klog/v2"
)

func TestNodeAgentDiscovery(t *testing.T) {
	pod := corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "agent"},
		Spec:       corev1.PodSpec{NodeName: "worker3"},
		Status: corev1.PodStatus{Phase: corev1.PodRunning, PodIP: "10.0.0.7",
			Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}},
	}

	list := corev1.PodList{Items: []corev1.Pod{pod}}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "/api/v1/namespaces/security/pods", r.URL.Path)
		require.Equal(t, "app.kubernetes.io/name=sbom-node-agent", r.URL.Query().Get("labelSelector"))
		require.Equal(t, "spec.nodeName=worker3", r.URL.Query().Get("fieldSelector"))
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(list)
	}))
	t.Cleanup(server.Close)
	clientset, err := k8s.NewForConfig(&rest.Config{Host: server.URL, ContentConfig: rest.ContentConfig{ContentType: "application/json"}})
	require.NoError(t, err)
	client := &KubeClient{Client: &libk8s.KubeClient{Client: clientset}}

	address, err := client.NodeAgentAddress(context.Background(), "security", "worker3")
	require.NoError(t, err)
	require.Equal(t, "10.0.0.7:9443", address)
	list.Items = append(list.Items, pod)
	_, err = client.NodeAgentAddress(context.Background(), "security", "worker3")
	require.Error(t, err)
	list.Items = []corev1.Pod{pod}
	list.Items[0].Status.Conditions[0].Status = corev1.ConditionFalse
	_, err = client.NodeAgentAddress(context.Background(), "security", "worker3")
	require.Error(t, err)
}

func TestNodeAgentEndpointRechecksDiscoveredIdentity(t *testing.T) {
	f := newAgentIdentityFixture()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/api/v1/namespaces/security/pods":
			_ = json.NewEncoder(w).Encode(corev1.PodList{Items: []corev1.Pod{*f.pod}})
		case r.URL.Path == "/api/v1/namespaces/security/pods/agent-abc":
			_ = json.NewEncoder(w).Encode(f.pod)
		case r.URL.Path == "/api/v1/nodes/worker3":
			_ = json.NewEncoder(w).Encode(f.node)
		case r.URL.Path == "/api/v1/namespaces/security/serviceaccounts/agent":
			_ = json.NewEncoder(w).Encode(f.account)
		case r.URL.Path == "/apis/apps/v1/namespaces/security/daemonsets/agent":
			_ = json.NewEncoder(w).Encode(f.ds)
		case r.URL.Path == "/apis/authentication.k8s.io/v1/tokenreviews":
			var request authv1.TokenReview
			if json.NewDecoder(r.Body).Decode(&request) != nil || len(request.Spec.Audiences) != 1 ||
				request.Spec.Audiences[0] != "proof-audience" || request.Spec.Token != "synthetic-token" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			result := f.review.DeepCopy()
			result.Status.Audiences = []string{"proof-audience"}
			_ = json.NewEncoder(w).Encode(result)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)
	clientset, err := k8s.NewForConfig(&rest.Config{Host: server.URL, ContentConfig: rest.ContentConfig{ContentType: "application/json"}})
	require.NoError(t, err)
	client := &KubeClient{Client: &libk8s.KubeClient{Client: clientset}}
	endpoint, err := client.NodeAgentEndpoint(context.Background(), "security", "worker3", "agent", "agent", "cluster.local")
	require.NoError(t, err)
	require.Equal(t, "10.0.0.7:9443", endpoint.Address)
	require.Equal(t, "agent-abc.security.pod.cluster.local", endpoint.ServerName)
	var logs strings.Builder
	logger := funcr.New(func(prefix, args string) { logs.WriteString(prefix + args) }, funcr.Options{Verbosity: 10})
	require.NoError(t, endpoint.Verify(klog.NewContext(context.Background(), logger), "proof-audience", "synthetic-token"))
	require.NotContains(t, logs.String(), "synthetic-token")
	f.pod.UID = "replacement"
	err = endpoint.Verify(context.Background(), "proof-audience", "synthetic-token")
	require.Error(t, err)
	require.False(t, strings.Contains(err.Error(), "synthetic-token"))
}
