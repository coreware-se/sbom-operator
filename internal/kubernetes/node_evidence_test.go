package kubernetes

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	libk8s "github.com/ckotzbauer/libk8soci/pkg/kubernetes"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8s "k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

type fakeNodeEvidence struct {
	digest string
	onRead func()
}

func (f *fakeNodeEvidence) Resolve(_ context.Context, _, _ string) (string, error) {
	if f.onRead != nil {
		f.onRead()
	}
	return f.digest, nil
}

func TestNodeEvidenceRequiresSameLiveContainerAndSafeAnnotation(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	id := strings.Repeat("b", 64)
	live := corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: "prod", UID: "pod-uid"},
		Spec:       corev1.PodSpec{NodeName: "worker", Containers: []corev1.Container{{Name: "c1", Image: "example/app:tag"}}},
		Status: corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{{
			Name: "c1", Image: "example/app:tag", ImageID: "example/app@sha256:index",
			ContainerID: "containerd://" + id, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}},
		}}},
	}
	var updated corev1.Pod
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/v1/nodes/worker" {
			_ = json.NewEncoder(w).Encode(&corev1.Node{Status: corev1.NodeStatus{NodeInfo: corev1.NodeSystemInfo{
				OperatingSystem: "linux", Architecture: "amd64",
				ContainerRuntimeVersion: "containerd://2.3.4-k3s1", KubeletVersion: "v1.37.1+k3s1",
			}}})
		} else if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(&live)
		} else {
			_ = json.NewDecoder(r.Body).Decode(&updated)
			_ = json.NewEncoder(w).Encode(&updated)
		}
	}))
	defer server.Close()
	clientset, err := k8s.NewForConfig(&rest.Config{
		Host: server.URL, ContentConfig: rest.ContentConfig{ContentType: "application/json"},
	})
	require.NoError(t, err)
	client := &KubeClient{Client: &libk8s.KubeClient{Client: clientset}}
	resolver := &fakeNodeEvidence{digest: digest}
	client.SetNodeEvidenceResolver(resolver)
	info := client.ExtractPodInfos(live)
	_, err = client.EnsurePodPlatform(context.Background(), &info)
	require.NoError(t, err)
	client.ResolveRuntimeEvidence(context.Background(), &info)
	require.Equal(t, digest, ConfigDigestFromPodInfo(info, "c1"))
	require.True(t, sameRuntimeContainer(info, info.Containers[0], &live))
	require.NoError(t, client.updatePodAnnotation(info, []string{"c1"}))
	assert.Equal(t, "example/app@sha256:index#linux/amd64#config="+digest, updated.Annotations["ckotzbauer.sbom-operator.io/c1"], "%+v", updated)
	assert.NotContains(t, updated.Annotations, podEvidenceOriginPrefix+"c1")

	live.Status.ContainerStatuses[0].ContainerID = "containerd://" + strings.Repeat("c", 64)
	updated = corev1.Pod{}
	require.NoError(t, client.updatePodAnnotation(info, []string{"c1"}))
	assert.NotContains(t, updated.Annotations, "ckotzbauer.sbom-operator.io/c1")

	info = client.ExtractPodInfos(live)
	_, err = client.EnsurePodPlatform(context.Background(), &info)
	require.NoError(t, err)
	resolver.onRead = func() { live.UID = "replacement-pod-uid" }
	client.ResolveRuntimeEvidence(context.Background(), &info)
	assert.Empty(t, ConfigDigestFromPodInfo(info, "c1"))
}
