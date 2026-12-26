package kubernetes

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	libk8s "github.com/ckotzbauer/libk8soci/pkg/kubernetes"
	"github.com/ckotzbauer/libk8soci/pkg/oci"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestRuntimeConfigEvidenceRequiresVerifiedRuntimeAndRunningStatus(t *testing.T) {
	runtimeVersion := "containerd://2.3.4-k3s1"
	client, _ := newTestKubeClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(&corev1.Node{Status: corev1.NodeStatus{NodeInfo: corev1.NodeSystemInfo{
			OperatingSystem: "linux", Architecture: "amd64",
			ContainerRuntimeVersion: runtimeVersion, KubeletVersion: "v1.37.1+k3s1",
		}}})
	})
	digest := "sha256:" + strings.Repeat("a", 64)
	running := corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}
	pod := corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Annotations: map[string]string{
			podImageConfigEvidenceKey:      "true",
			podImageConfigPrefix + "spoof": digest,
		}},
		Spec: corev1.PodSpec{NodeName: "worker"},
		Status: corev1.PodStatus{
			ContainerStatuses:          []corev1.ContainerStatus{{Name: "app", Image: digest, ImageID: "image", State: running}, {Name: "bad", Image: strings.ToUpper(digest), ImageID: "image", State: running}},
			InitContainerStatuses:      []corev1.ContainerStatus{{Name: "init", Image: digest, ImageID: "image", State: running}},
			EphemeralContainerStatuses: []corev1.ContainerStatus{{Name: "debug", Image: digest, ImageID: "image", State: running}, {Name: "stopped", Image: digest}},
		},
	}
	info := client.ExtractPodInfos(pod)
	require.Empty(t, ConfigDigestFromPodInfo(info, "app"))
	_, err := client.EnsurePodPlatform(context.Background(), &info)
	require.NoError(t, err)
	for _, name := range []string{"app", "init", "debug"} {
		assert.Equal(t, digest, ConfigDigestFromPodInfo(info, name))
	}
	for _, name := range []string{"bad", "stopped", "spoof"} {
		assert.Empty(t, ConfigDigestFromPodInfo(info, name))
	}
	runtimeVersion = "containerd://2.4.0"
	_, err = client.EnsurePodPlatform(context.Background(), &info)
	require.NoError(t, err)
	assert.Empty(t, ConfigDigestFromPodInfo(info, "app"))
}

func TestAnnotationRejectsChangedRuntimeConfig(t *testing.T) {
	oldConfig := "sha256:" + strings.Repeat("a", 64)
	newConfig := "sha256:" + strings.Repeat("b", 64)
	var updated corev1.Pod
	client, _ := newTestKubeClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			_ = json.NewEncoder(w).Encode(&corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: "prod"},
				Spec:       corev1.PodSpec{NodeName: "worker"},
				Status: corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{{
					Name: "c1", Image: newConfig, ImageID: "repo@sha256:index",
					State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}},
				}}},
			})
		case http.MethodPut:
			_ = json.NewDecoder(r.Body).Decode(&updated)
			_ = json.NewEncoder(w).Encode(&updated)
		}

	})
	info := libk8s.PodInfo{
		PodName: "app", PodNamespace: "prod",
		Annotations: map[string]string{
			podNodeNameKey: "worker", PodPlatformAnnotationKey: "linux/amd64",
			podImageConfigEvidenceKey: "true", podImageConfigPrefix + "c1": oldConfig,
		},
		Containers: []*libk8s.ContainerInfo{{Name: "c1", Image: &oci.RegistryImage{ImageID: "repo@sha256:index"}}},
	}
	require.NoError(t, client.updatePodAnnotation(info, []string{"c1"}))
	assert.NotContains(t, updated.Annotations, "ckotzbauer.sbom-operator.io/c1")
	info.Annotations["ckotzbauer.sbom-operator.io/c1"] = "repo@sha256:index#linux/amd64#config=" + oldConfig
	assert.True(t, client.HasAnnotation(info.Annotations, info.Containers[0]))
	info.Annotations[podImageConfigPrefix+"c1"] = newConfig
	assert.False(t, client.HasAnnotation(info.Annotations, info.Containers[0]))
}
