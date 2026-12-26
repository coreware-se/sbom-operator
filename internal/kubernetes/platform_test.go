package kubernetes

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	libk8s "github.com/ckotzbauer/libk8soci/pkg/kubernetes"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestEnsurePodPlatformUsesAssignedNodePlatform(t *testing.T) {
	for _, architecture := range []string{"amd64", "arm64"} {
		t.Run(architecture, func(t *testing.T) {
			client, _ := newTestKubeClient(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/api/v1/nodes/worker" {
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(&corev1.Node{
						ObjectMeta: metav1.ObjectMeta{Name: "worker"},
						Status: corev1.NodeStatus{NodeInfo: corev1.NodeSystemInfo{
							OperatingSystem: "linux",
							Architecture:    architecture,
						}},
					})
				}
			})
			pod := libk8s.PodInfo{
				PodName:      "app",
				PodNamespace: "prod",
				Annotations:  map[string]string{podNodeNameKey: "worker"},
			}

			platform, err := client.EnsurePodPlatform(context.Background(), &pod)

			require.NoError(t, err)
			assert.Equal(t, "linux/"+architecture, platform)
			assert.Equal(t, platform, PlatformFromPodInfo(pod))
		})
	}
}

func TestEnsurePodPlatformFailsClosedForUnknownNodePlatform(t *testing.T) {
	client, _ := newTestKubeClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/nodes/worker" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(&corev1.Node{
				ObjectMeta: metav1.ObjectMeta{Name: "worker"},
				Status:     corev1.NodeStatus{NodeInfo: corev1.NodeSystemInfo{OperatingSystem: "linux"}},
			})
		}
	})
	pod := libk8s.PodInfo{
		PodName:      "app",
		PodNamespace: "prod",
		Annotations:  map[string]string{podNodeNameKey: "worker"},
	}

	platform, err := client.EnsurePodPlatform(context.Background(), &pod)

	require.Error(t, err)
	assert.Empty(t, platform)
	assert.Empty(t, PlatformFromPodInfo(pod))
}

func TestEnsurePodPlatformDoesNotReuseReplacedNodePlatform(t *testing.T) {
	architecture := "amd64"
	client, _ := newTestKubeClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(&corev1.Node{
			Status: corev1.NodeStatus{NodeInfo: corev1.NodeSystemInfo{OperatingSystem: "linux", Architecture: architecture}},
		})
	})
	first := libk8s.PodInfo{Annotations: map[string]string{podNodeNameKey: "worker"}}
	platform, err := client.EnsurePodPlatform(context.Background(), &first)
	require.NoError(t, err)
	assert.Equal(t, "linux/amd64", platform)

	architecture = "arm64"
	second := libk8s.PodInfo{Annotations: map[string]string{podNodeNameKey: "worker"}}
	platform, err = client.EnsurePodPlatform(context.Background(), &second)
	require.NoError(t, err)
	assert.Equal(t, "linux/arm64", platform)
}

func TestExtractPodInfosDoesNotModifyPodAnnotations(t *testing.T) {
	client := &KubeClient{Client: &libk8s.KubeClient{}}
	pod := corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Annotations: map[string]string{"app": "value"}},
		Spec:       corev1.PodSpec{NodeName: "worker"},
	}
	info := client.ExtractPodInfos(pod)
	assert.Equal(t, "worker", info.Annotations[podNodeNameKey])
	assert.Equal(t, map[string]string{"app": "value"}, pod.Annotations)
}

func TestExtractPodInfosIncludesOnlyRunningContainers(t *testing.T) {
	client := &KubeClient{Client: &libk8s.KubeClient{}}
	running := corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}
	terminated := corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{}}
	pod := corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Annotations: map[string]string{podImageInventoryIncompleteKey: "true"}},
		Status: corev1.PodStatus{
			ContainerStatuses: []corev1.ContainerStatus{
				{Name: "app", ImageID: "example/app@sha256:111", State: running},
				{Name: "old", ImageID: "example/old@sha256:222", State: terminated},
				{Name: "waiting", ImageID: "example/waiting@sha256:333", State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{}}},
			},
			InitContainerStatuses: []corev1.ContainerStatus{
				{Name: "init", ImageID: "example/init@sha256:444", State: terminated},
				{Name: "sidecar", ImageID: "example/sidecar@sha256:555", State: running},
			},
		},
	}
	info := client.ExtractPodInfos(pod)
	require.Len(t, info.Containers, 2)
	assert.Equal(t, "app", info.Containers[0].Name)
	assert.Equal(t, "sidecar", info.Containers[1].Name)
	assert.True(t, PodImageInventoryComplete(info), "pod annotations must not set internal inventory state")
	assert.Len(t, pod.Status.ContainerStatuses, 3)

	pod.Status.ContainerStatuses = append(pod.Status.ContainerStatuses, corev1.ContainerStatus{Name: "unknown", State: running})
	assert.False(t, PodImageInventoryComplete(client.ExtractPodInfos(pod)))
}

func TestExtractPodInfosMarksMissingScheduledStatusIncomplete(t *testing.T) {
	client := &KubeClient{Client: &libk8s.KubeClient{}}
	pod := corev1.Pod{Spec: corev1.PodSpec{NodeName: "worker", Containers: []corev1.Container{{Name: "app"}}}}
	assert.False(t, PodImageInventoryComplete(client.ExtractPodInfos(pod)))
	pod.Spec.NodeName = ""
	assert.True(t, PodImageInventoryComplete(client.ExtractPodInfos(pod)), "an unscheduled pod cannot have running containers")
	pod.Spec.NodeName, pod.Status.Phase = "worker", corev1.PodSucceeded
	assert.True(t, PodImageInventoryComplete(client.ExtractPodInfos(pod)), "completed pods cannot have running containers")
}
