package processor

import (
	"errors"
	"strings"
	"testing"
	"time"

	libk8s "github.com/ckotzbauer/libk8soci/pkg/kubernetes"
	liboci "github.com/ckotzbauer/libk8soci/pkg/oci"
	"github.com/ckotzbauer/sbom-operator/internal"
	"github.com/ckotzbauer/sbom-operator/internal/target"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

func terminated(name string, finished time.Time) corev1.ContainerStatus {
	return corev1.ContainerStatus{
		Name:  name,
		State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{FinishedAt: metav1.NewTime(finished)}},
	}
}

func containerInfo(name string) []*libk8s.ContainerInfo {
	return []*libk8s.ContainerInfo{{Name: name, Image: &liboci.RegistryImage{ImageID: "sha256:" + name}}}
}

func TestContainerStopTimesByImage(t *testing.T) {
	past := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	older := past.Add(-10 * time.Minute)
	deletion := func(ts time.Time) *metav1.Time { m := metav1.NewTime(ts); return &m }

	t.Run("deleted pod: latest FinishedAt of the image's containers only", func(t *testing.T) {
		pod := &corev1.Pod{Status: corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{
			terminated("a", older), terminated("a2", past), terminated("other", time.Now().Add(-time.Minute)),
		}}}
		containers := []*libk8s.ContainerInfo{
			{Name: "a", Image: &liboci.RegistryImage{ImageID: "sha256:x"}},
			{Name: "a2", Image: &liboci.RegistryImage{ImageID: "sha256:x"}},
		}
		got := containerStopTimesByImage(pod, containers, true)
		assert.Equal(t, map[string]time.Time{"sha256:x": past}, got)
	})

	t.Run("deleted pod without terminated state falls back to DeletionTimestamp", func(t *testing.T) {
		pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{DeletionTimestamp: deletion(past)}}
		got := containerStopTimesByImage(pod, containerInfo("a"), true)
		assert.Equal(t, past, got["sha256:a"])
	})

	t.Run("early-terminated init container does not shorten the running app container", func(t *testing.T) {
		initDone := past.Add(-6 * time.Hour)
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{DeletionTimestamp: deletion(past)},
			Status: corev1.PodStatus{
				InitContainerStatuses: []corev1.ContainerStatus{terminated("migrate", initDone)},
				// force delete / eviction: app is still reported as running
				ContainerStatuses: []corev1.ContainerStatus{{Name: "app", State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}}},
			},
		}
		containers := []*libk8s.ContainerInfo{
			{Name: "migrate", Image: &liboci.RegistryImage{ImageID: "sha256:migrate"}},
			{Name: "app", Image: &liboci.RegistryImage{ImageID: "sha256:app"}},
		}
		got := containerStopTimesByImage(pod, containers, true)
		assert.Equal(t, initDone, got["sha256:migrate"])
		assert.Equal(t, past, got["sha256:app"], "app must end at the pod's deletion, not at the init container's end")
	})

	t.Run("same image in a terminated and a still running container uses the fallback", func(t *testing.T) {
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{DeletionTimestamp: deletion(past)},
			Status: corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{
				terminated("a", older),
				{Name: "b", State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}},
			}},
		}
		containers := []*libk8s.ContainerInfo{
			{Name: "a", Image: &liboci.RegistryImage{ImageID: "sha256:same"}},
			{Name: "b", Image: &liboci.RegistryImage{ImageID: "sha256:same"}},
		}
		assert.Equal(t, past, containerStopTimesByImage(pod, containers, true)["sha256:same"])
	})

	t.Run("in-place image update uses LastTerminationState", func(t *testing.T) {
		pod := &corev1.Pod{Status: corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{{
			Name:                 "a",
			LastTerminationState: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{FinishedAt: metav1.NewTime(past)}},
			State:                corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{FinishedAt: metav1.NewTime(older)}},
		}}}}
		assert.Equal(t, past, containerStopTimesByImage(pod, containerInfo("a"), false)["sha256:a"])
	})

	t.Run("a stopped container uses its current terminated state", func(t *testing.T) {
		status := terminated("a", past)
		status.ImageID = "containerd://sha256:a"
		pod := &corev1.Pod{Status: corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{status}}}
		assert.Equal(t, past, containerStopTimesByImage(pod, containerInfo("a"), false)["sha256:a"])
	})

	t.Run("unknown is absent", func(t *testing.T) {
		assert.Empty(t, containerStopTimesByImage(&corev1.Pod{}, containerInfo("a"), true))
		assert.Empty(t, containerStopTimesByImage(&corev1.Pod{}, containerInfo("a"), false))
	})

	t.Run("never in the future", func(t *testing.T) {
		pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{DeletionTimestamp: deletion(time.Now().Add(30 * time.Second))}} // grace deadline
		got := containerStopTimesByImage(pod, containerInfo("a"), true)["sha256:a"]
		assert.False(t, got.IsZero())
		assert.False(t, got.After(time.Now()))
	})
}

func TestHandleOrphanImages_NonNamespaceAwareKeepsLatestRemovedAt(t *testing.T) {
	prevConfig := internal.OperatorConfig
	t.Cleanup(func() { internal.OperatorConfig = prevConfig })
	internal.OperatorConfig = &internal.Config{DeleteOrphanImages: true}
	early := time.Now().Add(-2 * time.Hour).UTC()
	late := early.Add(time.Hour)

	mt := &mockTarget{namespaceAware: false}
	p := &Processor{}
	a := newTargetImg("sha256:111", "ns-a")
	a.RemovedAt = early
	b := newTargetImg("sha256:111", "ns-b")
	b.RemovedAt = late
	p.handleOrphanImages(mt, []*target.TargetImage{a, b})

	assert.Len(t, mt.removedImages, 1)
	assert.Equal(t, late, mt.removedImages[0].RemovedAt)
	assert.Equal(t, early, a.RemovedAt, "input must not be modified")
}

func TestReconcileUsesStopTimeForLastVerifiedPlatformInstance(t *testing.T) {
	previousConfig := internal.OperatorConfig
	t.Cleanup(func() { internal.OperatorConfig = previousConfig })
	internal.OperatorConfig = &internal.Config{DeleteOrphanImages: true}

	const imageID = "registry.example/app@sha256:index"
	native := podWith("native", "app", imageID)
	first := podWith("first", "app", imageID)
	second := podWith("second", "app", imageID)
	nativeConfig := "sha256:" + strings.Repeat("a", 64)
	fallbackConfig := "sha256:" + strings.Repeat("b", 64)
	for i, pod := range []*corev1.Pod{native, first, second} {
		pod.UID = types.UID(pod.Name)
		pod.Status.ContainerStatuses[0].ContainerID = "containerd://" + strings.Repeat(string(rune('c'+i)), 64)
		pod.Status.ContainerStatuses[0].Image = fallbackConfig
	}
	native.Status.ContainerStatuses[0].Image = nativeConfig
	kube, _ := fakeKubeClient(t, native, first, second)
	scanner := &fakeScanner{platformByConfig: map[string]string{
		nativeConfig: "linux/amd64", fallbackConfig: "linux/386",
	}}
	tgt := &reconcileMockTarget{namespaceAware: true, loadImages: []*target.TargetImage{
		{RegistryImage: &liboci.RegistryImage{ImageID: imageID}, Platform: "linux/amd64", Namespace: "app"},
		{RegistryImage: &liboci.RegistryImage{ImageID: imageID}, Platform: "linux/386", Namespace: "app"},
	}}
	p := &Processor{K8s: kube, sy: scanner, Targets: []target.Target{tgt}, imageMap: make(map[string]*cachedImage)}
	infos := func(pods ...*corev1.Pod) []libk8s.PodInfo {
		var result []libk8s.PodInfo
		for _, pod := range pods {
			result = append(result, kube.ExtractPodInfos(*pod))
		}
		return result
	}

	p.reconcilePods(infos(native, first, second))
	firstStopped := first.DeepCopy()
	firstStopped.DeletionTimestamp = &metav1.Time{Time: time.Now().Add(-2 * time.Minute).UTC().Truncate(time.Second)}
	p.reconcilePodsWithEvent(infos(native, second), firstStopped, true)
	require.Empty(t, tgt.removed)

	secondStopped := second.DeepCopy()
	stopped := time.Now().Add(-time.Minute).UTC().Truncate(time.Second)
	secondStopped.Status.ContainerStatuses[0].State = corev1.ContainerState{
		Terminated: &corev1.ContainerStateTerminated{FinishedAt: metav1.NewTime(stopped)},
	}
	p.reconcilePodsWithEvent(infos(native), secondStopped, true)
	require.Len(t, tgt.removed, 1)
	require.Equal(t, "linux/386", tgt.removed[0].Platform)
	require.Equal(t, stopped, tgt.removed[0].RemovedAt)
}

func TestVerifiedStopTimesRejectsUnprovenInstances(t *testing.T) {
	stopped := time.Now().Add(-time.Minute).UTC().Truncate(time.Second)
	containerID := strings.Repeat("a", 64)
	container := runningContainer{namespace: "app", podName: "pod", podUID: "uid", containerName: "app",
		containerID: containerID, imageID: "image", platform: "linux/386"}
	event := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "pod", Namespace: "app", UID: "uid"},
		Status: corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{{
			Name: "app", ContainerID: "containerd://" + strings.Repeat("b", 64),
			LastTerminationState: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{
				ContainerID: "containerd://" + containerID, FinishedAt: metav1.NewTime(stopped),
			}},
		}}},
	}
	key := removalKey{namespace: "app", imageID: "image", platform: "linux/386"}
	require.Equal(t, stopped, verifiedStopTimes([]runningContainer{container}, event, false)[key])

	replaced := event.DeepCopy()
	replaced.UID = "different"
	require.Empty(t, verifiedStopTimes([]runningContainer{container}, replaced, false))
	wrongContainer := event.DeepCopy()
	wrongContainer.Status.ContainerStatuses[0].LastTerminationState.Terminated.ContainerID = "containerd://" + strings.Repeat("c", 64)
	require.Empty(t, verifiedStopTimes([]runningContainer{container}, wrongContainer, false))
	unknown := container
	unknown.podUID = ""
	require.Empty(t, verifiedStopTimes([]runningContainer{unknown}, event, false))

	other := container
	other.podName = "another-pod"
	times := verifiedStopTimes([]runningContainer{container, other}, event, false)
	require.NotContains(t, times, key)
	require.NotContains(t, times, removalKey{imageID: "image", platform: "linux/386"})

	other.namespace = "other"
	times = verifiedStopTimes([]runningContainer{container, other}, event, false)
	require.Equal(t, stopped, times[key])
	require.NotContains(t, times, removalKey{imageID: "image", platform: "linux/386"})

	other.namespace = "app"
	other.platform = "linux/amd64"
	times = verifiedStopTimes([]runningContainer{container, other}, event, false)
	require.Equal(t, stopped, times[key])
}

func TestIncompleteInventoryDiscardsPreviousStopTimeEvidence(t *testing.T) {
	previousConfig := internal.OperatorConfig
	t.Cleanup(func() { internal.OperatorConfig = previousConfig })
	internal.OperatorConfig = &internal.Config{}
	pod := podWith("app", "app", "registry.example/app@sha256:index")
	pod.UID = "uid"
	pod.Status.ContainerStatuses[0].ContainerID = "containerd://" + strings.Repeat("a", 64)
	kube, _ := fakeKubeClient(t, pod)
	scanner := &fakeScanner{}
	tgt := &reconcileMockTarget{namespaceAware: true, loadImages: []*target.TargetImage{
		{RegistryImage: &liboci.RegistryImage{ImageID: pod.Status.ContainerStatuses[0].ImageID}, Platform: "linux/amd64", Namespace: "app"},
	}}
	p := &Processor{K8s: kube, sy: scanner, Targets: []target.Target{tgt}, imageMap: make(map[string]*cachedImage)}
	p.reconcilePods([]libk8s.PodInfo{kube.ExtractPodInfos(*pod)})
	require.Len(t, p.lastInventory, 1)

	scanner.verifyErr = errors.New("registry unavailable")
	p.reconcilePods([]libk8s.PodInfo{kube.ExtractPodInfos(*pod)})
	require.Empty(t, p.lastInventory)
}
