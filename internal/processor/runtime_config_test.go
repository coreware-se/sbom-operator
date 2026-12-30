package processor

import (
	"errors"
	"strings"
	"testing"

	libk8s "github.com/ckotzbauer/libk8soci/pkg/kubernetes"
	liboci "github.com/ckotzbauer/libk8soci/pkg/oci"
	"github.com/ckotzbauer/sbom-operator/internal"
	"github.com/ckotzbauer/sbom-operator/internal/kubernetes"
	"github.com/ckotzbauer/sbom-operator/internal/target"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
)

func TestChangedContainersDetectsRuntimeConfigAndSharedImage(t *testing.T) {
	kube := &kubernetes.KubeClient{Client: &libk8s.KubeClient{}}
	old := podWith("app", "prod", "registry.example/app@sha256:index")
	old.Status.ContainerStatuses[0].Image = "sha256:" + strings.Repeat("a", 64)
	changed := old.DeepCopy()
	changed.Status.ContainerStatuses[0].Image = "sha256:" + strings.Repeat("b", 64)
	added, removed := getChangedContainers(kube.ExtractPodInfos(*old), kube.ExtractPodInfos(*changed))
	require.Len(t, added, 1)
	require.Empty(t, removed)

	restarted := old.DeepCopy()
	old.Status.ContainerStatuses[0].ContainerID = "containerd://" + strings.Repeat("c", 64)
	restarted.Status.ContainerStatuses[0].ContainerID = "containerd://" + strings.Repeat("d", 64)
	added, removed = getChangedContainers(kube.ExtractPodInfos(*old), kube.ExtractPodInfos(*restarted))
	require.Len(t, added, 1)
	require.Empty(t, removed)

	shared := old.DeepCopy()
	other := shared.Status.ContainerStatuses[0].DeepCopy()
	other.Name = "c2"
	other.Image = ""
	shared.Status.ContainerStatuses = append(shared.Status.ContainerStatuses, *other)
	added, removed = getChangedContainers(kube.ExtractPodInfos(*old), kube.ExtractPodInfos(*shared))
	require.Len(t, added, 1)
	require.Equal(t, "c2", added[0].Name)
	require.Empty(t, removed)
}

func TestChangedContainersDetectsStoppedContainerWithSharedImage(t *testing.T) {
	kube := &kubernetes.KubeClient{Client: &libk8s.KubeClient{}}
	const imageID = "registry.example/app@sha256:index"
	old := podWith("app", "prod", imageID, imageID)
	old.Status.ContainerStatuses[0].Image = "sha256:" + strings.Repeat("a", 64)
	old.Status.ContainerStatuses[1].Image = "sha256:" + strings.Repeat("b", 64)
	stopped := old.DeepCopy()
	stopped.Status.ContainerStatuses[1].State = corev1.ContainerState{
		Terminated: &corev1.ContainerStateTerminated{},
	}

	added, removed := getChangedContainers(kube.ExtractPodInfos(*old), kube.ExtractPodInfos(*stopped))
	require.Empty(t, added)
	require.Len(t, removed, 1)
	require.Equal(t, "c2", removed[0].Name)
}

func TestStoppedSharedImageContainerReconcilesItsPlatform(t *testing.T) {
	original := internal.OperatorConfig
	t.Cleanup(func() { internal.OperatorConfig = original })
	internal.OperatorConfig = &internal.Config{DeleteOrphanImages: true}

	const imageID = "registry.example/app@sha256:index"
	nativeConfig := "sha256:" + strings.Repeat("a", 64)
	fallbackConfig := "sha256:" + strings.Repeat("b", 64)

	for _, tc := range []struct {
		name        string
		firstConfig string
		wantRemoval bool
	}{
		{name: "different platforms", firstConfig: nativeConfig, wantRemoval: true},
		{name: "same platform", firstConfig: fallbackConfig},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old := podWith("app", "prod", imageID, imageID)
			old.Status.ContainerStatuses[0].Image = tc.firstConfig
			old.Status.ContainerStatuses[1].Image = fallbackConfig
			stopped := old.DeepCopy()
			stopped.Status.ContainerStatuses[1].State = corev1.ContainerState{
				Terminated: &corev1.ContainerStateTerminated{},
			}

			kube, _ := fakeKubeClient(t, old)
			scanner := &fakeScanner{platformByConfig: map[string]string{
				nativeConfig: "linux/amd64", fallbackConfig: "linux/386",
			}}
			images := []*target.TargetImage{
				{RegistryImage: &liboci.RegistryImage{ImageID: imageID}, Platform: "linux/386", Namespace: "prod"},
			}
			if tc.firstConfig == nativeConfig {
				images = append(images, &target.TargetImage{
					RegistryImage: &liboci.RegistryImage{ImageID: imageID}, Platform: "linux/amd64", Namespace: "prod",
				})
			}
			tgt := &reconcileMockTarget{namespaceAware: true, loadImages: images}
			p := &Processor{K8s: kube, sy: scanner, Targets: []target.Target{tgt}, imageMap: make(map[string]*cachedImage)}
			p.reconcilePods([]libk8s.PodInfo{kube.ExtractPodInfos(*old)})
			require.Empty(t, tgt.removed)

			newInfo := kube.ExtractPodInfos(*stopped)
			added, removed := getChangedContainers(kube.ExtractPodInfos(*old), newInfo)
			if len(added) > 0 || len(removed) > 0 {
				p.reconcilePodsWithEvent([]libk8s.PodInfo{newInfo}, stopped, false)
			}
			if tc.wantRemoval {
				require.Len(t, tgt.removed, 1)
				require.Equal(t, "linux/386", tgt.removed[0].Platform)
			} else {
				require.Empty(t, tgt.removed)
			}
		})
	}
}

func TestOrphanCleanupRequiresVerifiedRunningImages(t *testing.T) {
	original := internal.OperatorConfig
	t.Cleanup(func() { internal.OperatorConfig = original })
	internal.OperatorConfig = &internal.Config{DeleteOrphanImages: true}
	live := podWith("live", "app", "registry.example/live@sha256:index")
	kc, _ := fakeKubeClient(t, live)
	scanner := &fakeScanner{verifyErr: errors.New("unverified manifest")}
	tgt := &reconcileMockTarget{namespaceAware: true}
	p := &Processor{K8s: kc, sy: scanner, Targets: []target.Target{tgt}, imageMap: make(map[string]*cachedImage)}
	removed := []*libk8s.ContainerInfo{{Name: "old", Image: &liboci.RegistryImage{ImageID: "old"}}}

	p.cleanupImagesIfNeeded(removed, "app", "linux/amd64", []interface{}{live}, nil)
	require.Empty(t, tgt.removed)
	scanner.verifyErr = nil
	p.cleanupImagesIfNeeded(removed, "app", "linux/amd64", []interface{}{live}, nil)
	require.Len(t, tgt.removed, 1)

}

func TestReconcileTracksLastFallbackContainerSeparately(t *testing.T) {
	original := internal.OperatorConfig
	t.Cleanup(func() { internal.OperatorConfig = original })
	internal.OperatorConfig = &internal.Config{DeleteOrphanImages: true}
	const imageID = "registry.example/app@sha256:index"
	native := podWith("native", "app", imageID)
	first := podWith("first", "app", imageID)
	second := podWith("second", "app", imageID)
	nativeConfig := "sha256:" + strings.Repeat("a", 64)
	fallbackConfig := "sha256:" + strings.Repeat("b", 64)
	native.Status.ContainerStatuses[0].Image = nativeConfig
	first.Status.ContainerStatuses[0].Image = fallbackConfig
	second.Status.ContainerStatuses[0].Image = fallbackConfig
	kube, _ := fakeKubeClient(t, native, first, second)
	scanner := &fakeScanner{platformByConfig: map[string]string{
		nativeConfig: "linux/amd64", fallbackConfig: "linux/386",
	}}
	targetImages := []*target.TargetImage{
		{RegistryImage: &liboci.RegistryImage{ImageID: imageID}, Platform: "linux/amd64", Namespace: "app"},
		{RegistryImage: &liboci.RegistryImage{ImageID: imageID}, Platform: "linux/386", Namespace: "app"},
	}
	tgt := &reconcileMockTarget{namespaceAware: true, loadImages: targetImages}
	p := &Processor{K8s: kube, sy: scanner, Targets: []target.Target{tgt}, imageMap: make(map[string]*cachedImage)}
	info := func(pods ...*corev1.Pod) []libk8s.PodInfo {
		result := make([]libk8s.PodInfo, 0, len(pods))
		for _, pod := range pods {
			result = append(result, kube.ExtractPodInfos(*pod))
		}
		return result
	}
	p.reconcilePods(info(native, first, second))
	require.Empty(t, tgt.removed)
	p.reconcilePods(info(native, second))
	require.Empty(t, tgt.removed)
	p.reconcilePods(info(native))
	require.Len(t, tgt.removed, 1)
	require.Equal(t, "linux/386", tgt.removed[0].Platform)
}
