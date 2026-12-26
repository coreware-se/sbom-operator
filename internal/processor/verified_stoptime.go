package processor

import (
	"time"

	libk8s "github.com/ckotzbauer/libk8soci/pkg/kubernetes"
	"github.com/ckotzbauer/sbom-operator/internal/kubernetes"
	corev1 "k8s.io/api/core/v1"
)

type runningContainer struct {
	namespace, podName, podUID, containerName, containerID, imageID, platform string
}

type removalKey struct {
	namespace, imageID, platform string
}

func snapshotRunningContainers(pods []libk8s.PodInfo) []runningContainer {
	var result []runningContainer
	for _, pod := range pods {
		for _, container := range pod.Containers {
			result = append(result, runningContainer{
				namespace:     pod.PodNamespace,
				podName:       pod.PodName,
				podUID:        kubernetes.PodUIDFromPodInfo(pod),
				containerName: container.Name,
				containerID:   kubernetes.ObservedContainerIDFromPodInfo(pod, container.Name),
				imageID:       container.Image.ImageID,
				platform:      kubernetes.ContainerPlatformFromPodInfo(pod, container.Name),
			})
		}
	}
	return result
}

// Only attribute a stop time when the event identifies every previously running
// instance in the relevant namespace or cluster-wide image/platform group.
func verifiedStopTimes(previous []runningContainer, event *corev1.Pod, deleted bool) map[removalKey]time.Time {
	type group struct {
		latest   time.Time
		complete bool
	}
	groups := make(map[removalKey]group)
	for _, container := range previous {
		stopped := eventStopTime(container, event, deleted)
		keys := []removalKey{
			{namespace: container.namespace, imageID: container.imageID, platform: container.platform},
			{imageID: container.imageID, platform: container.platform},
		}
		for _, key := range keys {
			g, exists := groups[key]
			if !exists {
				g.complete = true
			}
			if stopped.IsZero() {
				g.complete = false
			} else if stopped.After(g.latest) {
				g.latest = stopped
			}
			groups[key] = g
		}
	}
	result := make(map[removalKey]time.Time)
	for key, g := range groups {
		if g.complete && !g.latest.IsZero() {
			result[key] = g.latest
		}
	}
	return result
}

func eventStopTime(container runningContainer, event *corev1.Pod, deleted bool) time.Time {
	if event == nil || container.podUID == "" || container.containerID == "" ||
		string(event.UID) != container.podUID || event.Namespace != container.namespace || event.Name != container.podName {
		return time.Time{}
	}
	for _, statuses := range [][]corev1.ContainerStatus{event.Status.ContainerStatuses, event.Status.InitContainerStatuses, event.Status.EphemeralContainerStatuses} {
		for _, status := range statuses {
			if status.Name != container.containerName {
				continue
			}
			id := "containerd://" + container.containerID
			var stopped time.Time
			if status.ContainerID == id && status.State.Terminated != nil {
				stopped = status.State.Terminated.FinishedAt.Time
			} else if !deleted && status.LastTerminationState.Terminated != nil &&
				status.LastTerminationState.Terminated.ContainerID == id {
				stopped = status.LastTerminationState.Terminated.FinishedAt.Time
			} else if deleted && status.ContainerID == id && event.DeletionTimestamp != nil {
				stopped = event.DeletionTimestamp.Time
			}
			if stopped.IsZero() {
				return time.Time{}
			}
			now := time.Now()
			if stopped.After(now) {
				stopped = now
			}
			return stopped.UTC()
		}
	}
	return time.Time{}
}
