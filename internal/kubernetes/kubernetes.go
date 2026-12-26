package kubernetes

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/anchore/stereoscope/pkg/image"
	"github.com/ckotzbauer/libk8soci/pkg/util"
	"github.com/ckotzbauer/sbom-operator/internal/nodeevidence"
	"github.com/sirupsen/logrus"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/retry"

	libk8s "github.com/ckotzbauer/libk8soci/pkg/kubernetes"
	"github.com/ckotzbauer/libk8soci/pkg/oci"
)

type KubeClient struct {
	Client             *libk8s.KubeClient
	ignoreAnnotations  bool
	fallbackPullSecret []*oci.KubeCreds
	nodeEvidence       NodeEvidenceResolver
}

type NodeEvidenceResolver interface {
	Resolve(context.Context, string, string) (string, error)
}

func (client *KubeClient) SetNodeEvidenceResolver(resolver NodeEvidenceResolver) {
	client.nodeEvidence = resolver
}

var (
	AnnotationTemplate = "ckotzbauer.sbom-operator.io/%s"
	podNodeNameKey     = "sbom-operator.internal/node-name"
	/* #nosec */
	jobSecretName       = "sbom-operator-job-config"
	JobName             = "sbom-operator-job"
	updatePodMaxRetries = 3
)

const PodPlatformAnnotationKey = "sbom-operator.internal/platform"
const podImageInventoryIncompleteKey = "sbom-operator.internal/image-inventory-incomplete"
const podImageConfigPrefix = "sbom-operator.internal/image-config/"
const podImageConfigEvidenceKey = "sbom-operator.internal/image-config-evidence"
const podContainerIDPrefix = "sbom-operator.internal/container-id/"
const podEvidenceOriginPrefix = "sbom-operator.internal/evidence-origin/"
const podContainerPlatformPrefix = "sbom-operator.internal/container-platform/"
const podUIDKey = "sbom-operator.internal/pod-uid"

func NewClient(ignoreAnnotations bool, fallbackPullSecretName string) *KubeClient {
	client := libk8s.NewClient()

	sbomOperatorNamespace := os.Getenv("POD_NAMESPACE")
	fallbackPullSecret := loadFallbackPullSecret(client, sbomOperatorNamespace, fallbackPullSecretName)
	return &KubeClient{
		Client:             client,
		ignoreAnnotations:  ignoreAnnotations,
		fallbackPullSecret: fallbackPullSecret,
	}
}

// transformPod strips the cached pod to what the processor reads. The containers' names and
// images stay: libk8soci takes the image reference from the spec, because the status holds the
// runtime's local image ID for images pulled by digest (containerd) and loses the tag.
func transformPod(x interface{}) (interface{}, error) {
	pod := x.(*corev1.Pod).DeepCopy()
	logrus.Tracef("Transform %s/%s", pod.Namespace, pod.Name)

	return &corev1.Pod{
			ObjectMeta: meta.ObjectMeta{
				Name:        pod.Name,
				Namespace:   pod.Namespace,
				UID:         pod.UID,
				Annotations: pod.Annotations,
				Labels:      pod.Labels,
			},
			Status: corev1.PodStatus{
				Phase:                      pod.Status.Phase,
				InitContainerStatuses:      pod.Status.InitContainerStatuses,
				EphemeralContainerStatuses: pod.Status.EphemeralContainerStatuses,
				ContainerStatuses:          pod.Status.ContainerStatuses,
			},
			Spec: corev1.PodSpec{
				ImagePullSecrets:    pod.Spec.ImagePullSecrets,
				NodeName:            pod.Spec.NodeName,
				Containers:          containerImages(pod.Spec.Containers),
				InitContainers:      containerImages(pod.Spec.InitContainers),
				EphemeralContainers: ephemeralContainerImages(pod.Spec.EphemeralContainers),
			},
		},
		nil
}

func containerImages(containers []corev1.Container) []corev1.Container {
	return keepNameAndImage(containers, func(c corev1.Container) corev1.Container {
		return corev1.Container{Name: c.Name, Image: c.Image}
	})
}

func ephemeralContainerImages(containers []corev1.EphemeralContainer) []corev1.EphemeralContainer {
	return keepNameAndImage(containers, func(c corev1.EphemeralContainer) corev1.EphemeralContainer {
		return corev1.EphemeralContainer{EphemeralContainerCommon: corev1.EphemeralContainerCommon{Name: c.Name, Image: c.Image}}
	})
}

func keepNameAndImage[C any](containers []C, strip func(C) C) []C {
	if containers == nil {
		return nil
	}
	out := make([]C, 0, len(containers))
	for _, c := range containers {
		out = append(out, strip(c))
	}
	return out
}

func (client *KubeClient) StartNamespaceInformer(namespaceLabelSelector string, handler cache.ResourceEventHandlerFuncs) (cache.SharedIndexInformer, error) {
	// Create a namespace informer manually using the client-go library
	informer := cache.NewSharedIndexInformer(
		&cache.ListWatch{
			ListFunc: func(options meta.ListOptions) (runtime.Object, error) {
				options.LabelSelector = namespaceLabelSelector
				return client.Client.Client.CoreV1().Namespaces().List(context.Background(), options)
			},
			WatchFunc: func(options meta.ListOptions) (watch.Interface, error) {
				options.LabelSelector = namespaceLabelSelector
				return client.Client.Client.CoreV1().Namespaces().Watch(context.Background(), options)
			},
		},
		&corev1.Namespace{},
		0, // No resync period
		cache.Indexers{},
	)

	_, err := informer.AddEventHandler(handler)
	if err != nil {
		return nil, err
	}

	err = informer.SetTransform(func(x interface{}) (interface{}, error) {
		ns := x.(*corev1.Namespace).DeepCopy()
		logrus.Tracef("Transform namespace %s", ns.Name)

		return &corev1.Namespace{
				ObjectMeta: meta.ObjectMeta{
					Name:   ns.Name,
					Labels: ns.Labels,
				},
			},
			nil
	})

	return informer, err
}

func loadFallbackPullSecret(client *libk8s.KubeClient, namespace, name string) []*oci.KubeCreds {
	var fallbackPullSecret []*oci.KubeCreds

	if name != "" {
		if namespace == "" {
			logrus.Debugf("please specify the environment variable 'POD_NAMESPACE' in order to use the fallbackPullSecret")
		} else {
			fallbackPullSecret = client.LoadSecrets(namespace, []corev1.LocalObjectReference{{Name: name}})
		}
	}

	return fallbackPullSecret
}

func (client *KubeClient) InjectPullSecrets(pod libk8s.PodInfo) {
	for _, container := range pod.Containers {
		container.Image.PullSecrets = client.Client.LoadSecrets(pod.PodNamespace, pod.PullSecretNames)

		if client.fallbackPullSecret != nil {
			container.Image.PullSecrets = append(container.Image.PullSecrets, client.fallbackPullSecret...)
		}
	}
}

func (client *KubeClient) LoadImageInfos(namespaces []corev1.Namespace, podLabelSelector string) ([]libk8s.PodInfo, bool) {
	podInfos := make([]libk8s.PodInfo, 0)
	inventoryComplete := true
	selector := util.Unescape(podLabelSelector)
	for _, namespace := range namespaces {
		pods, err := client.Client.Client.CoreV1().Pods(namespace.Name).List(context.Background(), meta.ListOptions{LabelSelector: selector})
		if err != nil {
			logrus.WithError(err).Errorf("Failed to list pods in namespace %s; inventory is incomplete", namespace.Name)
			inventoryComplete = false
			continue
		}
		for _, pod := range pods.Items {
			info := client.ExtractPodInfos(pod)
			if !PodImageInventoryComplete(info) {
				logrus.Warnf("Container status or running image ID is unavailable for pod %s/%s; inventory is incomplete", namespace.Name, pod.Name)
				inventoryComplete = false
			}
			if len(info.Containers) > 0 {
				if _, err := client.EnsurePodPlatform(context.Background(), &info); err != nil {
					logrus.WithError(err).Warnf("Cannot determine platform for pod %s/%s; inventory is incomplete", namespace.Name, pod.Name)
					inventoryComplete = false
				}
			}
			podInfos = append(podInfos, info)
		}
	}

	return podInfos, inventoryComplete
}

func (client *KubeClient) ExtractPodInfos(pod corev1.Pod) libk8s.PodInfo {
	incomplete := false
	if pod.Spec.NodeName != "" && pod.Status.Phase != corev1.PodSucceeded && pod.Status.Phase != corev1.PodFailed {
		statusNames := make(map[string]struct{})
		for _, statuses := range [][]corev1.ContainerStatus{pod.Status.ContainerStatuses, pod.Status.InitContainerStatuses, pod.Status.EphemeralContainerStatuses} {
			for _, status := range statuses {
				statusNames[status.Name] = struct{}{}
			}
		}
		for _, container := range pod.Spec.Containers {
			if _, ok := statusNames[container.Name]; !ok {
				incomplete = true
			}
		}
		for _, container := range pod.Spec.InitContainers {
			if _, ok := statusNames[container.Name]; !ok {
				incomplete = true
			}
		}
		for _, container := range pod.Spec.EphemeralContainers {
			if _, ok := statusNames[container.Name]; !ok {
				incomplete = true
			}
		}
	}
	runningStatuses := func(statuses []corev1.ContainerStatus) []corev1.ContainerStatus {
		running := make([]corev1.ContainerStatus, 0, len(statuses))
		for _, status := range statuses {
			if status.State.Running == nil {
				continue
			}
			if status.ImageID == "" {
				incomplete = true
			}
			running = append(running, status)
		}
		return running
	}
	pod.Status.ContainerStatuses = runningStatuses(pod.Status.ContainerStatuses)
	pod.Status.InitContainerStatuses = runningStatuses(pod.Status.InitContainerStatuses)
	pod.Status.EphemeralContainerStatuses = runningStatuses(pod.Status.EphemeralContainerStatuses)
	info := client.Client.ExtractPodInfos(pod)
	annotations := make(map[string]string, len(info.Annotations)+1)
	for key, value := range info.Annotations {
		if !strings.HasPrefix(key, podImageConfigPrefix) && !strings.HasPrefix(key, podContainerIDPrefix) &&
			!strings.HasPrefix(key, podEvidenceOriginPrefix) && !strings.HasPrefix(key, podContainerPlatformPrefix) &&
			key != podImageConfigEvidenceKey && key != podUIDKey {
			annotations[key] = value
		}
	}
	info.Annotations = annotations
	delete(info.Annotations, podNodeNameKey)
	delete(info.Annotations, PodPlatformAnnotationKey)
	delete(info.Annotations, podImageInventoryIncompleteKey)
	info.Annotations[podNodeNameKey] = pod.Spec.NodeName
	info.Annotations[podUIDKey] = string(pod.UID)
	for _, statuses := range [][]corev1.ContainerStatus{pod.Status.ContainerStatuses, pod.Status.InitContainerStatuses, pod.Status.EphemeralContainerStatuses} {
		for _, status := range statuses {
			if isConfigDigest(status.Image) {
				info.Annotations[podImageConfigPrefix+status.Name] = status.Image
			}
			if id, ok := strings.CutPrefix(status.ContainerID, "containerd://"); ok && nodeevidence.ValidContainerID(id) {
				info.Annotations[podContainerIDPrefix+status.Name] = id
			}
		}
	}
	if incomplete {
		info.Annotations[podImageInventoryIncompleteKey] = "true"
	}
	return info
}

func PodImageInventoryComplete(pod libk8s.PodInfo) bool {
	return pod.Annotations[podImageInventoryIncompleteKey] != "true"
}

func PlatformFromPodInfo(pod libk8s.PodInfo) string {
	return pod.Annotations[PodPlatformAnnotationKey]
}

func ContainerPlatformFromPodInfo(pod libk8s.PodInfo, name string) string {
	if platform := pod.Annotations[podContainerPlatformPrefix+name]; platform != "" {
		return platform
	}
	return PlatformFromPodInfo(pod)
}

func SetContainerPlatform(pod *libk8s.PodInfo, name, platform string) {
	if pod.Annotations == nil {
		pod.Annotations = make(map[string]string)
	}
	pod.Annotations[podContainerPlatformPrefix+name] = platform
}

func MarkInventoryIncomplete(pod *libk8s.PodInfo) {
	if pod.Annotations == nil {
		pod.Annotations = make(map[string]string)
	}
	pod.Annotations[podImageInventoryIncompleteKey] = "true"
}

// ConfigDigestFromPodInfo returns only runtime evidence verified for this kubelet/CRI combination.
func ConfigDigestFromPodInfo(pod libk8s.PodInfo, containerName string) string {
	if pod.Annotations[podImageConfigEvidenceKey] != "true" {
		return ""
	}
	return pod.Annotations[podImageConfigPrefix+containerName]
}

func ObservedConfigFromPodInfo(pod libk8s.PodInfo, containerName string) string {
	return pod.Annotations[podImageConfigPrefix+containerName]
}

func ObservedContainerIDFromPodInfo(pod libk8s.PodInfo, containerName string) string {
	return pod.Annotations[podContainerIDPrefix+containerName]
}

func PodUIDFromPodInfo(pod libk8s.PodInfo) string {
	return pod.Annotations[podUIDKey]
}

func (client *KubeClient) ResolveRuntimeEvidence(ctx context.Context, pod *libk8s.PodInfo) {
	if client.nodeEvidence == nil || pod.Annotations[podImageConfigEvidenceKey] != "true" {
		return
	}
	for _, container := range pod.Containers {
		if ConfigDigestFromPodInfo(*pod, container.Name) != "" {
			continue
		}
		id := ObservedContainerIDFromPodInfo(*pod, container.Name)
		if id == "" || pod.Annotations[podUIDKey] == "" {
			logrus.Warnf("Container identity is unavailable for node evidence for %s/%s/%s", pod.PodNamespace, pod.PodName, container.Name)
			continue
		}
		digest, err := client.nodeEvidence.Resolve(ctx, pod.Annotations[podNodeNameKey], id)
		if err != nil {
			logrus.WithError(err).Warnf("Cannot obtain node evidence for container %s/%s/%s", pod.PodNamespace, pod.PodName, container.Name)
			continue
		}
		if !nodeevidence.ValidConfigDigest(digest) {
			logrus.Warnf("Node evidence for container %s/%s/%s has an invalid digest", pod.PodNamespace, pod.PodName, container.Name)
			continue
		}
		live, err := client.Client.Client.CoreV1().Pods(pod.PodNamespace).Get(ctx, pod.PodName, meta.GetOptions{})
		if err != nil {
			logrus.WithError(err).Warnf("Cannot recheck container %s/%s/%s after node evidence", pod.PodNamespace, pod.PodName, container.Name)
			continue
		}
		if !sameRuntimeContainer(*pod, container, live) {
			logrus.Warnf("Container %s/%s/%s changed while obtaining node evidence", pod.PodNamespace, pod.PodName, container.Name)
			continue
		}
		pod.Annotations[podImageConfigPrefix+container.Name] = digest
		pod.Annotations[podEvidenceOriginPrefix+container.Name] = "node"
	}
}

func sameRuntimeContainer(pod libk8s.PodInfo, container *libk8s.ContainerInfo, live *corev1.Pod) bool {
	if pod.Annotations[podUIDKey] == "" || pod.Annotations[podUIDKey] != string(live.UID) ||
		pod.Annotations[podNodeNameKey] == "" || pod.Annotations[podNodeNameKey] != live.Spec.NodeName {
		return false
	}
	id := ObservedContainerIDFromPodInfo(pod, container.Name)
	if id == "" {
		return false
	}
	for _, statuses := range [][]corev1.ContainerStatus{live.Status.ContainerStatuses, live.Status.InitContainerStatuses, live.Status.EphemeralContainerStatuses} {
		for _, status := range statuses {
			if status.Name == container.Name && status.State.Running != nil &&
				status.ContainerID == "containerd://"+id &&
				normalizeImageID(status.ImageID) == normalizeImageID(container.Image.ImageID) {
				return true
			}
		}
	}
	return false
}

func isConfigDigest(value string) bool {
	if len(value) != len("sha256:")+64 || !strings.HasPrefix(value, "sha256:") {
		return false
	}
	for _, c := range value[len("sha256:"):] {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// EnsurePodPlatform resolves the platform from the node actually running the pod.
// It fails closed when Kubernetes has not assigned a node or reports incomplete node data.
func (client *KubeClient) EnsurePodPlatform(ctx context.Context, pod *libk8s.PodInfo) (string, error) {
	if pod.Annotations == nil {
		pod.Annotations = make(map[string]string)
	}
	if nodeName := pod.Annotations[podNodeNameKey]; nodeName == "" {
		platform := pod.Annotations[PodPlatformAnnotationKey]
		if platform == "" {
			return "", fmt.Errorf("pod %s/%s has no assigned node", pod.PodNamespace, pod.PodName)
		}
		parsed, err := image.NewPlatform(platform)
		if err != nil {
			return "", fmt.Errorf("pod %s/%s has invalid platform %q: %w", pod.PodNamespace, pod.PodName, platform, err)
		}
		return parsed.String(), nil
	}
	nodeName := pod.Annotations[podNodeNameKey]
	if nodeName == "" {
		return "", fmt.Errorf("pod %s/%s has no assigned node", pod.PodNamespace, pod.PodName)
	}

	node, err := client.Client.Client.CoreV1().Nodes().Get(ctx, nodeName, meta.GetOptions{})
	if err != nil {
		return "", fmt.Errorf("could not get node %q for pod %s/%s: %w", nodeName, pod.PodNamespace, pod.PodName, err)
	}
	osName := strings.TrimSpace(node.Status.NodeInfo.OperatingSystem)
	architecture := strings.TrimSpace(node.Status.NodeInfo.Architecture)
	if osName == "" || architecture == "" {
		return "", fmt.Errorf("node %q has incomplete platform data (os=%q, architecture=%q)", nodeName, osName, architecture)
	}
	platform, err := image.NewPlatform(osName + "/" + architecture)
	if err != nil {
		return "", fmt.Errorf("node %q reported unsupported platform %q: %w", nodeName, osName+"/"+architecture, err)
	}

	pod.Annotations[PodPlatformAnnotationKey] = platform.String()
	delete(pod.Annotations, podImageConfigEvidenceKey)
	// This combination's kubelet passes the CRI image field through, and containerd
	// supplies the config ID there when no repository tag is available:
	// https://github.com/k3s-io/containerd/blob/v2.3.4-k3s1/internal/cri/server/container_status.go
	if node.Status.NodeInfo.ContainerRuntimeVersion == "containerd://2.3.4-k3s1" &&
		node.Status.NodeInfo.KubeletVersion == "v1.37.1+k3s1" {
		pod.Annotations[podImageConfigEvidenceKey] = "true"
	}
	return platform.String(), nil
}

func (client *KubeClient) UpdatePodAnnotation(pod libk8s.PodInfo, containerNames []string) {
	for i := 0; i < updatePodMaxRetries; i++ {
		err := client.updatePodAnnotation(pod, containerNames)
		if err == nil {
			break
		}

		logrus.WithError(err).Warnf("Failed to update annotation for pod %s/%s!", pod.PodNamespace, pod.PodName)
	}
}

func (client *KubeClient) updatePodAnnotation(pod libk8s.PodInfo, containerNames []string) error {
	newPod, err := client.Client.Client.CoreV1().Pods(pod.PodNamespace).Get(context.Background(), pod.PodName, meta.GetOptions{})
	if err != nil {
		if !errors.IsNotFound(err) {
			return fmt.Errorf("pod could not be fetched: %w", err)
		}

		return nil
	}

	toAnnotate := make(map[string]bool, len(containerNames))
	for _, name := range containerNames {
		toAnnotate[name] = true
	}
	expectedImages := make(map[string]string, len(pod.Containers))
	for _, container := range pod.Containers {
		if container != nil && container.Image != nil {
			expectedImages[container.Name] = normalizeImageID(container.Image.ImageID)
		}
	}
	platform := pod.Annotations[PodPlatformAnnotationKey]
	if node := pod.Annotations[podNodeNameKey]; node != "" && node != newPod.Spec.NodeName {
		return fmt.Errorf("pod %s/%s changed nodes during scanning", pod.PodNamespace, pod.PodName)
	}

	ann := newPod.Annotations
	if ann == nil {
		ann = make(map[string]string)
	}

	// Only annotate containers whose scan and upload succeeded, so failed
	// containers are retried instead of being marked as processed.
	annotateStatuses := func(statuses []corev1.ContainerStatus) {
		for _, c := range statuses {
			config := ConfigDigestFromPodInfo(pod, c.Name)
			currentConfig := ""
			if pod.Annotations[podImageConfigEvidenceKey] == "true" && isConfigDigest(c.Image) {
				currentConfig = c.Image
			}
			evidenceMatches := config == currentConfig
			if pod.Annotations[podEvidenceOriginPrefix+c.Name] == "node" {
				evidenceMatches = pod.Annotations[podUIDKey] != "" && pod.Annotations[podUIDKey] == string(newPod.UID) &&
					ObservedContainerIDFromPodInfo(pod, c.Name) != "" &&
					c.ContainerID == "containerd://"+ObservedContainerIDFromPodInfo(pod, c.Name)
			}
			if toAnnotate[c.Name] && c.ImageID != "" &&
				(platform == "" || c.State.Running != nil) &&
				(platform == "" || expectedImages[c.Name] == normalizeImageID(c.ImageID)) &&
				(platform == "" || evidenceMatches) {
				ann[fmt.Sprintf(AnnotationTemplate, c.Name)] = annotationValue(c.ImageID, ContainerPlatformFromPodInfo(pod, c.Name), config)
			}
		}
	}

	annotateStatuses(newPod.Status.ContainerStatuses)
	annotateStatuses(newPod.Status.InitContainerStatuses)
	annotateStatuses(newPod.Status.EphemeralContainerStatuses)

	newPod.Annotations = ann

	_, err = client.Client.Client.CoreV1().Pods(newPod.Namespace).Update(context.Background(), newPod, meta.UpdateOptions{})
	if err != nil {
		return fmt.Errorf("pod could not be updated: %w", err)
	}

	return nil
}

func (client *KubeClient) HasAnnotation(annotations map[string]string, container *libk8s.ContainerInfo) bool {
	if annotations == nil || client.ignoreAnnotations {
		return false
	}
	if annotations[podNodeNameKey] != "" && annotations[PodPlatformAnnotationKey] == "" {
		return false
	}

	if val, ok := annotations[fmt.Sprintf(AnnotationTemplate, container.Name)]; ok {
		platform := ContainerPlatformFromPodInfo(libk8s.PodInfo{Annotations: annotations}, container.Name)
		if platform == "" {
			return normalizeImageID(val) == annotationValue(container.Image.ImageID, platform, "")
		}
		return val == annotationValue(container.Image.ImageID, platform, ConfigDigestFromPodInfo(libk8s.PodInfo{Annotations: annotations}, container.Name))
	}

	return false
}

func annotationValue(imageID, platform, config string) string {
	normalized := normalizeImageID(imageID)
	if platform == "" {
		return normalized
	}
	return normalized + "#" + platform + "#config=" + config
}

// normalizeImageID strips the runtime-specific scheme prefix (e.g. docker-pullable://)
// so annotations match across containerd and Docker runtimes. Mirrors libk8soci's
// ExtractPodInfos, which stores the same trimmed value in ContainerInfo.Image.ImageID.
func normalizeImageID(imageID string) string {
	if i := strings.LastIndex(imageID, "://"); i >= 0 {
		return imageID[i+3:]
	}
	return imageID
}

func (client *KubeClient) CreateJobSecret(namespace, suffix string, data []byte) error {
	m := make(map[string][]byte)
	m["image-config.json"] = data
	vTrue := true
	vFalse := false

	s := &corev1.Secret{
		ObjectMeta: meta.ObjectMeta{
			Namespace: namespace,
			Name:      fmt.Sprintf("%s-%s", jobSecretName, suffix),
			OwnerReferences: []meta.OwnerReference{
				{
					APIVersion:         "v1",
					Kind:               "Pod",
					Name:               os.Getenv("POD_NAME"),
					UID:                types.UID(os.Getenv("POD_UID")),
					BlockOwnerDeletion: &vTrue,
					Controller:         &vFalse,
				},
			},
		},
		Data: m,
	}

	_, err := client.Client.Client.CoreV1().Secrets(namespace).Create(context.Background(), s, meta.CreateOptions{})
	return err
}

func (client *KubeClient) CreateJob(namespace, suffix, image, pullSecrets string, timeout int64, envs map[string]string) (*batchv1.Job, error) {
	backoffLimit := int32(0)
	vTrue := true
	vFalse := false

	j := &batchv1.Job{
		ObjectMeta: meta.ObjectMeta{
			Namespace: namespace,
			Name:      fmt.Sprintf("%s-%s", JobName, suffix),
			OwnerReferences: []meta.OwnerReference{
				{
					APIVersion:         "v1",
					Kind:               "Pod",
					Name:               os.Getenv("POD_NAME"),
					UID:                types.UID(os.Getenv("POD_UID")),
					BlockOwnerDeletion: &vTrue,
					Controller:         &vFalse,
				},
			},
		},
		Spec: batchv1.JobSpec{
			BackoffLimit:          &backoffLimit,
			ActiveDeadlineSeconds: &timeout,
			Template: corev1.PodTemplateSpec{
				ObjectMeta: meta.ObjectMeta{
					Name: JobName,
				},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{
						{
							Name:  "sbom",
							Image: image,
							Env:   mapToEnvVars(envs),
							SecurityContext: &corev1.SecurityContext{
								Privileged: &vTrue,
							},
							VolumeMounts: []corev1.VolumeMount{
								{
									Name:      "config",
									MountPath: "/sbom",
								},
							},
						},
					},
					RestartPolicy:    corev1.RestartPolicyNever,
					ImagePullSecrets: createPullSecrets(pullSecrets),
					Volumes: []corev1.Volume{
						{
							Name: "config",
							VolumeSource: corev1.VolumeSource{
								Secret: &corev1.SecretVolumeSource{
									SecretName: fmt.Sprintf("%s-%s", jobSecretName, suffix),
								},
							},
						},
					},
				},
			},
		},
	}

	return client.Client.Client.BatchV1().Jobs(namespace).Create(context.Background(), j, meta.CreateOptions{})
}

func createPullSecrets(name string) []corev1.LocalObjectReference {
	refs := make([]corev1.LocalObjectReference, 0)

	if name != "" {
		refs = append(refs, corev1.LocalObjectReference{Name: name})
	}

	return refs
}

func mapToEnvVars(m map[string]string) []corev1.EnvVar {
	vars := make([]corev1.EnvVar, 0)
	for k, v := range m {
		vars = append(vars, corev1.EnvVar{Name: k, Value: v})
	}

	return vars
}

func (client *KubeClient) CreateConfigMap(namespace, name, imageId, platform string, data []byte) error {
	cm := corev1.ConfigMap{
		ObjectMeta: meta.ObjectMeta{
			Name:      name,
			Namespace: namespace,
			Labels: map[string]string{
				"ckotzbauer.sbom-operator.io": "true",
			},
			Annotations: map[string]string{
				fmt.Sprintf(AnnotationTemplate, "image-id"): imageId,
				fmt.Sprintf(AnnotationTemplate, "platform"): platform,
			},
		},
		BinaryData: map[string][]byte{"sbom": data},
	}

	_, err := client.Client.Client.CoreV1().ConfigMaps(namespace).Create(context.Background(), &cm, meta.CreateOptions{})
	if !errors.IsAlreadyExists(err) {
		return err
	}
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		current, err := client.Client.Client.CoreV1().ConfigMaps(namespace).Get(context.Background(), name, meta.GetOptions{})
		if err != nil {
			return err
		}
		if current.Labels["ckotzbauer.sbom-operator.io"] != "true" {
			return fmt.Errorf("configmap %s/%s is not managed by the SBOM operator", namespace, name)
		}
		if current.Annotations == nil {
			current.Annotations = make(map[string]string)
		}
		current.Annotations[fmt.Sprintf(AnnotationTemplate, "image-id")] = imageId
		current.Annotations[fmt.Sprintf(AnnotationTemplate, "platform")] = platform
		current.BinaryData = cm.BinaryData
		_, err = client.Client.Client.CoreV1().ConfigMaps(namespace).Update(context.Background(), current, meta.UpdateOptions{})
		return err
	})
}

func (client *KubeClient) ListConfigMaps() ([]corev1.ConfigMap, error) {
	list, err := client.Client.Client.CoreV1().ConfigMaps("").List(context.Background(), meta.ListOptions{LabelSelector: "ckotzbauer.sbom-operator.io=true"})
	return list.Items, err
}

func (client *KubeClient) DeleteConfigMap(cm corev1.ConfigMap) error {
	return client.Client.Client.CoreV1().ConfigMaps(cm.Namespace).Delete(context.Background(), cm.Name, meta.DeleteOptions{})
}

// ResolvePodTimestamps queries the Kubernetes API to retrieve the creation timestamp
// of the owning ReplicaSet (initial release time) and the Pod's own creation timestamp (rollback/start time).
func (k *KubeClient) ResolvePodTimestamps(ctx context.Context, podInfo libk8s.PodInfo) (time.Time, time.Time) {
	now := time.Now().UTC()
	if k == nil || k.Client == nil || k.Client.Client == nil {
		return now, now
	}
	if podInfo.PodName == "" || podInfo.PodNamespace == "" {
		logrus.Debugf("Skipping timestamp resolution: pod name or namespace is empty (name=%q, namespace=%q)", podInfo.PodName, podInfo.PodNamespace)
		return now, now
	}

	pod, err := k.Client.Client.CoreV1().Pods(podInfo.PodNamespace).Get(ctx, podInfo.PodName, meta.GetOptions{})
	if err != nil {
		logrus.WithError(err).Debugf("Could not fetch pod %s/%s to resolve timestamps", podInfo.PodNamespace, podInfo.PodName)
		return now, now
	}

	podTime := now
	if !pod.CreationTimestamp.IsZero() {
		podTime = pod.CreationTimestamp.UTC()
	} else if pod.Status.StartTime != nil && !pod.Status.StartTime.IsZero() {
		podTime = pod.Status.StartTime.UTC()
	}

	// Default release timestamp to the pod timestamp if no owning ReplicaSet exists (e.g., DaemonSet, StatefulSet, naked Pod)
	rsTime := podTime

	for _, owner := range pod.OwnerReferences {
		if owner.Kind == "ReplicaSet" && owner.Name != "" {
			rs, err := k.Client.Client.AppsV1().ReplicaSets(pod.Namespace).Get(ctx, owner.Name, meta.GetOptions{})
			if err == nil && !rs.CreationTimestamp.IsZero() {
				rsTime = rs.CreationTimestamp.UTC()
				break
			} else {
				logrus.WithError(err).Warnf("ReplicaSet creation time can not be read out for pod %s/%s. Falling back to Pod CreationTime.", podInfo.PodNamespace, podInfo.PodName)
			}
		}
	}

	return rsTime, podTime
}
