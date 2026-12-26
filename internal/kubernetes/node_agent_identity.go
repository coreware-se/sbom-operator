package kubernetes

import (
	"context"
	"fmt"

	"github.com/ckotzbauer/sbom-operator/internal/nodeevidence"
	authv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	k8sclient "k8s.io/client-go/kubernetes"
)

// AgentIdentity describes the exact pod and node discovered before connecting.
type AgentIdentity struct {
	Namespace      string
	PodName        string
	PodUID         types.UID
	PodIP          string
	NodeName       string
	NodeUID        types.UID
	ServiceAccount string
	DaemonSet      string
	DaemonSetUID   types.UID
}

// VerifyAgentToken verifies a projected pod token and rechecks its live identity.
// The caller must independently bind this identity to the authenticated TLS peer.
func (client *KubeClient) VerifyAgentToken(ctx context.Context, expected AgentIdentity, audience, token string) error {
	return verifyAgentToken(ctx, client.Client.Client, expected, audience, token)
}

func verifyAgentToken(ctx context.Context, api k8sclient.Interface, expected AgentIdentity, audience, token string) error {
	if expected.Namespace == "" || expected.PodName == "" || expected.PodUID == "" || expected.PodIP == "" ||
		expected.NodeName == "" || expected.NodeUID == "" || expected.ServiceAccount == "" ||
		expected.DaemonSet == "" || expected.DaemonSetUID == "" || audience == "" ||
		token == "" || len(token) > 16384 {
		return fmt.Errorf("invalid agent identity")
	}

	privateCtx, err := nodeevidence.PrivateTokenContext(ctx)
	if err != nil {
		return err
	}
	review, err := api.AuthenticationV1().TokenReviews().Create(privateCtx, &authv1.TokenReview{
		Spec: authv1.TokenReviewSpec{Token: token, Audiences: []string{audience}},
	}, metav1.CreateOptions{})
	if err != nil {
		return fmt.Errorf("agent token review failed")
	}
	user := review.Status.User
	if !review.Status.Authenticated || review.Status.Error != "" ||
		!containsAudience(review.Status.Audiences, audience) ||
		user.Username != "system:serviceaccount:"+expected.Namespace+":"+expected.ServiceAccount ||
		!singleExtra(user.Extra, "authentication.kubernetes.io/pod-name", expected.PodName) ||
		!singleExtra(user.Extra, "authentication.kubernetes.io/pod-uid", string(expected.PodUID)) ||
		!singleExtra(user.Extra, "authentication.kubernetes.io/node-name", expected.NodeName) ||
		!singleExtra(user.Extra, "authentication.kubernetes.io/node-uid", string(expected.NodeUID)) {
		return fmt.Errorf("agent token identity rejected")
	}

	pod, err := api.CoreV1().Pods(expected.Namespace).Get(ctx, expected.PodName, metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("agent pod unavailable")
	}
	if pod.UID != expected.PodUID || pod.Status.PodIP != expected.PodIP || pod.DeletionTimestamp != nil ||
		pod.Spec.NodeName != expected.NodeName || pod.Spec.ServiceAccountName != expected.ServiceAccount ||
		pod.Labels["app.kubernetes.io/name"] != "sbom-node-agent" || pod.Status.Phase != corev1.PodRunning ||
		!agentPodReady(pod) || !controlledByDaemonSet(pod, expected) {
		return fmt.Errorf("agent pod identity rejected")
	}
	node, err := api.CoreV1().Nodes().Get(ctx, expected.NodeName, metav1.GetOptions{})
	if err != nil || node.UID != expected.NodeUID || node.DeletionTimestamp != nil {
		return fmt.Errorf("agent node identity rejected")
	}
	serviceAccount, err := api.CoreV1().ServiceAccounts(expected.Namespace).Get(ctx, expected.ServiceAccount, metav1.GetOptions{})
	if err != nil || serviceAccount.UID == "" || string(serviceAccount.UID) != user.UID || serviceAccount.DeletionTimestamp != nil {
		return fmt.Errorf("agent service account identity rejected")
	}
	daemonSet, err := api.AppsV1().DaemonSets(expected.Namespace).Get(ctx, expected.DaemonSet, metav1.GetOptions{})
	if err != nil || daemonSet.UID != expected.DaemonSetUID || daemonSet.DeletionTimestamp != nil ||
		daemonSet.Spec.Template.Spec.ServiceAccountName != expected.ServiceAccount {
		return fmt.Errorf("agent daemonset identity rejected")
	}
	return nil
}

func containsAudience(audiences []string, expected string) bool {
	for _, audience := range audiences {
		if audience == expected {
			return true
		}
	}
	return false
}

func singleExtra(extra map[string]authv1.ExtraValue, key, expected string) bool {
	values := extra[key]
	return len(values) == 1 && values[0] == expected
}

func agentPodReady(pod *corev1.Pod) bool {
	for _, condition := range pod.Status.Conditions {
		if condition.Type == corev1.PodReady && condition.Status == corev1.ConditionTrue {
			return true
		}
	}
	return false
}

func controlledByDaemonSet(pod *corev1.Pod, expected AgentIdentity) bool {
	owner := metav1.GetControllerOf(pod)
	return owner != nil && owner.APIVersion == "apps/v1" && owner.Kind == "DaemonSet" &&
		owner.Name == expected.DaemonSet && owner.UID == expected.DaemonSetUID
}
