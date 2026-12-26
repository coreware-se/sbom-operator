package kubernetes

import (
	"context"
	"fmt"
	"net"

	"github.com/ckotzbauer/sbom-operator/internal/nodeevidence"
	corev1 "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/util/validation"
)

// NodeAgentAddress discovers one ready agent on the specified node.
func (client *KubeClient) NodeAgentAddress(ctx context.Context, namespace, node string) (string, error) {
	pod, err := client.nodeAgentPod(ctx, namespace, node)
	if err != nil {
		return "", err
	}
	return net.JoinHostPort(pod.Status.PodIP, "9443"), nil
}

func (client *KubeClient) nodeAgentPod(ctx context.Context, namespace, node string) (*corev1.Pod, error) {
	if namespace == "" || node == "" {
		return nil, fmt.Errorf("agent namespace and node are required")
	}
	pods, err := client.Client.Client.CoreV1().Pods(namespace).List(ctx, meta.ListOptions{
		LabelSelector: "app.kubernetes.io/name=sbom-node-agent",
		FieldSelector: fields.OneTermEqualSelector("spec.nodeName", node).String(),
	})
	if err != nil {
		return nil, fmt.Errorf("list node agents: %w", err)
	}
	var found *corev1.Pod
	for i := range pods.Items {
		pod := &pods.Items[i]
		if pod.Spec.NodeName != node || pod.Status.Phase != corev1.PodRunning || pod.DeletionTimestamp != nil || net.ParseIP(pod.Status.PodIP) == nil {
			continue
		}
		if !agentPodReady(pod) {
			continue
		}
		if found != nil {
			return nil, fmt.Errorf("multiple ready node agents")
		}
		found = pod
	}
	if found == nil {
		return nil, fmt.Errorf("no ready node agent")
	}
	return found, nil
}

// NodeAgentEndpoint discovers an agent and pins verification to its current pod and node.
func (client *KubeClient) NodeAgentEndpoint(ctx context.Context, namespace, node, serviceAccount, daemonSet, clusterDomain string) (nodeevidence.AgentEndpoint, error) {
	if serviceAccount == "" || daemonSet == "" || len(validation.IsDNS1123Subdomain(clusterDomain)) != 0 {
		return nodeevidence.AgentEndpoint{}, fmt.Errorf("agent identity configuration is incomplete")
	}
	pod, err := client.nodeAgentPod(ctx, namespace, node)
	if err != nil {
		return nodeevidence.AgentEndpoint{}, err
	}
	serverName := pod.Name + "." + namespace + ".pod." + clusterDomain
	if pod.UID == "" || len(validation.IsDNS1123Subdomain(serverName)) != 0 {
		return nodeevidence.AgentEndpoint{}, fmt.Errorf("invalid agent pod identity")
	}
	api := client.Client.Client
	nodeObject, err := api.CoreV1().Nodes().Get(ctx, node, meta.GetOptions{})
	if err != nil || nodeObject.UID == "" || nodeObject.DeletionTimestamp != nil {
		return nodeevidence.AgentEndpoint{}, fmt.Errorf("agent node unavailable")
	}
	ds, err := api.AppsV1().DaemonSets(namespace).Get(ctx, daemonSet, meta.GetOptions{})
	if err != nil || ds.UID == "" || ds.DeletionTimestamp != nil || ds.Spec.Template.Spec.ServiceAccountName != serviceAccount {
		return nodeevidence.AgentEndpoint{}, fmt.Errorf("agent daemonset unavailable")
	}
	expected := AgentIdentity{
		Namespace: namespace, PodName: pod.Name, PodUID: pod.UID, PodIP: pod.Status.PodIP,
		NodeName: node, NodeUID: nodeObject.UID, ServiceAccount: serviceAccount, DaemonSet: daemonSet, DaemonSetUID: ds.UID,
	}
	if pod.Spec.ServiceAccountName != serviceAccount || !controlledByDaemonSet(pod, expected) {
		return nodeevidence.AgentEndpoint{}, fmt.Errorf("agent pod identity rejected")
	}
	return nodeevidence.AgentEndpoint{
		Address: net.JoinHostPort(pod.Status.PodIP, "9443"), ServerName: serverName,
		Verify: func(ctx context.Context, audience, token string) error {
			return client.VerifyAgentToken(ctx, expected, audience, token)
		},
	}, nil
}
