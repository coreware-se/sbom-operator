package nodeagent_test

import (
	"os"
	"strings"
	"testing"

	"github.com/go-logr/logr"
	"github.com/stretchr/testify/require"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/yaml"
)

func TestDaemonSetDesignCoversObservedTaintsAndRequiresIdentity(t *testing.T) {
	data, err := os.ReadFile("daemonset.yaml.tmpl")
	require.NoError(t, err)
	var ds appsv1.DaemonSet
	require.NoError(t, yaml.UnmarshalStrict(data, &ds))
	require.Contains(t, ds.Namespace, "@@")
	pod := ds.Spec.Template.Spec
	require.Equal(t, map[string]string{"kubernetes.io/os": "linux"}, pod.NodeSelector)
	for _, taint := range []corev1.Taint{
		{Key: "node-role.kubernetes.io/control-plane", Value: "true", Effect: corev1.TaintEffectNoSchedule},
		{Key: "dedicated", Value: "media", Effect: corev1.TaintEffectNoSchedule},
		{Key: "dedicated", Value: "arc-runner", Effect: corev1.TaintEffectNoSchedule},
	} {
		t.Run(taint.Key+"="+taint.Value, func(t *testing.T) {
			tolerated := false
			for _, toleration := range pod.Tolerations {
				tolerated = tolerated || toleration.ToleratesTaint(logr.Discard(), &taint, false)
			}
			require.True(t, tolerated)
		})
	}
	require.Equal(t, "sbom-node-agent", pod.ServiceAccountName)
	require.NotNil(t, pod.AutomountServiceAccountToken)
	require.False(t, *pod.AutomountServiceAccountToken)
	require.Len(t, pod.Containers, 1)
	container := pod.Containers[0]
	require.Contains(t, container.Image, "@@")
	require.Contains(t, container.Args, "--identity-namespace=$(POD_NAMESPACE)")
	require.Contains(t, container.Args, "--identity-service-account=sbom-node-agent")
	require.Contains(t, container.Args, "--identity-pod=$(POD_NAME)")
	require.Contains(t, container.Args, "--identity-pod-uid=$(POD_UID)")
	require.NotNil(t, container.SecurityContext.AllowPrivilegeEscalation)
	require.False(t, *container.SecurityContext.AllowPrivilegeEscalation)
	require.NotNil(t, pod.SecurityContext.RunAsNonRoot)
	require.True(t, *pod.SecurityContext.RunAsNonRoot)

	var socket, certificate, apiToken bool
	for _, volume := range pod.Volumes {
		switch volume.Name {
		case "containerd":
			require.NotNil(t, volume.HostPath)
			require.Contains(t, volume.HostPath.Path, "@@")
			require.NotNil(t, volume.HostPath.Type)
			require.Equal(t, corev1.HostPathSocket, *volume.HostPath.Type)
			socket = true
		case "identity":
			require.NotNil(t, volume.Projected)
			for _, source := range volume.Projected.Sources {
				if source.PodCertificate != nil {
					require.True(t, strings.Contains(source.PodCertificate.SignerName, "@@"))
					require.Equal(t, "bundle.pem", source.PodCertificate.CredentialBundlePath)
					require.Equal(t, map[string]string{
						"@@POD_CERT_SIGNER@@-san": "${pod.name}.${pod.namespace}.pod.${cluster.fqdn}",
						"@@POD_CERT_SIGNER@@-eku": "server",
					}, source.PodCertificate.UserAnnotations)
					certificate = true
				}
			}
		case "kube-api":
			require.NotNil(t, volume.Projected)
			for _, source := range volume.Projected.Sources {
				if source.ServiceAccountToken != nil {
					require.Empty(t, source.ServiceAccountToken.Audience)
					require.Equal(t, "token", source.ServiceAccountToken.Path)
					apiToken = true
				}
			}
		}
	}
	require.True(t, socket && certificate && apiToken)
}

func TestOperatorProjectionUsesClientIdentityAndScopedTrust(t *testing.T) {
	data, err := os.ReadFile("operator-projection.yaml.tmpl")
	require.NoError(t, err)
	var pod corev1.PodSpec
	require.NoError(t, yaml.UnmarshalStrict(data, &pod))
	require.Contains(t, pod.ServiceAccountName, "@@")
	var identity, trust bool
	for _, volume := range pod.Volumes {
		require.NotNil(t, volume.Projected)
		for _, source := range volume.Projected.Sources {
			if source.PodCertificate != nil {
				require.Equal(t, "@@POD_CERT_SIGNER@@", source.PodCertificate.SignerName)
				require.Equal(t, map[string]string{
					"@@POD_CERT_SIGNER@@-san":  "${pod.name}.${pod.namespace}.pod.${cluster.fqdn}",
					"@@POD_CERT_SIGNER@@-eku":  "client",
					"@@POD_CERT_SIGNER@@-uris": "spiffe://${cluster.fqdn}/ns/${pod.namespace}/sa/${pod.serviceAccountName}",
				}, source.PodCertificate.UserAnnotations)
				identity = true
			}
			if source.ClusterTrustBundle != nil {
				require.Equal(t, "@@POD_CERT_SIGNER@@", *source.ClusterTrustBundle.SignerName)
				require.NotNil(t, source.ClusterTrustBundle.LabelSelector)
				require.Equal(t, "@@TRUST_SET@@", source.ClusterTrustBundle.LabelSelector.MatchLabels["sbom-operator.io/trust-set"])
				trust = true
			}
		}
	}
	require.True(t, identity && trust)
}
