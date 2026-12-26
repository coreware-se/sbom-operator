package kubernetes

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
	appsv1 "k8s.io/api/apps/v1"
	authv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
)

type agentIdentityFixture struct {
	expected AgentIdentity
	review   *authv1.TokenReview
	pod      *corev1.Pod
	node     *corev1.Node
	account  *corev1.ServiceAccount
	ds       *appsv1.DaemonSet
}

func newAgentIdentityFixture() *agentIdentityFixture {
	controller := true
	return &agentIdentityFixture{
		expected: AgentIdentity{
			Namespace: "security", PodName: "agent-abc", PodUID: "pod-uid", PodIP: "10.0.0.7", NodeName: "worker3",
			NodeUID: "node-uid", ServiceAccount: "agent", DaemonSet: "agent", DaemonSetUID: "ds-uid",
		},
		review: &authv1.TokenReview{Status: authv1.TokenReviewStatus{
			Authenticated: true, Audiences: []string{"agent-evidence"},
			User: authv1.UserInfo{
				Username: "system:serviceaccount:security:agent", UID: "sa-uid",
				Extra: map[string]authv1.ExtraValue{
					"authentication.kubernetes.io/pod-name":  {"agent-abc"},
					"authentication.kubernetes.io/pod-uid":   {"pod-uid"},
					"authentication.kubernetes.io/node-name": {"worker3"},
					"authentication.kubernetes.io/node-uid":  {"node-uid"},
				},
			},
		}},
		pod: &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "security", Name: "agent-abc", UID: "pod-uid",
				Labels: map[string]string{"app.kubernetes.io/name": "sbom-node-agent"},
				OwnerReferences: []metav1.OwnerReference{{
					APIVersion: "apps/v1", Kind: "DaemonSet", Name: "agent", UID: "ds-uid", Controller: &controller,
				}},
			},
			Spec: corev1.PodSpec{NodeName: "worker3", ServiceAccountName: "agent"},
			Status: corev1.PodStatus{Phase: corev1.PodRunning, PodIP: "10.0.0.7",
				Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}},
		},
		node:    &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "worker3", UID: "node-uid"}},
		account: &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Namespace: "security", Name: "agent", UID: "sa-uid"}},
		ds: &appsv1.DaemonSet{ObjectMeta: metav1.ObjectMeta{Namespace: "security", Name: "agent", UID: "ds-uid"},
			Spec: appsv1.DaemonSetSpec{Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{ServiceAccountName: "agent"}}}},
	}
}

func TestVerifyAgentToken(t *testing.T) {
	tests := []struct {
		name   string
		change func(*agentIdentityFixture)
		valid  bool
	}{
		{name: "matching identity", valid: true},
		{name: "unauthenticated", change: func(f *agentIdentityFixture) { f.review.Status.Authenticated = false }},
		{name: "review error", change: func(f *agentIdentityFixture) { f.review.Status.Error = "rejected" }},
		{name: "wrong audience", change: func(f *agentIdentityFixture) { f.review.Status.Audiences = []string{"other"} }},
		{name: "wrong account", change: func(f *agentIdentityFixture) { f.review.Status.User.Username += "-other" }},
		{name: "replaced service account", change: func(f *agentIdentityFixture) { f.account.UID = "new-sa" }},
		{name: "missing node uid claim", change: func(f *agentIdentityFixture) {
			delete(f.review.Status.User.Extra, "authentication.kubernetes.io/node-uid")
		}},
		{name: "duplicate node claim", change: func(f *agentIdentityFixture) {
			f.review.Status.User.Extra["authentication.kubernetes.io/node-name"] = []string{"worker3", "worker3"}
		}},
		{name: "replaced pod", change: func(f *agentIdentityFixture) { f.pod.UID = "new-pod" }},
		{name: "changed pod address", change: func(f *agentIdentityFixture) { f.pod.Status.PodIP = "10.0.0.8" }},
		{name: "pod moved", change: func(f *agentIdentityFixture) { f.pod.Spec.NodeName = "worker2" }},
		{name: "pod not ready", change: func(f *agentIdentityFixture) { f.pod.Status.Conditions[0].Status = corev1.ConditionFalse }},
		{name: "wrong owner", change: func(f *agentIdentityFixture) { f.pod.OwnerReferences[0].UID = "other-ds" }},
		{name: "replaced daemonset", change: func(f *agentIdentityFixture) { f.ds.UID = "new-ds" }},
		{name: "replaced node", change: func(f *agentIdentityFixture) { f.node.UID = "new-node" }},
		{name: "terminating pod", change: func(f *agentIdentityFixture) {
			now := metav1.Now()
			f.pod.DeletionTimestamp = &now
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newAgentIdentityFixture()
			if tt.change != nil {
				tt.change(f)
			}
			api := fake.NewClientset(f.pod, f.node, f.account, f.ds)
			api.PrependReactor("create", "tokenreviews", func(action ktesting.Action) (bool, runtime.Object, error) {
				request := action.(ktesting.CreateAction).GetObject().(*authv1.TokenReview)
				require.Equal(t, []string{"agent-evidence"}, request.Spec.Audiences)
				return true, f.review, nil
			})
			err := verifyAgentToken(context.Background(), api, f.expected, "agent-evidence", "synthetic-token")
			if tt.valid {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
				require.NotContains(t, err.Error(), "synthetic-token")
			}
		})
	}
}

func TestVerifyAgentTokenDoesNotExposeReviewError(t *testing.T) {
	f := newAgentIdentityFixture()
	api := fake.NewClientset(f.pod, f.node, f.account, f.ds)
	api.PrependReactor("create", "tokenreviews", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("synthetic-token")
	})
	err := verifyAgentToken(context.Background(), api, f.expected, "agent-evidence", "synthetic-token")
	require.Error(t, err)
	require.NotContains(t, err.Error(), "synthetic-token")
}

func TestVerifyAgentTokenRejectsIncompleteInput(t *testing.T) {
	f := newAgentIdentityFixture()
	api := fake.NewClientset()
	f.expected.NodeUID = ""
	require.Error(t, verifyAgentToken(context.Background(), api, f.expected, "agent-evidence", "synthetic-token"))
	require.Empty(t, api.Actions())
}
