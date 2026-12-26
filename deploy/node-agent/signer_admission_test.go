package nodeagent_test

import (
	"io"
	"os"
	"strings"
	"testing"

	"github.com/google/cel-go/cel"
	"github.com/stretchr/testify/require"
	admissionv1 "k8s.io/api/admissionregistration/v1"
	"k8s.io/apimachinery/pkg/util/yaml"
)

func TestDedicatedSignerAdmissionDesign(t *testing.T) {
	data, err := os.ReadFile("signer-admission.yaml.tmpl")
	require.NoError(t, err)
	rendered := strings.NewReplacer(
		"@@SIGNER_POLICY_NAME@@", "test-signer-policy",
		"@@POD_CERT_SIGNER@@", "example.invalid/sbom",
		"@@AGENT_NAMESPACE@@", "agent-ns",
		"@@OPERATOR_NAMESPACE@@", "operator-ns",
		"@@OPERATOR_SERVICE_ACCOUNT@@", "operator",
	).Replace(string(data))
	decoder := yaml.NewYAMLOrJSONDecoder(strings.NewReader(rendered), 4096)
	var policy admissionv1.ValidatingAdmissionPolicy
	var binding admissionv1.ValidatingAdmissionPolicyBinding
	require.NoError(t, decoder.Decode(&policy))
	require.NoError(t, decoder.Decode(&binding))
	require.ErrorIs(t, decoder.Decode(&struct{}{}), io.EOF)
	require.Equal(t, policy.Name, binding.Spec.PolicyName)
	require.Equal(t, []admissionv1.ValidationAction{admissionv1.Deny}, binding.Spec.ValidationActions)
	require.NotNil(t, policy.Spec.FailurePolicy)
	require.Equal(t, admissionv1.Fail, *policy.Spec.FailurePolicy)
	require.Len(t, policy.Spec.MatchConditions, 1)
	require.Len(t, policy.Spec.Validations, 1)

	env, err := cel.NewEnv(cel.Variable("object", cel.DynType))
	require.NoError(t, err)
	compile := func(expr string) cel.Program {
		t.Helper()
		ast, issues := env.Compile(expr)
		require.NoError(t, issues.Err())
		program, err := env.Program(ast)
		require.NoError(t, err)
		return program
	}
	match := compile(policy.Spec.MatchConditions[0].Expression)
	validate := compile(policy.Spec.Validations[0].Expression)
	const signer = "example.invalid/sbom"
	const san = "${pod.name}.${pod.namespace}.pod.${cluster.fqdn}"
	const uri = "spiffe://${cluster.fqdn}/ns/${pod.namespace}/sa/${pod.serviceAccountName}"
	newRequest := func(operator bool) map[string]any {
		namespace, account, eku := "agent-ns", "sbom-node-agent", "server"
		if operator {
			namespace, account, eku = "operator-ns", "operator", "client"
		}
		annotations := map[string]string{signer + "-san": san, signer + "-eku": eku}
		if operator {
			annotations[signer+"-uris"] = uri
		}
		return map[string]any{
			"metadata": map[string]any{"namespace": namespace},
			"spec": map[string]any{
				"signerName": signer, "serviceAccountName": account, "unverifiedUserAnnotations": annotations,
			},
		}
	}
	tests := []struct {
		name     string
		operator bool
		change   func(map[string]any)
		match    bool
		allow    bool
	}{
		{name: "agent pod-only server certificate", match: true, allow: true},
		{name: "operator pod-only client certificate", operator: true, match: true, allow: true},
		{name: "other signer unaffected", change: func(o map[string]any) {
			o["spec"].(map[string]any)["signerName"] = "example.invalid/other"
		}},
		{name: "other namespace denied", match: true, change: func(o map[string]any) {
			o["metadata"].(map[string]any)["namespace"] = "other"
		}},
		{name: "other account denied", match: true, change: func(o map[string]any) {
			o["spec"].(map[string]any)["serviceAccountName"] = "other"
		}},
		{name: "missing annotations denied", match: true, change: func(o map[string]any) {
			delete(o["spec"].(map[string]any), "unverifiedUserAnnotations")
		}},
		{name: "service DNS denied", match: true, change: func(o map[string]any) {
			o["spec"].(map[string]any)["unverifiedUserAnnotations"].(map[string]string)[signer+"-san"] = "${pod.name}.${pod.namespace}.svc.${cluster.fqdn}"
		}},
		{name: "multiple SANs denied", match: true, change: func(o map[string]any) {
			o["spec"].(map[string]any)["unverifiedUserAnnotations"].(map[string]string)[signer+"-san"] = san + ",service.example"
		}},
		{name: "agent client usage denied", match: true, change: func(o map[string]any) {
			o["spec"].(map[string]any)["unverifiedUserAnnotations"].(map[string]string)[signer+"-eku"] = "client"
		}},
		{name: "operator incorrect URI denied", operator: true, match: true, change: func(o map[string]any) {
			o["spec"].(map[string]any)["unverifiedUserAnnotations"].(map[string]string)[signer+"-uris"] = "spiffe://other/identity"
		}},
		{name: "extra annotation denied", match: true, change: func(o map[string]any) {
			o["spec"].(map[string]any)["unverifiedUserAnnotations"].(map[string]string)[signer+"-uris"] = uri
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			object := newRequest(tt.operator)
			if tt.change != nil {
				tt.change(object)
			}
			vars := map[string]any{"object": object}
			result, _, err := match.Eval(vars)
			require.NoError(t, err)
			require.Equal(t, tt.match, result.Value())
			if tt.match {
				result, _, err = validate.Eval(vars)
				if err != nil {
					require.False(t, tt.allow)
				} else {
					require.Equal(t, tt.allow, result.Value())
				}
			}
		})
	}
}
