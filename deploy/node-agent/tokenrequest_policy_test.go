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

func TestAgentTokenRequestPolicy(t *testing.T) {
	file, err := os.Open("tokenrequest-policy.yaml")
	require.NoError(t, err)
	defer file.Close()
	decoder := yaml.NewYAMLOrJSONDecoder(file, 4096)
	var policy admissionv1.ValidatingAdmissionPolicy
	var binding admissionv1.ValidatingAdmissionPolicyBinding
	require.NoError(t, decoder.Decode(&policy))
	require.NoError(t, decoder.Decode(&binding))
	require.ErrorIs(t, decoder.Decode(&struct{}{}), io.EOF)
	require.Equal(t, policy.Name, binding.Spec.PolicyName)
	require.Equal(t, []admissionv1.ValidationAction{admissionv1.Deny}, binding.Spec.ValidationActions)
	require.NotNil(t, policy.Spec.FailurePolicy)
	require.Equal(t, admissionv1.Fail, *policy.Spec.FailurePolicy)
	require.Len(t, policy.Spec.MatchConstraints.ResourceRules, 1)
	rule := policy.Spec.MatchConstraints.ResourceRules[0]
	require.Equal(t, []string{""}, rule.APIGroups)
	require.Equal(t, []string{"v1"}, rule.APIVersions)
	require.Equal(t, []string{"serviceaccounts/token"}, rule.Resources)
	require.Equal(t, []admissionv1.OperationType{admissionv1.Create}, rule.Operations)

	env, err := cel.NewEnv(cel.Variable("request", cel.DynType), cel.Variable("object", cel.DynType))
	require.NoError(t, err)
	compile := func(expression string) cel.Program {
		t.Helper()
		ast, issues := env.Compile(expression)
		require.NoError(t, issues.Err())
		program, err := env.Program(ast)
		require.NoError(t, err)
		return program
	}
	require.Len(t, policy.Spec.MatchConditions, 1)
	match := compile(policy.Spec.MatchConditions[0].Expression)
	validations := make([]cel.Program, 0, len(policy.Spec.Validations))
	for _, validation := range policy.Spec.Validations {
		validations = append(validations, compile(validation.Expression))
	}
	require.NotEmpty(t, validations)

	type requestInput struct {
		request map[string]any
		spec    map[string]any
	}
	newInput := func() requestInput {
		return requestInput{
			request: map[string]any{
				"namespace": "security", "name": "sbom-node-agent",
				"userInfo": map[string]any{
					"username": "system:serviceaccount:security:sbom-node-agent",
					"extra": map[string]any{
						"authentication.kubernetes.io/pod-name": []string{"agent-a"},
						"authentication.kubernetes.io/pod-uid":  []string{"uid-a"},
					},
				},
			},
			spec: map[string]any{
				"boundObjectRef":    map[string]any{"apiVersion": "v1", "kind": "Pod", "name": "agent-a", "uid": "uid-a"},
				"audiences":         []string{"sbom-operator.node-evidence/v1/sha256:" + strings.Repeat("a", 64)},
				"expirationSeconds": int64(600),
			},
		}
	}
	tests := []struct {
		name   string
		change func(requestInput)
		match  bool
		allow  bool
	}{
		{name: "own pod and key", match: true, allow: true},
		{name: "node cannot request evidence audience", match: true, change: func(i requestInput) {
			i.request["userInfo"].(map[string]any)["username"] = "system:node:worker3"
		}},
		{name: "other principal cannot request evidence audience", match: true, change: func(i requestInput) {
			i.request["userInfo"].(map[string]any)["username"] = "system:serviceaccount:other:caller"
		}},
		{name: "evidence audience among multiple audiences", match: true, change: func(i requestInput) {
			i.request["userInfo"].(map[string]any)["username"] = "system:serviceaccount:other:caller"
			i.spec["audiences"] = append([]string{"api"}, i.spec["audiences"].([]string)...)
		}},
		{name: "kubelet projected api token unaffected", match: false, change: func(i requestInput) {
			i.request["userInfo"].(map[string]any)["username"] = "system:node:worker3"
			i.spec["audiences"] = []string{"https://kubernetes.default.svc"}
		}},
		{name: "kubelet default audience unaffected", match: false, change: func(i requestInput) {
			i.request["userInfo"].(map[string]any)["username"] = "system:node:worker3"
			delete(i.spec, "audiences")
		}},
		{name: "other account unaffected", match: false, change: func(i requestInput) {
			i.request["userInfo"].(map[string]any)["username"] = "system:serviceaccount:other:caller"
			i.request["name"] = "other"
		}},
		{name: "other namespace", match: true, change: func(i requestInput) { i.request["namespace"] = "other" }},
		{name: "other account", match: true, change: func(i requestInput) { i.request["name"] = "other" }},
		{name: "other pod", match: true, change: func(i requestInput) {
			i.spec["boundObjectRef"].(map[string]any)["name"] = "agent-b"
		}},
		{name: "replaced pod", match: true, change: func(i requestInput) {
			i.spec["boundObjectRef"].(map[string]any)["uid"] = "uid-b"
		}},
		{name: "missing pod binding", match: true, change: func(i requestInput) { delete(i.spec, "boundObjectRef") }},
		{name: "missing claims", match: true, change: func(i requestInput) {
			delete(i.request["userInfo"].(map[string]any), "extra")
		}},
		{name: "multiple uid claims", match: true, change: func(i requestInput) {
			i.request["userInfo"].(map[string]any)["extra"].(map[string]any)["authentication.kubernetes.io/pod-uid"] = []string{"uid-a", "uid-b"}
		}},
		{name: "empty uid claim", match: true, change: func(i requestInput) {
			i.request["userInfo"].(map[string]any)["extra"].(map[string]any)["authentication.kubernetes.io/pod-uid"] = []string{""}
			i.spec["boundObjectRef"].(map[string]any)["uid"] = ""
		}},
		{name: "wrong audience", match: true, change: func(i requestInput) { i.spec["audiences"] = []string{"wrong"} }},
		{name: "multiple audiences", match: true, change: func(i requestInput) {
			i.spec["audiences"] = append(i.spec["audiences"].([]string), "other")
		}},
		{name: "long expiration", match: true, change: func(i requestInput) { i.spec["expirationSeconds"] = int64(601) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			input := newInput()
			if tt.change != nil {
				tt.change(input)
			}
			variables := map[string]any{"request": input.request, "object": map[string]any{"spec": input.spec}}
			result, _, err := match.Eval(variables)
			require.NoError(t, err)
			require.Equal(t, tt.match, result.Value())
			if !tt.match {
				return
			}
			allowed := true
			for _, program := range validations {
				result, _, err := program.Eval(variables)
				if err != nil || result.Value() != true {
					allowed = false
				}
			}
			require.Equal(t, tt.allow, allowed)
		})
	}
}
