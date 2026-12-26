package nodeevidence

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"os"

	"github.com/go-logr/logr"
	authv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	coreclient "k8s.io/client-go/kubernetes/typed/core/v1"
	"k8s.io/klog/v2"
)

const agentAudiencePrefix = "sbom-operator.node-evidence/v1/sha256:"

// PrivateTokenContext prevents client-go from logging token request or response bodies.
func PrivateTokenContext(ctx context.Context) (context.Context, error) {
	private := klog.NewContext(ctx, logr.Discard())
	if klog.FromContext(private).GetSink() != nil {
		return nil, fmt.Errorf("private Kubernetes request logging unavailable")
	}
	return private, nil
}

func agentAudience(cert *x509.Certificate) (string, error) {
	if cert == nil || len(cert.RawSubjectPublicKeyInfo) == 0 {
		return "", fmt.Errorf("agent certificate unavailable")
	}
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return agentAudiencePrefix + hex.EncodeToString(sum[:]), nil
}

func certificateAudience(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("agent certificate unavailable")
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, 1024*1024+1))
	if err != nil || len(data) > 1024*1024 {
		return "", fmt.Errorf("agent certificate unavailable")
	}
	for len(data) > 0 {
		block, rest := pem.Decode(data)
		if block == nil {
			break
		}
		data = rest
		if block.Type == "CERTIFICATE" {
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				break
			}
			return agentAudience(cert)
		}
	}
	return "", fmt.Errorf("agent certificate unavailable")
}

// AgentTokenSource obtains a pod-bound token scoped to the current server key.
// Admission must restrict TokenRequests to the requesting pod before use.
func AgentTokenSource(accounts coreclient.ServiceAccountInterface, account, pod string, podUID types.UID, certFile string) (func(context.Context) (string, error), error) {
	if accounts == nil || account == "" || pod == "" || podUID == "" || certFile == "" {
		return nil, fmt.Errorf("agent token source requires service account, pod identity and certificate")
	}
	return func(ctx context.Context) (string, error) {
		ctx, err := PrivateTokenContext(ctx)
		if err != nil {
			return "", err
		}
		audience, err := certificateAudience(certFile)
		if err != nil {
			return "", err
		}
		expiration := int64(600)
		result, err := accounts.CreateToken(ctx, account, &authv1.TokenRequest{
			Spec: authv1.TokenRequestSpec{
				Audiences:         []string{audience},
				ExpirationSeconds: &expiration,
				BoundObjectRef:    &authv1.BoundObjectReference{APIVersion: "v1", Kind: "Pod", Name: pod, UID: podUID},
			},
		}, metav1.CreateOptions{})
		if err != nil || result == nil || result.Status.Token == "" || len(result.Status.Token) > 16384 {
			return "", fmt.Errorf("agent identity token unavailable")
		}
		return result.Status.Token, nil
	}, nil
}
