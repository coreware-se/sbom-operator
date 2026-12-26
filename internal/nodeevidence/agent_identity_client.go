package nodeevidence

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/util/validation"
)

// AgentEndpoint holds discovery information and a verifier for that exact pod.
type AgentEndpoint struct {
	Address    string
	ServerName string
	Verify     func(context.Context, string, string) error
}

type PodAgentClient struct {
	certFile string
	keyFile  string
	caFile   string
	discover func(context.Context, string) (AgentEndpoint, error)
}

func NewPodAgentClient(certFile, keyFile, caFile string, discover func(context.Context, string) (AgentEndpoint, error)) (*PodAgentClient, error) {
	if certFile == "" || keyFile == "" || caFile == "" || discover == nil {
		return nil, fmt.Errorf("pod agent client requires TLS credentials and discovery")
	}
	if _, _, err := loadTLSFiles(certFile, keyFile, caFile); err != nil {
		return nil, fmt.Errorf("agent TLS credentials unavailable")
	}
	return &PodAgentClient{certFile: certFile, keyFile: keyFile, caFile: caFile, discover: discover}, nil
}

func (c *PodAgentClient) Resolve(ctx context.Context, node, containerID string) (string, error) {
	if !validNodeName(node) || !ValidContainerID(containerID) {
		return "", fmt.Errorf("invalid agent evidence request")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	agent, err := c.discover(ctx, node)
	if err != nil || !validAgentAddress(agent.Address) ||
		len(validation.IsDNS1123Subdomain(agent.ServerName)) != 0 || agent.Verify == nil {
		return "", fmt.Errorf("agent identity unavailable")
	}
	cert, roots, err := loadTLSFiles(c.certFile, c.keyFile, c.caFile)
	if err != nil {
		return "", fmt.Errorf("agent TLS credentials unavailable")
	}
	transport := &http.Transport{Proxy: nil, TLSClientConfig: agentClientTLS(cert, roots, agent.ServerName)}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	body, err := json.Marshal(evidenceRequest{ContainerID: containerID})
	if err != nil {
		return "", fmt.Errorf("encode evidence request")
	}
	endpoint := (&url.URL{Scheme: "https", Host: agent.Address, Path: "/v1/evidence"}).String()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return "", fmt.Errorf("create evidence request")
	}
	req.Header.Set("Content-Type", "application/json")
	response, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("agent evidence request failed")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || response.TLS == nil ||
		len(response.TLS.VerifiedChains) == 0 || len(response.TLS.PeerCertificates) == 0 {
		return "", fmt.Errorf("agent evidence unavailable")
	}
	peer := response.TLS.PeerCertificates[0]
	exactName := false
	for _, name := range peer.DNSNames {
		if strings.EqualFold(name, agent.ServerName) {
			exactName = true
			break
		}
	}
	if !exactName {
		return "", fmt.Errorf("agent certificate identity rejected")
	}
	audience, err := agentAudience(peer)
	if err != nil {
		return "", fmt.Errorf("agent certificate identity rejected")
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, 20001))
	if err != nil || len(data) > 20000 {
		return "", fmt.Errorf("invalid agent evidence response")
	}
	var result evidenceResponse
	if err := json.Unmarshal(data, &result); err != nil || !ValidConfigDigest(result.ConfigDigest) ||
		result.IdentityToken == "" || len(result.IdentityToken) > 16384 {
		return "", fmt.Errorf("invalid agent evidence response")
	}
	if err := agent.Verify(ctx, audience, result.IdentityToken); err != nil {
		return "", fmt.Errorf("agent identity verification failed")
	}
	return result.ConfigDigest, nil
}
