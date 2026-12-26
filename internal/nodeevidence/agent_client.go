package nodeevidence

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type AgentClient struct {
	tls     func(string) (*tls.Config, error)
	address func(context.Context, string) (string, error)
}

// AgentClientFromSettings disables the agent when all settings are absent.
func AgentClientFromSettings(certFile, keyFile, caFile string, address func(context.Context, string) (string, error)) (*AgentClient, error) {
	if certFile == "" && keyFile == "" && caFile == "" && address == nil {
		return nil, nil
	}
	if certFile == "" || keyFile == "" || caFile == "" || address == nil {
		return nil, fmt.Errorf("agent client requires certificate, key, server CA and agent discovery")
	}
	cert, roots, err := loadTLSFiles(certFile, keyFile, caFile)
	if err != nil {
		return nil, fmt.Errorf("load agent TLS credentials: %w", err)
	}
	client, err := NewAgentClientWithResolver(cert, roots, address)
	if err != nil {
		return nil, err
	}
	client.tls = func(node string) (*tls.Config, error) {
		cert, roots, err := loadTLSFiles(certFile, keyFile, caFile)
		if err != nil {
			return nil, err
		}
		return agentClientTLS(cert, roots, node), nil
	}
	return client, nil
}

func NewAgentClient(cert tls.Certificate, roots *x509.CertPool, hosts map[string]string) (*AgentClient, error) {
	if len(cert.Certificate) == 0 || cert.PrivateKey == nil || roots == nil || len(hosts) == 0 {
		return nil, fmt.Errorf("agent client requires a certificate, server CA and node addresses")
	}
	allowed := make(map[string]string, len(hosts))
	for node, address := range hosts {
		if !validNodeName(node) || !validAgentAddress(address) {
			return nil, fmt.Errorf("invalid agent node mapping")
		}
		allowed[node] = address
	}
	return NewAgentClientWithResolver(cert, roots, func(_ context.Context, node string) (string, error) {
		address, ok := allowed[node]
		if !ok {
			return "", fmt.Errorf("node has no configured agent")
		}
		return address, nil
	})
}

func NewAgentClientWithResolver(cert tls.Certificate, roots *x509.CertPool, address func(context.Context, string) (string, error)) (*AgentClient, error) {
	if len(cert.Certificate) == 0 || cert.PrivateKey == nil || roots == nil || address == nil {
		return nil, fmt.Errorf("agent client requires a certificate, server CA and agent discovery")
	}
	return &AgentClient{address: address, tls: func(node string) (*tls.Config, error) {
		return agentClientTLS(cert, roots, node), nil
	}}, nil
}

func agentClientTLS(cert tls.Certificate, roots *x509.CertPool, node string) *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		RootCAs:      roots,
		Certificates: []tls.Certificate{cert},
		ServerName:   node,
	}
}

func validAgentAddress(address string) bool {
	host, port, err := net.SplitHostPort(address)
	n, portErr := strconv.Atoi(port)
	return err == nil && host != "" && !strings.ContainsAny(host, " \t\r\n@") && portErr == nil && n >= 1 && n <= 65535
}

func (c *AgentClient) Resolve(ctx context.Context, node, containerID string) (string, error) {
	if !ValidContainerID(containerID) {
		return "", fmt.Errorf("invalid container ID")
	}
	if !validNodeName(node) {
		return "", fmt.Errorf("invalid node name")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	address, err := c.address(ctx, node)
	if err != nil || !validAgentAddress(address) {
		return "", fmt.Errorf("node agent address unavailable")
	}
	body, err := json.Marshal(evidenceRequest{ContainerID: containerID})
	if err != nil {
		return "", fmt.Errorf("encode evidence request")
	}
	tlsConfig, err := c.tls(node)
	if err != nil {
		return "", fmt.Errorf("agent TLS credentials unavailable")
	}
	transport := &http.Transport{
		Proxy:           nil,
		TLSClientConfig: tlsConfig,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	endpoint := (&url.URL{Scheme: "https", Host: address, Path: "/v1/evidence"}).String()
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
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("agent evidence unavailable")
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, 257))
	if err != nil || len(data) > 256 {
		return "", fmt.Errorf("invalid agent evidence response")
	}
	var result evidenceResponse
	if err := json.Unmarshal(data, &result); err != nil || !ValidConfigDigest(result.ConfigDigest) {
		return "", fmt.Errorf("invalid agent evidence response")
	}
	return result.ConfigDigest, nil
}
