package nodeevidence

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

type Client struct {
	hosts  map[string]string
	config *ssh.ClientConfig
}

// FromSettings returns nil when node evidence is not configured.
func FromSettings(user, privateKeyFile, knownHostsFile string, entries []string) (*Client, error) {
	if user == "" && privateKeyFile == "" && knownHostsFile == "" &&
		(len(entries) == 0 || (len(entries) == 1 && strings.TrimSpace(entries[0]) == "")) {
		return nil, nil
	}
	hosts := make(map[string]string, len(entries))
	for _, entry := range entries {
		node, address, ok := strings.Cut(entry, "=")
		if !ok || node == "" || address == "" || strings.Contains(address, "=") {
			return nil, fmt.Errorf("invalid node evidence host mapping")
		}
		if _, exists := hosts[node]; exists {
			return nil, fmt.Errorf("duplicate node evidence host mapping")
		}
		hosts[node] = address
	}
	return NewClient(user, privateKeyFile, knownHostsFile, hosts)
}

func NewClient(user, privateKeyFile, knownHostsFile string, hosts map[string]string) (*Client, error) {
	if user == "" || strings.ContainsAny(user, " \t\r\n@") || privateKeyFile == "" || knownHostsFile == "" || len(hosts) == 0 {
		return nil, fmt.Errorf("node evidence requires an SSH user, private key file, known-hosts file and node host mappings")
	}
	allowed := make(map[string]string, len(hosts))
	for node, address := range hosts {
		host, port, err := net.SplitHostPort(address)
		portNumber, portErr := strconv.Atoi(port)
		if err != nil || node == "" || host == "" || portErr != nil || portNumber < 1 || portNumber > 65535 || strings.ContainsAny(host, " \t\r\n@") {
			return nil, fmt.Errorf("invalid node evidence host mapping")
		}
		allowed[node] = address
	}
	key, err := os.ReadFile(privateKeyFile)
	if err != nil {
		return nil, fmt.Errorf("read node evidence SSH key: %w", err)
	}
	signer, err := ssh.ParsePrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("parse node evidence SSH key: %w", err)
	}
	hostKey, err := knownhosts.New(knownHostsFile)
	if err != nil {
		return nil, fmt.Errorf("read node evidence known hosts: %w", err)
	}
	return &Client{
		hosts: allowed,
		config: &ssh.ClientConfig{
			User: user, Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}, HostKeyCallback: hostKey,
		},
	}, nil
}

// Resolve connects only to explicitly configured nodes and returns a validated digest.
func (c *Client) Resolve(ctx context.Context, node, containerID string) (string, error) {
	if !ValidContainerID(containerID) {
		return "", fmt.Errorf("invalid container ID")
	}
	address, ok := c.hosts[node]
	if !ok {
		return "", fmt.Errorf("node is not configured for evidence")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", address)
	if err != nil {
		return "", fmt.Errorf("connect to node evidence service: %w", err)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return "", fmt.Errorf("set node evidence timeout: %w", err)
		}
	}
	transport, channels, requests, err := ssh.NewClientConn(conn, address, c.config)
	if err != nil {
		return "", fmt.Errorf("authenticate node evidence connection: %w", err)
	}
	client := ssh.NewClient(transport, channels, requests)
	defer client.Close()
	session, err := client.NewSession()
	if err != nil {
		return "", fmt.Errorf("start node evidence session: %w", err)
	}
	defer session.Close()
	output := &boundedBuffer{limit: 128}
	session.Stdin = strings.NewReader(containerID + "\n")
	session.Stdout = output
	session.Stderr = io.Discard
	if err := session.Run(requestCommand); err != nil {
		return "", fmt.Errorf("node evidence request failed")
	}
	digest := strings.TrimSpace(output.String())
	if !ValidConfigDigest(digest) {
		return "", fmt.Errorf("node evidence response is invalid")
	}
	return digest, nil
}
