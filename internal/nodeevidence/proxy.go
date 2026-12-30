package nodeevidence

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// ProxyReader requests filtered evidence over a local Unix socket.
type ProxyReader struct {
	client    *http.Client
	transport *http.Transport
}

func NewProxyReader(socket string) (*ProxyReader, error) {
	if err := validateProxySocketPath(socket); err != nil {
		return nil, err
	}
	transport := &http.Transport{
		Proxy:             nil,
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		},
	}
	return &ProxyReader{
		transport: transport,
		client: &http.Client{
			Transport: transport,
			Timeout:   12 * time.Second,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

func validateProxySocketPath(socket string) error {
	if !filepath.IsAbs(socket) || filepath.Clean(socket) != socket {
		return fmt.Errorf("proxy socket must be an absolute clean path")
	}
	return nil
}

// ListenProxySocket starts an HTTP server on a private pod-local Unix socket.
func ListenProxySocket(server *http.Server, socket string, expectedGroup uint32) error {
	if err := validateProxySocketPath(socket); err != nil {
		return err
	}
	if info, err := os.Lstat(socket); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return fmt.Errorf("proxy socket path exists and is not a socket")
		}
		if err := os.Remove(socket); err != nil {
			return fmt.Errorf("remove stale proxy socket: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect proxy socket path: %w", err)
	}
	listener, err := net.Listen("unix", socket)
	if err != nil {
		return fmt.Errorf("listen on proxy socket: %w", err)
	}
	if err := os.Chown(socket, -1, int(expectedGroup)); err != nil {
		_ = listener.Close()
		_ = os.Remove(socket)
		return fmt.Errorf("set proxy socket group for agent: %w", err)
	}
	if err := os.Chmod(socket, 0660); err != nil {
		_ = listener.Close()
		_ = os.Remove(socket)
		return fmt.Errorf("set proxy socket permissions: %w", err)
	}
	info, err := os.Stat(socket)
	if err != nil {
		_ = listener.Close()
		_ = os.Remove(socket)
		return fmt.Errorf("inspect proxy socket permissions: %w", err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Gid != expectedGroup || info.Mode().Perm() != 0660 {
		_ = listener.Close()
		_ = os.Remove(socket)
		if !ok {
			return fmt.Errorf("proxy socket ownership metadata is unavailable")
		}
		return fmt.Errorf("proxy socket group or permissions do not match the agent (group=%d expected=%d mode=%#o)", stat.Gid, expectedGroup, info.Mode().Perm())
	}
	defer func() { _ = os.Remove(socket) }()
	err = server.Serve(listener)
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}

func (r *ProxyReader) Close() error {
	r.transport.CloseIdleConnections()
	return nil
}

func (r *ProxyReader) Check(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://unix/healthz", nil)
	if err != nil {
		return fmt.Errorf("create proxy health request: %w", err)
	}
	response, err := r.client.Do(req)
	if err != nil {
		return fmt.Errorf("evidence proxy unavailable")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		return fmt.Errorf("evidence proxy is not ready")
	}
	return nil
}

func (r *ProxyReader) Resolve(ctx context.Context, id string) (string, error) {
	if !ValidContainerID(id) {
		return "", fmt.Errorf("invalid container ID")
	}
	body, err := json.Marshal(evidenceRequest{ContainerID: id})
	if err != nil {
		return "", fmt.Errorf("encode evidence request")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://unix/v1/evidence", bytes.NewReader(body))
	if err != nil {
		return "", fmt.Errorf("create evidence request")
	}
	req.Header.Set("Content-Type", "application/json")
	response, err := r.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("evidence proxy request failed")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("evidence proxy unavailable")
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, 257))
	if err != nil || len(data) > 256 {
		return "", fmt.Errorf("invalid evidence proxy response")
	}
	var result evidenceResponse
	if err := json.Unmarshal(data, &result); err != nil || !ValidConfigDigest(result.ConfigDigest) || result.IdentityToken != "" {
		return "", fmt.Errorf("invalid evidence proxy response")
	}
	return result.ConfigDigest, nil
}

// ProxyHTTPServer exposes filtered evidence and a backend connectivity check.
func ProxyHTTPServer(reader localReader, health func(context.Context) error) *http.Server {
	mux := http.NewServeMux()
	mux.Handle("POST /v1/evidence", AgentHandler(reader))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if err := health(ctx); err != nil {
			http.Error(w, "backend unavailable", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	return &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 3 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       15 * time.Second,
		MaxHeaderBytes:    4096,
	}
}
