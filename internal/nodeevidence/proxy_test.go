package nodeevidence

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	containers "github.com/containerd/containerd/api/services/containers/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

func shortSocketPath(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "evidence-")
	require.NoError(t, err)
	require.NoError(t, os.Chown(dir, -1, os.Getgid()))
	t.Cleanup(func() { require.NoError(t, os.RemoveAll(dir)) })
	return filepath.Join(dir, "e.sock")
}

func TestProxyReaderUsesRestrictedUnixSocket(t *testing.T) {
	socket := shortSocketPath(t)
	server := ProxyHTTPServer(agentReader{}, func(context.Context) error { return nil })
	listener, err := net.Listen("unix", socket)
	require.NoError(t, err)
	require.NoError(t, os.Chmod(socket, 0660))
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() {
		require.NoError(t, server.Close())
		_ = os.Remove(socket)
	})

	info, err := os.Stat(socket)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0660), info.Mode().Perm())
	reader, err := NewProxyReader(socket)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, reader.Close()) })
	require.NoError(t, reader.Check(context.Background()))
	digest, err := reader.Resolve(context.Background(), strings.Repeat("a", 64))
	require.NoError(t, err)
	require.Equal(t, "sha256:"+strings.Repeat("a", 64), digest)
	_, err = reader.Resolve(context.Background(), "../invalid")
	require.ErrorContains(t, err, "invalid container ID")
}

func TestContainerdProxyEndToEnd(t *testing.T) {
	dir := filepath.Dir(shortSocketPath(t))
	containerdSocket := filepath.Join(dir, "containerd.sock")
	containerdListener, err := net.Listen("unix", containerdSocket)
	require.NoError(t, err)
	containerdServer := grpc.NewServer()
	containers.RegisterContainersServer(containerdServer, containerdFixture{})
	go func() { _ = containerdServer.Serve(containerdListener) }()
	t.Cleanup(func() {
		containerdServer.Stop()
		_ = containerdListener.Close()
	})
	backend, err := NewContainerdReader(containerdSocket)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, backend.Close()) })

	evidenceSocket := filepath.Join(dir, "agent.sock")
	server := ProxyHTTPServer(backend, backend.Check)
	done := make(chan error, 1)
	go func() { done <- ListenProxySocket(server, evidenceSocket, uint32(os.Getgid())) }()
	t.Cleanup(func() {
		require.NoError(t, server.Close())
		require.NoError(t, <-done)
	})
	reader, err := NewProxyReader(evidenceSocket)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, reader.Close()) })

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	for {
		err = reader.Check(ctx)
		if err == nil || ctx.Err() != nil {
			break
		}
		time.Sleep(time.Millisecond)
	}
	require.NoError(t, err)
	digest, err := reader.Resolve(context.Background(), strings.Repeat("a", 64))
	require.NoError(t, err)
	require.Equal(t, "sha256:"+strings.Repeat("a", 64), digest)
	_, err = reader.Resolve(context.Background(), strings.Repeat("b", 64))
	require.Error(t, err)
	require.NotContains(t, err.Error(), "private-fixture")
}

func TestProxyReaderRejectsIdentityTokensAndOversizedResponses(t *testing.T) {
	for name, response := range map[string]string{
		"identity token": fmt.Sprintf(`{"configDigest":"sha256:%s","identityToken":"must-not-pass"}`, strings.Repeat("a", 64)),
		"invalid digest": `{"configDigest":"not-a-digest"}`,
		"oversized":      `{"configDigest":"sha256:` + strings.Repeat("a", 64) + `","padding":"` + strings.Repeat("x", 300) + `"}`,
	} {
		t.Run(name, func(t *testing.T) {
			socket := shortSocketPath(t)
			listener, err := net.Listen("unix", socket)
			require.NoError(t, err)
			server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = fmt.Fprint(w, response)
			})}
			go func() { _ = server.Serve(listener) }()
			t.Cleanup(func() { require.NoError(t, server.Close()) })
			reader, err := NewProxyReader(socket)
			require.NoError(t, err)
			defer func() { require.NoError(t, reader.Close()) }()
			_, err = reader.Resolve(context.Background(), strings.Repeat("a", 64))
			require.Error(t, err)
			require.NotContains(t, err.Error(), "must-not-pass")
		})
	}
}

func TestListenProxySocketOnlyRemovesStaleSockets(t *testing.T) {
	path := shortSocketPath(t)
	dir := filepath.Dir(path)
	listener, err := net.Listen("unix", path)
	require.NoError(t, err)
	require.NoError(t, listener.Close())

	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})}
	done := make(chan error, 1)
	go func() { done <- ListenProxySocket(server, path, uint32(os.Getgid())) }()
	reader, err := NewProxyReader(path)
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	for {
		err = reader.Check(ctx)
		if err == nil || ctx.Err() != nil {
			break
		}
		select {
		case serverErr := <-done:
			require.NoError(t, serverErr)
		default:
		}
		time.Sleep(time.Millisecond)
	}
	require.NoError(t, err)
	require.NoError(t, reader.Close())
	require.NoError(t, server.Close())
	require.NoError(t, <-done)
	_, err = os.Lstat(path)
	require.ErrorIs(t, err, os.ErrNotExist)

	regular := filepath.Join(dir, "not-a-socket")
	require.NoError(t, os.WriteFile(regular, []byte("keep"), 0600))
	require.ErrorContains(t, ListenProxySocket(server, regular, uint32(os.Getgid())), "not a socket")
	data, err := os.ReadFile(regular)
	require.NoError(t, err)
	require.Equal(t, "keep", string(data))
}

func TestListenProxySocketCanUseAgentSupplementaryGroup(t *testing.T) {
	const agentGroup = 65532
	inGroup := uint32(os.Getgid()) == agentGroup
	groups, err := os.Getgroups()
	require.NoError(t, err)
	for _, group := range groups {
		inGroup = inGroup || uint32(group) == agentGroup
	}
	if !inGroup {
		t.Skip("requires the proxy's supplementary agent group")
	}

	path := shortSocketPath(t)
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})}
	done := make(chan error, 1)
	go func() { done <- ListenProxySocket(server, path, agentGroup) }()
	reader, err := NewProxyReader(path)
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	for {
		err = reader.Check(ctx)
		if err == nil || ctx.Err() != nil {
			break
		}
		select {
		case serverErr := <-done:
			require.NoError(t, serverErr)
		default:
		}
		time.Sleep(time.Millisecond)
	}
	require.NoError(t, err)
	info, err := os.Stat(path)
	require.NoError(t, err)
	stat, ok := info.Sys().(*syscall.Stat_t)
	require.True(t, ok)
	require.Equal(t, uint32(agentGroup), stat.Gid)
	require.NoError(t, reader.Close())
	require.NoError(t, server.Close())
	require.NoError(t, <-done)
}
