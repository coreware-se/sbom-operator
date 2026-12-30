package nodeevidence

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func TestFromSettingsOptionalSSH(t *testing.T) {
	for _, entries := range [][]string{nil, {}, {""}, {"  "}} {
		client, err := FromSettings("", "", "", entries)
		require.NoError(t, err)
		require.Nil(t, client)
	}
	for _, entries := range [][]string{{"invalid"}, {"", "node=localhost:22"}} {
		_, err := FromSettings("", "", "", entries)
		require.ErrorContains(t, err, "invalid node evidence host mapping")
	}
	_, err := FromSettings("reader", "", "", []string{""})
	require.Error(t, err)
}

func TestClientRequiresKnownHostAndAcceptsOnlyDigest(t *testing.T) {
	_, serverKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	hostSigner, err := ssh.NewSignerFromKey(serverKey)
	require.NoError(t, err)
	_, clientKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	clientSigner, err := ssh.NewSignerFromKey(clientKey)
	require.NoError(t, err)
	privateKey, err := ssh.MarshalPrivateKey(clientKey, "")
	require.NoError(t, err)
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "client-key")
	require.NoError(t, os.WriteFile(keyFile, pem.EncodeToMemory(privateKey), 0600))
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	hostFile := filepath.Join(dir, "known_hosts")
	require.NoError(t, os.WriteFile(hostFile, []byte(knownhosts.Line([]string{listener.Addr().String()}, hostSigner.PublicKey())+"\n"), 0600))
	digest := "sha256:" + strings.Repeat("a", 64)
	serverConfig := &ssh.ServerConfig{PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		if string(key.Marshal()) != string(clientSigner.PublicKey().Marshal()) {
			return nil, errors.New("unauthorized")
		}
		return nil, nil
	}}
	serverConfig.AddHostKey(hostSigner)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				server, channels, requests, err := ssh.NewServerConn(conn, serverConfig)
				if err != nil {
					return
				}
				defer server.Close()
				go ssh.DiscardRequests(requests)
				for incoming := range channels {
					if incoming.ChannelType() != "session" {
						_ = incoming.Reject(ssh.UnknownChannelType, "session required")
						continue
					}
					channel, requests, err := incoming.Accept()
					if err != nil {
						continue
					}
					go func() {
						defer channel.Close()
						for request := range requests {
							var payload struct{ Command string }
							err := ssh.Unmarshal(request.Payload, &payload)
							if request.Type != "exec" || err != nil || payload.Command != requestCommand {
								_ = request.Reply(false, nil)
								continue
							}
							_ = request.Reply(true, nil)
							input, readErr := io.ReadAll(io.LimitReader(channel, 66))
							containerID, parseErr := ParseRequest(string(input))
							if readErr != nil || parseErr != nil {
								return
							}
							response := digest + "\n"
							if strings.HasPrefix(containerID, "c") {
								response = digest + "\nprivate-fixture\n"
							} else if strings.HasPrefix(containerID, "d") {
								response = strings.Repeat("x", 256)
							}
							_, _ = channel.Write([]byte(response))
							_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
							return
						}
					}()
				}
			}()
		}
	}()
	client, err := NewClient("reader", keyFile, hostFile, map[string]string{"node": listener.Addr().String()})
	require.NoError(t, err)
	got, err := client.Resolve(context.Background(), "node", strings.Repeat("b", 64))
	require.NoError(t, err)
	require.Equal(t, digest, got)
	_, err = client.Resolve(context.Background(), "node", strings.Repeat("c", 64))
	require.ErrorContains(t, err, "invalid")
	require.NotContains(t, err.Error(), "private-fixture")
	_, err = client.Resolve(context.Background(), "node", strings.Repeat("d", 64))
	require.Error(t, err)
	_, err = client.Resolve(context.Background(), "unconfigured-node", strings.Repeat("b", 64))
	require.Error(t, err)
	_, err = client.Resolve(context.Background(), "node", strings.Repeat("b", 64)+";id")
	require.Error(t, err)
	require.NoError(t, os.WriteFile(hostFile, []byte(""), 0600))
	client, err = NewClient("reader", keyFile, hostFile, map[string]string{"node": listener.Addr().String()})
	require.NoError(t, err)
	_, err = client.Resolve(context.Background(), "node", strings.Repeat("b", 64))
	require.ErrorContains(t, err, "authenticate node evidence connection")
}
