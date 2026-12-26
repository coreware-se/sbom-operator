package nodeevidence

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"

	containers "github.com/containerd/containerd/api/services/containers/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/types/known/anypb"
)

type containerdFixture struct {
	containers.UnimplementedContainersServer
}

func (containerdFixture) Get(ctx context.Context, req *containers.GetContainerRequest) (*containers.GetContainerResponse, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	if len(md.Get("containerd-namespace")) != 1 || md.Get("containerd-namespace")[0] != "k8s.io" {
		return nil, status.Error(codes.InvalidArgument, "wrong namespace")
	}
	if strings.HasPrefix(req.ID, "b") {
		return nil, status.Error(codes.Internal, "private-fixture")
	}
	if strings.HasPrefix(req.ID, "c") {
		return &containers.GetContainerResponse{Container: &containers.Container{}}, nil
	}
	digest := "sha256:" + strings.Repeat("a", 64)
	return &containers.GetContainerResponse{Container: &containers.Container{
		Extensions: map[string]*anypb.Any{metadataKey: {Value: []byte(`{"Metadata":{"ImageRef":"` + digest + `","Config":{"secret":"private-fixture"}}}`)}},
	}}, nil
}

func fixtureContainerdReader(t *testing.T) *ContainerdReader {
	t.Helper()
	listener := bufconn.Listen(1 << 20)
	server := grpc.NewServer()
	containers.RegisterContainersServer(server, containerdFixture{})
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { server.Stop(); _ = listener.Close() })
	conn, err := grpc.NewClient("passthrough:///test",
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return listener.Dial() }),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(maxInfoBytes)),
	)
	require.NoError(t, err)
	reader := &ContainerdReader{conn: conn, client: containers.NewContainersClient(conn)}
	t.Cleanup(func() { require.NoError(t, reader.Close()) })
	return reader
}

func TestContainerdReader(t *testing.T) {
	reader := fixtureContainerdReader(t)
	digest, err := reader.Resolve(context.Background(), strings.Repeat("a", 64))
	require.NoError(t, err)
	require.Equal(t, "sha256:"+strings.Repeat("a", 64), digest)
	_, err = reader.Resolve(context.Background(), strings.Repeat("b", 64))
	require.Error(t, err)
	require.NotContains(t, err.Error(), "private-fixture")
	_, err = reader.Resolve(context.Background(), strings.Repeat("c", 64))
	require.Error(t, err)
	_, err = reader.Resolve(context.Background(), "../not-a-container")
	require.Error(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = reader.Resolve(ctx, strings.Repeat("a", 64))
	require.True(t, errors.Is(ctx.Err(), context.Canceled))
	require.Error(t, err)
}

func TestContainerdSocketMustBeAbsolute(t *testing.T) {
	for _, path := range []string{"", "socket", "/tmp/../socket"} {
		_, err := NewContainerdReader(path)
		require.Error(t, err)
	}
}
