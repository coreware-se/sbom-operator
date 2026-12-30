package nodeevidence

import (
	"context"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"time"

	containers "github.com/containerd/containerd/api/services/containers/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// ContainerdReader reads the CRI image configuration from the local Unix socket.
// Access to this socket is privileged even though this reader only performs Get.
type ContainerdReader struct {
	conn   *grpc.ClientConn
	client containers.ContainersClient
}

func validateContainerdSocketPath(socket string) error {
	if !filepath.IsAbs(socket) || filepath.Clean(socket) != socket {
		return fmt.Errorf("containerd socket must be an absolute clean path")
	}
	return nil
}

// CheckContainerdSocket checks whether the process can connect to the local socket.
func CheckContainerdSocket(ctx context.Context, socket string) error {
	if err := validateContainerdSocketPath(socket); err != nil {
		return err
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", socket)
	if err != nil {
		return fmt.Errorf("containerd socket unavailable: %w", err)
	}
	return conn.Close()
}

func NewContainerdReader(socket string) (*ContainerdReader, error) {
	if err := validateContainerdSocketPath(socket); err != nil {
		return nil, err
	}
	conn, err := grpc.NewClient("passthrough:///containerd",
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		}),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(maxInfoBytes)),
	)
	if err != nil {
		return nil, fmt.Errorf("configure containerd connection: %w", err)
	}
	return &ContainerdReader{conn: conn, client: containers.NewContainersClient(conn)}, nil
}

func (r *ContainerdReader) Close() error {
	return r.conn.Close()
}

func (r *ContainerdReader) Resolve(ctx context.Context, id string) (string, error) {
	if !ValidContainerID(id) {
		return "", fmt.Errorf("invalid container ID")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	ctx = metadata.AppendToOutgoingContext(ctx, "containerd-namespace", "k8s.io")
	response, err := r.client.Get(ctx, &containers.GetContainerRequest{ID: id})
	if err != nil {
		return "", fmt.Errorf("unable to read container metadata")
	}
	if response.GetContainer() == nil {
		return "", fmt.Errorf("container metadata is missing")
	}
	extension := response.GetContainer().GetExtensions()[metadataKey]
	if extension == nil || len(extension.Value) > maxInfoBytes {
		return "", fmt.Errorf("CRI metadata is missing or too large")
	}
	return extractConfigDigest(extension.Value)
}

// Check verifies the containerd Containers service is reachable without exposing backend errors.
func (r *ContainerdReader) Check(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	ctx = metadata.AppendToOutgoingContext(ctx, "containerd-namespace", "k8s.io")
	response, err := r.client.Get(ctx, &containers.GetContainerRequest{ID: strings.Repeat("0", 64)})
	if status.Code(err) == codes.NotFound {
		return nil
	}
	if err != nil || response == nil {
		return fmt.Errorf("containerd service unavailable")
	}
	return nil
}
