package nodeevidence

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"time"
)

const (
	requestCommand = "sbom-node-evidence-v1"
	maxInfoBytes   = 16 << 20
	metadataKey    = "io.cri-containerd.container.metadata"
)

func validHex(value string, length int) bool {
	if len(value) != length {
		return false
	}
	for _, c := range value {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func ValidContainerID(id string) bool {
	return validHex(id, 64)
}

func ValidConfigDigest(digest string) bool {
	return strings.HasPrefix(digest, "sha256:") && validHex(strings.TrimPrefix(digest, "sha256:"), 64)
}

func ParseRequest(request string) (string, error) {
	if len(request) != 65 || !strings.HasSuffix(request, "\n") {
		return "", fmt.Errorf("invalid evidence request")
	}
	id := strings.TrimSuffix(request, "\n")
	if !ValidContainerID(id) {
		return "", fmt.Errorf("invalid container ID")
	}
	return id, nil
}

type boundedBuffer struct {
	bytes.Buffer
	limit int
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	if len(p) > b.limit-b.Len() {
		return 0, fmt.Errorf("output exceeds limit")
	}
	return b.Buffer.Write(p)
}

func extractDigest(input []byte) (string, error) {
	var info struct {
		Extensions map[string]struct {
			Value []byte `json:"value"`
		} `json:"Extensions"`
	}
	if err := json.Unmarshal(input, &info); err != nil {
		return "", fmt.Errorf("invalid container metadata")
	}
	extension, ok := info.Extensions[metadataKey]
	if !ok {
		return "", fmt.Errorf("CRI metadata is missing")
	}
	return extractConfigDigest(extension.Value)
}

func extractConfigDigest(metadata []byte) (string, error) {
	var data struct {
		Metadata struct {
			ImageRef string `json:"ImageRef"`
		} `json:"Metadata"`
	}
	if err := json.Unmarshal(metadata, &data); err != nil {
		return "", fmt.Errorf("invalid CRI metadata")
	}
	if !ValidConfigDigest(data.Metadata.ImageRef) {
		return "", fmt.Errorf("CRI image config digest is missing or invalid")
	}
	return data.Metadata.ImageRef, nil
}

// InspectLocal reads metadata only; command output and errors are never forwarded.
func InspectLocal(ctx context.Context, id string) (string, error) {
	if !ValidContainerID(id) {
		return "", fmt.Errorf("invalid container ID")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/local/bin/k3s", "ctr", "--namespace", "k8s.io", "containers", "info", id)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C"}
	out := &boundedBuffer{limit: maxInfoBytes}
	cmd.Stdout = out
	cmd.Stderr = io.Discard
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("unable to read container metadata")
	}
	return extractDigest(out.Bytes())
}
