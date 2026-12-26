package oci

import (
	"context"
	"fmt"
	"io"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ckotzbauer/libk8soci/pkg/kubernetes"
	liboci "github.com/ckotzbauer/libk8soci/pkg/oci"
	attestation "github.com/ckotzbauer/sbom-operator/internal/oci"
	"github.com/ckotzbauer/sbom-operator/internal/target"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPlatformTagsAreDistinct(t *testing.T) {
	ref, err := name.NewTag("registry.example/sboms:sha256-abcdef.sbom")
	require.NoError(t, err)
	amd, err := platformTag(ref, "linux/amd64")
	require.NoError(t, err)
	arm, err := platformTag(ref, "linux/arm64")
	require.NoError(t, err)
	assert.NotEqual(t, amd.Name(), arm.Name())
	assert.NotEqual(t, ref.Name(), amd.Name())
	_, err = platformTag(ref, "../amd64")
	assert.Error(t, err)
}

func TestPlatformUploadsRemainDistinctInRegistry(t *testing.T) {
	server := httptest.NewServer(registry.New())
	defer server.Close()
	destination := strings.TrimPrefix(server.URL, "http://") + "/sboms"
	g := NewOciTarget(destination, "test", "test", "json")
	imageID := "example.com/app@sha256:" + strings.Repeat("a", 64)
	ref, err := name.ParseReference(imageID)
	require.NoError(t, err)
	base, err := attestation.CreateTag(ref, destination)
	require.NoError(t, err)

	for _, platform := range []string{"linux/amd64", "linux/arm64"} {
		err = g.ProcessSbom(context.Background(), &target.TargetContext{
			Image: &liboci.RegistryImage{ImageID: imageID}, Platform: platform,
			Attestation: &attestation.AttestationSbom{Sbom: platform},
		})
		require.NoError(t, err)
	}
	for _, platform := range []string{"linux/amd64", "linux/arm64"} {
		tag, err := platformTag(base, platform)
		require.NoError(t, err)
		stored, err := remote.Image(tag)
		require.NoError(t, err)
		layers, err := stored.Layers()
		require.NoError(t, err)
		require.Len(t, layers, 1)
		reader, err := layers[0].Uncompressed()
		require.NoError(t, err)
		body, err := io.ReadAll(reader)
		require.NoError(t, err)
		require.NoError(t, reader.Close())
		assert.Equal(t, platform, string(body))
	}
}

func TestOci(t *testing.T) {
	fmt.Printf("Image: %s", os.Getenv("TEST_DIGEST"))
	fmt.Printf("Date: %s", os.Getenv("DATE"))
	oci := NewOciTarget(fmt.Sprintf("ttl.sh/sbom-operator-oci-test-%s", os.Getenv("DATE")), "", "", "json")
	sbom, err := os.ReadFile("./fixtures/sbom.json")
	assert.NoError(t, err)

	img := liboci.RegistryImage{ImageID: os.Getenv("TEST_DIGEST")}
	err = oci.ProcessSbom(context.Background(), target.NewContext(&img, &kubernetes.PodInfo{}, &attestation.AttestationSbom{Sbom: string(sbom)}, time.Now(), time.Now(), nil))
	assert.NoError(t, err)
}
