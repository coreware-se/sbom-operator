package syft

import (
	"os"
	"testing"

	"github.com/anchore/stereoscope/pkg/image"
	liboci "github.com/ckotzbauer/libk8soci/pkg/oci"
	"github.com/ckotzbauer/sbom-operator/internal"
	"github.com/stretchr/testify/require"
)

func TestObservedBusyBoxRegistryIndex(t *testing.T) {
	if os.Getenv("SBOM_TEST_BUSYBOX_REGISTRY") != "1" {
		t.Skip("set SBOM_TEST_BUSYBOX_REGISTRY=1 to scan the public BusyBox index")
	}
	t.Setenv("DOCKER_CONFIG", t.TempDir())
	previous := internal.OperatorConfig
	internal.OperatorConfig = &internal.Config{}
	t.Cleanup(func() { internal.OperatorConfig = previous })
	const index = "docker.io/library/busybox@sha256:850f8d5ddea5167d5818f023fbbf809d9dcffc9d3c844e597e26b27b401ab7d5"
	scanner := New("json", nil, "test", nil, false)
	for _, tt := range []struct {
		architecture string
		config       string
		manifest     string
	}{
		{"amd64", "sha256:62fb3ecf4ae7be92598fb8f9baabdfe99be22799b3785ae9eb8e84969982ecc8", "sha256:60b3536cdae28c42a469bc8291dbedbf721fee7507b4ddb0f6e1b8a79e88e339"},
		{"arm64", "sha256:315a862e3ba995fcbdff20a97145c0f60c9db1a0cc904c418ca2c0141ddd1822", "sha256:5516c7597abcdb5e2e266dc8a8a7347621cd98a74be46e9006b9f3626f8cf83b"},
	} {
		t.Run(tt.architecture, func(t *testing.T) {
			platform, err := image.NewPlatform("linux/" + tt.architecture)
			require.NoError(t, err)
			img := &liboci.RegistryImage{Image: "docker.io/library/busybox", ImageID: index}
			require.NoError(t, scanner.VerifyImageForPlatform(img, platform, tt.config))
			document, err := scanner.ExecuteSyftForPlatformWithConfig(img, platform, tt.config, nil)
			require.NoError(t, err)
			require.Contains(t, document, tt.manifest)
		})
	}
}
