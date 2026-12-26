package dtrack

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	dtrack "github.com/DependencyTrack/client-go"
	libk8s "github.com/ckotzbauer/libk8soci/pkg/kubernetes"
	liboci "github.com/ckotzbauer/libk8soci/pkg/oci"
	"github.com/ckotzbauer/sbom-operator/internal/oci"
	"github.com/ckotzbauer/sbom-operator/internal/target"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

// This opt-in test creates projects; run it only against a disposable loopback-only instance.
func TestDisposableDependencyTrackPlatformIntegration(t *testing.T) {
	if os.Getenv("SBOM_OPERATOR_STAGING_ACK") != "disposable-only" {
		t.Skip("requires an explicitly designated disposable Dependency-Track instance")
	}
	baseURL, err := url.Parse(os.Getenv("SBOM_OPERATOR_STAGING_URL"))
	require.NoError(t, err)
	require.Equal(t, "http", baseURL.Scheme)
	ip := net.ParseIP(baseURL.Hostname())
	require.NotNil(t, ip)
	require.True(t, ip.IsLoopback(), "staging API must use a loopback IP")
	require.Empty(t, baseURL.User)
	require.Empty(t, baseURL.RawQuery)
	require.Empty(t, baseURL.Fragment)
	key, err := os.ReadFile(os.Getenv("SBOM_OPERATOR_STAGING_API_KEY_FILE"))
	require.NoError(t, err)
	apiKey := strings.TrimSpace(string(key))
	require.NotEmpty(t, apiKey)
	parent, err := uuid.Parse(os.Getenv("SBOM_OPERATOR_STAGING_PARENT_UUID"))
	require.NoError(t, err)

	cluster := "staging-" + uuid.NewString()
	g := NewDependencyTrackTarget(baseURL.String(), apiKey, "", "", "", "", cluster, "tag", parent.String(), "", "", true, false, "", false)
	require.NoError(t, g.ValidateConfig())
	require.NoError(t, g.Initialize())
	client, err := g.newClient(context.Background())
	require.NoError(t, err)
	fixtureDigest := sha256.Sum256([]byte(cluster))
	imageID := fmt.Sprintf("registry.invalid/example@sha256:%x", fixtureDigest)
	digest := sha256.Sum256([]byte(imageID))
	projectIDs := make(map[string]uuid.UUID)

	for _, architecture := range []string{"amd64", "arm64"} {
		t.Run(architecture, func(t *testing.T) {
			component := "fixture-" + architecture
			bom := fmt.Sprintf(`{"bomFormat":"CycloneDX","specVersion":"1.5","serialNumber":"urn:uuid:%s","version":1,"metadata":{"component":{"type":"application","name":"platform-fixture","version":"1"}},"components":[{"type":"library","name":"%s","version":"1.0.0","bom-ref":"%s"}]}`, uuid.NewString(), component, component)
			targetContext := &target.TargetContext{
				Image:       &liboci.RegistryImage{Image: "registry.invalid/example:staging", ImageID: imageID},
				Platform:    "linux/" + architecture,
				Pod:         &libk8s.PodInfo{PodName: "fixture", PodNamespace: "staging"},
				Attestation: &oci.AttestationSbom{Scope: oci.ScopeAll, MediaType: oci.CycloneDXJSONMediaType, Sbom: bom},
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
			defer cancel()
			for {
				err := g.ProcessSbom(ctx, targetContext)
				if err == nil {
					break
				}
				if !strings.Contains(err.Error(), "processing status") && !strings.Contains(err.Error(), " is PENDING") && !strings.Contains(err.Error(), " is RUNNING") {
					t.Fatalf("platform upload did not complete: %v", err)
				}
				select {
				case <-ctx.Done():
					t.Fatal("timed out waiting for platform upload")
				case <-time.After(time.Second):
				}
			}
			version := fmt.Sprintf("staging-image-%x-linux-%s", digest, architecture)
			project, err := client.Project.Lookup(ctx, "example", version)
			require.NoError(t, err)
			require.NotEqual(t, uuid.Nil, project.UUID)
			project, err = client.Project.Get(ctx, project.UUID)
			require.NoError(t, err)
			require.NotNil(t, project.ParentRef)
			require.Equal(t, parent, project.ParentRef.UUID)
			require.Equal(t, "linux/"+architecture, getPlatformTag(project.Tags))
			require.Equal(t, imageID, getRawImageId(project.Tags))
			require.True(t, containsTag(project.Tags, sbomUploaded))
			components, err := client.Component.GetAll(ctx, project.UUID, dtrack.PageOptions{}, dtrack.ComponentFilterOptions{})
			require.NoError(t, err)
			require.Len(t, components.Items, 1)
			require.Equal(t, component, components.Items[0].Name)
			projectIDs[architecture] = project.UUID
		})
	}
	require.NotEqual(t, projectIDs["amd64"], projectIDs["arm64"])
	images, err := g.LoadImages(context.Background())
	require.NoError(t, err)
	require.Len(t, images, 2)
	platforms := map[string]bool{}
	for _, img := range images {
		require.Equal(t, imageID, img.ImageID)
		platforms[img.Platform] = true
	}
	require.Equal(t, map[string]bool{"linux/amd64": true, "linux/arm64": true}, platforms)
}
