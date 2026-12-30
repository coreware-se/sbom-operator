package dtrack

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	dtrack "github.com/DependencyTrack/client-go"
	"github.com/anchore/stereoscope/pkg/image"
	libk8s "github.com/ckotzbauer/libk8soci/pkg/kubernetes"
	liboci "github.com/ckotzbauer/libk8soci/pkg/oci"
	"github.com/ckotzbauer/sbom-operator/internal"
	"github.com/ckotzbauer/sbom-operator/internal/oci"
	"github.com/ckotzbauer/sbom-operator/internal/syft"
	"github.com/ckotzbauer/sbom-operator/internal/target"
	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	_ "modernc.org/sqlite"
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

	originalConfig := internal.OperatorConfig
	t.Cleanup(func() { internal.OperatorConfig = originalConfig })
	internal.OperatorConfig = &internal.Config{InsecureHttpRegistry: true}

	handler := registry.New(registry.Logger(log.New(io.Discard, "", 0)))
	registryServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		username, password, ok := r.BasicAuth()
		if !ok || username != "testuser" || password != "testpass" {
			w.Header().Set("WWW-Authenticate", `Basic realm="test"`)
			http.Error(w, "authentication required", http.StatusUnauthorized)
			return
		}
		handler.ServeHTTP(w, r)
	}))
	defer registryServer.Close()

	makeImage := func(arch string) v1.Image {
		t.Helper()
		var data bytes.Buffer
		writer := tar.NewWriter(&data)
		for path, content := range map[string]string{
			"etc/os-release":       "NAME=Alpine Linux\nID=alpine\nVERSION_ID=3.19.0\n",
			"lib/apk/db/installed": fmt.Sprintf("P:fixture-%s\nV:1.0-r0\nA:%s\n\n", arch, arch),
		} {
			require.NoError(t, writer.WriteHeader(&tar.Header{Name: path, Mode: 0644, Size: int64(len(content))}))
			_, err := io.WriteString(writer, content)
			require.NoError(t, err)
		}
		require.NoError(t, writer.Close())
		layer, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(data.Bytes())), nil
		})
		require.NoError(t, err)
		img, err := mutate.AppendLayers(empty.Image, layer)
		require.NoError(t, err)
		config, err := img.ConfigFile()
		require.NoError(t, err)
		config.OS, config.Architecture = "linux", arch
		img, err = mutate.ConfigFile(img, config)
		require.NoError(t, err)
		return img
	}
	amd, arm := makeImage("amd64"), makeImage("arm64")
	amdConfig, err := amd.ConfigName()
	require.NoError(t, err)
	armConfig, err := arm.ConfigName()
	require.NoError(t, err)
	index := mutate.AppendManifests(empty.Index,
		mutate.IndexAddendum{Add: amd, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "amd64"}}},
		mutate.IndexAddendum{Add: arm, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "arm64"}}},
	)
	ref, err := name.NewTag(strings.TrimPrefix(registryServer.URL, "http://")+"/example:staging", name.Insecure)
	require.NoError(t, err)
	require.NoError(t, remote.WriteIndex(ref, index, remote.WithAuth(&authn.Basic{Username: "testuser", Password: "testpass"})))
	indexDigest, err := index.Digest()
	require.NoError(t, err)
	imageID := ref.Context().Name() + "@" + indexDigest.String()
	secret := fmt.Sprintf(`{"auths":{"%s":{"auth":"%s"}}}`, ref.Context().RegistryStr(),
		base64.StdEncoding.EncodeToString([]byte("testuser:testpass")))
	registryImage := &liboci.RegistryImage{
		Image: ref.Name(), ImageID: imageID,
		PullSecrets: []*liboci.KubeCreds{{SecretCredsData: []byte(secret)}},
	}
	scanner := syft.New("cyclonedxjson", nil, "test", nil, false)
	unauthenticated := *registryImage
	unauthenticated.PullSecrets = nil
	_, err = scanner.ResolveRunningPlatform(&unauthenticated, &image.Platform{OS: "linux", Architecture: "amd64"}, amdConfig.String())
	require.Error(t, err)
	_, err = scanner.ResolveRunningPlatform(registryImage, &image.Platform{OS: "linux", Architecture: "amd64"}, "sha256:"+strings.Repeat("0", 64))
	require.Error(t, err)

	cluster := "staging-" + uuid.NewString()
	g := NewDependencyTrackTarget(baseURL.String(), apiKey, "", "", "", "", cluster, "tag", parent.String(), "", "", true, false, "", false)
	require.NoError(t, g.ValidateConfig())
	require.NoError(t, g.Initialize())
	client, err := g.newClient(context.Background())
	require.NoError(t, err)
	digest := sha256.Sum256([]byte(imageID))
	projectIDs := make(map[string]uuid.UUID)
	assertComponents := func(t *testing.T, projectID uuid.UUID, architecture string) {
		t.Helper()
		components, err := client.Component.GetAll(context.Background(), projectID, dtrack.PageOptions{}, dtrack.ComponentFilterOptions{})
		require.NoError(t, err)
		names := make([]string, 0, len(components.Items))
		for _, component := range components.Items {
			names = append(names, component.Name)
			if component.Name == "fixture-"+architecture {
				require.Equal(t, "1.0-r0", component.Version)
				require.Contains(t, component.PURL, "arch="+architecture)
			}
		}
		require.ElementsMatch(t, []string{"/lib/apk/db/installed", "alpine", "fixture-" + architecture}, names)
	}

	for i, entry := range []struct {
		architecture string
		config       string
	}{{"amd64", amdConfig.String()}, {"arm64", armConfig.String()}} {
		architecture := entry.architecture
		passed := t.Run(architecture, func(t *testing.T) {
			component := "fixture-" + architecture
			platform := &image.Platform{OS: "linux", Architecture: architecture}
			resolved, err := scanner.ResolveRunningPlatform(registryImage, platform, entry.config)
			require.NoError(t, err)
			require.Equal(t, platform.String(), resolved.String())
			bom, err := scanner.ExecuteSyftForPlatformWithConfig(registryImage, resolved, entry.config, nil)
			require.NoError(t, err)
			require.Contains(t, bom, component)
			targetContext := &target.TargetContext{
				Image:       registryImage,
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
			assertComponents(t, project.UUID, architecture)
			projectIDs[architecture] = project.UUID
			images, err := g.LoadImages(ctx)
			require.NoError(t, err)
			require.Len(t, images, i+1)
			for _, img := range images {
				require.Equal(t, imageID, img.ImageID)
				require.Contains(t, projectIDs, strings.TrimPrefix(img.Platform, "linux/"))
			}
		})
		require.True(t, passed, "platform integration failed for %s", architecture)
	}
	require.NotEqual(t, projectIDs["amd64"], projectIDs["arm64"])
	for architecture, projectID := range projectIDs {
		project, err := client.Project.Get(context.Background(), projectID)
		require.NoError(t, err)
		require.True(t, project.Active, "project for %s must remain active", architecture)
		assertComponents(t, projectID, architecture)
	}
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
