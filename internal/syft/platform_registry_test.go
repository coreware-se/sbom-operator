package syft

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/anchore/stereoscope/pkg/image"
	"github.com/anchore/syft/syft"
	"github.com/anchore/syft/syft/source"
	liboci "github.com/ckotzbauer/libk8soci/pkg/oci"
	"github.com/ckotzbauer/sbom-operator/internal"
	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"github.com/stretchr/testify/require"
)

func TestPlatformRegistryIndexSelectsChildManifest(t *testing.T) {
	registryHandler := registry.New(registry.Logger(log.New(io.Discard, "", 0)))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		username, password, ok := r.BasicAuth()
		if !ok || username != "testuser" || password != "testpass" {
			w.Header().Set("WWW-Authenticate", `Basic realm="test"`)
			http.Error(w, "authentication required", http.StatusUnauthorized)
			return
		}
		registryHandler.ServeHTTP(w, r)
	}))
	defer server.Close()

	makeImage := func(arch string) v1.Image {
		t.Helper()
		var data bytes.Buffer
		writer := tar.NewWriter(&data)
		content := []byte("NAME=Alpine Linux\nID=alpine\nVERSION_ID=3.19.0\n")
		require.NoError(t, writer.WriteHeader(&tar.Header{Name: "etc/os-release", Mode: 0644, Size: int64(len(content))}))
		_, err := writer.Write(content)
		require.NoError(t, err)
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
	amdDigest, err := amd.Digest()
	require.NoError(t, err)
	armDigest, err := arm.Digest()
	require.NoError(t, err)
	index := mutate.AppendManifests(empty.Index,
		mutate.IndexAddendum{Add: amd, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "amd64"}}},
		mutate.IndexAddendum{Add: arm, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "arm64"}}},
	)
	ref, err := name.NewTag(strings.TrimPrefix(server.URL, "http://")+"/sample:latest", name.Insecure)
	require.NoError(t, err)
	require.NoError(t, remote.WriteIndex(ref, index, remote.WithAuth(&authn.Basic{Username: "testuser", Password: "testpass"})))
	indexDigest, err := index.Digest()
	require.NoError(t, err)
	imageID := ref.Context().Name() + "@" + indexDigest.String()

	t.Run("running platform requires runtime evidence", func(t *testing.T) {
		node, err := image.NewPlatform("linux/amd64")
		require.NoError(t, err)
		options := &image.RegistryOptions{
			InsecureUseHTTP: true,
			Credentials: []image.RegistryCredentials{{
				Authority: ref.Context().RegistryStr(), Username: "testuser", Password: "testpass",
			}},
		}
		for _, id := range []string{imageID, ref.Context().Name() + "@" + amdDigest.String()} {
			_, err := resolveRuntimeManifest(context.Background(), id, options, node, "")
			require.ErrorContains(t, err, "runtime image config evidence is unavailable")
		}
	})

	for _, tt := range []struct {
		arch   string
		digest v1.Hash
	}{{"amd64", amdDigest}, {"arm64", armDigest}} {
		t.Run(tt.arch, func(t *testing.T) {
			platform, err := image.NewPlatform("linux/" + tt.arch)
			require.NoError(t, err)
			src, err := getSourceForPlatform(context.Background(), &image.RegistryOptions{
				InsecureUseHTTP: true,
				Credentials: []image.RegistryCredentials{{
					Authority: ref.Context().RegistryStr(), Username: "testuser", Password: "testpass",
				}},
			}, imageID, platform)
			require.NoError(t, err)
			defer func() { require.NoError(t, src.Close()) }()
			metadata, ok := src.Describe().Metadata.(source.ImageMetadata)
			require.True(t, ok)
			require.Equal(t, "linux", metadata.OS)
			require.Equal(t, tt.arch, metadata.Architecture)
			require.Equal(t, tt.digest.String(), metadata.ManifestDigest)
			_, err = syft.CreateSBOM(context.Background(), src, syft.DefaultCreateSBOMConfig())
			require.NoError(t, err)
		})
	}

	t.Run("reject platform-specific digest for the wrong architecture", func(t *testing.T) {
		previous := internal.OperatorConfig
		internal.OperatorConfig = &internal.Config{InsecureHttpRegistry: true}
		t.Cleanup(func() { internal.OperatorConfig = previous })
		platform, err := image.NewPlatform("linux/amd64")
		require.NoError(t, err)
		scanner := New("json", nil, "test", nil, false)
		secret := fmt.Sprintf(`{"auths":{"%s":{"auth":"%s"}}}`, ref.Context().RegistryStr(),
			base64.StdEncoding.EncodeToString([]byte("testuser:testpass")))
		_, err = scanner.ExecuteSyftForPlatform(&liboci.RegistryImage{
			ImageID:     ref.Context().Name() + "@" + armDigest.String(),
			PullSecrets: []*liboci.KubeCreds{{SecretCredsData: []byte(secret)}},
		}, platform, nil)
		require.Error(t, err)
		require.ErrorContains(t, err, "expected linux/amd64")
	})

	t.Run("scan index with image pull secret", func(t *testing.T) {
		previous := internal.OperatorConfig
		internal.OperatorConfig = &internal.Config{InsecureHttpRegistry: true}
		t.Cleanup(func() { internal.OperatorConfig = previous })
		platform, err := image.NewPlatform("linux/amd64")
		require.NoError(t, err)
		secret := fmt.Sprintf(`{"auths":{"%s":{"auth":"%s"}}}`, ref.Context().RegistryStr(),
			base64.StdEncoding.EncodeToString([]byte("testuser:testpass")))
		scanner := New("json", nil, "test", nil, false)
		document, err := scanner.ExecuteSyftForPlatform(&liboci.RegistryImage{
			Image:       ref.Name(),
			ImageID:     imageID,
			PullSecrets: []*liboci.KubeCreds{{SecretCredsData: []byte(secret)}},
		}, platform, nil)
		require.NoError(t, err)
		require.Contains(t, document, `"architecture":"amd64"`)
		require.Contains(t, document, amdDigest.String())
	})

	t.Run("scan via registry proxy using proxy pull secret", func(t *testing.T) {
		previous := internal.OperatorConfig
		internal.OperatorConfig = &internal.Config{InsecureHttpRegistry: true}
		t.Cleanup(func() { internal.OperatorConfig = previous })
		platform, err := image.NewPlatform("linux/arm64")
		require.NoError(t, err)
		secret := fmt.Sprintf(`{"auths":{%q:{"auth":"%s"}}}`, ref.Context().RegistryStr(),
			base64.StdEncoding.EncodeToString([]byte("testuser:testpass")))
		scanner := New("json", map[string]string{"upstream.example": ref.Context().RegistryStr()}, "test", nil, false)
		img := &liboci.RegistryImage{
			Image:       "upstream.example/sample:latest",
			ImageID:     "upstream.example/sample@" + indexDigest.String(),
			PullSecrets: []*liboci.KubeCreds{{SecretCredsData: []byte(secret)}},
		}
		document, err := scanner.ExecuteSyftForPlatform(img, platform, nil)
		require.NoError(t, err)
		require.Contains(t, document, `"architecture":"arm64"`)
		require.Contains(t, document, armDigest.String())
		require.Equal(t, "upstream.example/sample@"+indexDigest.String(), img.ImageID)
	})

	t.Run("reject ambiguous architecture variants", func(t *testing.T) {
		config, err := arm.ConfigFile()
		require.NoError(t, err)
		config8, config9 := *config, *config
		config8.Variant = "v8"
		arm8, err := mutate.ConfigFile(arm, &config8)
		require.NoError(t, err)
		config9.Variant = "v9"
		arm9, err := mutate.ConfigFile(arm, &config9)
		require.NoError(t, err)
		ambiguous := mutate.AppendManifests(empty.Index,
			mutate.IndexAddendum{Add: arm8, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "arm64", Variant: "v8"}}},
			mutate.IndexAddendum{Add: arm9, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "arm64", Variant: "v9"}}},
		)
		ambiguousRef, err := name.NewTag(ref.Context().Name()+":ambiguous", name.Insecure)
		require.NoError(t, err)
		require.NoError(t, remote.WriteIndex(ambiguousRef, ambiguous, remote.WithAuth(&authn.Basic{Username: "testuser", Password: "testpass"})))
		digest, err := ambiguous.Digest()
		require.NoError(t, err)
		previous := internal.OperatorConfig
		internal.OperatorConfig = &internal.Config{InsecureHttpRegistry: true}
		t.Cleanup(func() { internal.OperatorConfig = previous })
		secret := fmt.Sprintf(`{"auths":{%q:{"auth":"%s"}}}`, ref.Context().RegistryStr(),
			base64.StdEncoding.EncodeToString([]byte("testuser:testpass")))
		platform, err := image.NewPlatform("linux/arm64")
		require.NoError(t, err)
		scanner := New("json", nil, "test", nil, false)
		ambiguousImage := &liboci.RegistryImage{
			ImageID:     ref.Context().Name() + "@" + digest.String(),
			PullSecrets: []*liboci.KubeCreds{{SecretCredsData: []byte(secret)}},
		}
		_, err = scanner.ExecuteSyftForPlatform(ambiguousImage, platform, nil)
		require.ErrorContains(t, err, "2 matching manifests")
		for _, test := range []struct {
			img     v1.Image
			variant string
		}{{arm8, "v8"}, {arm9, "v9"}} {
			config, err := test.img.ConfigName()
			require.NoError(t, err)
			resolved, err := scanner.ResolveRunningPlatform(ambiguousImage, platform, config.String())
			require.NoError(t, err)
			require.Equal(t, "linux/arm64/"+test.variant, resolved.String())
			document, err := scanner.ExecuteSyftForPlatformWithConfig(ambiguousImage, resolved, config.String(), nil)
			require.NoError(t, err)
			child, err := test.img.Digest()
			require.NoError(t, err)
			require.Contains(t, document, child.String())
		}
	})

	t.Run("scan a unique arm64 variant", func(t *testing.T) {
		config, err := arm.ConfigFile()
		require.NoError(t, err)
		config.Variant = "v8"
		arm8, err := mutate.ConfigFile(arm, config)
		require.NoError(t, err)
		index := mutate.AppendManifests(empty.Index,
			mutate.IndexAddendum{Add: amd, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "amd64"}}},
			mutate.IndexAddendum{Add: arm8, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "arm64", Variant: "v8"}}},
		)
		variantRef, err := name.NewTag(ref.Context().Name()+":variant", name.Insecure)
		require.NoError(t, err)
		require.NoError(t, remote.WriteIndex(variantRef, index, remote.WithAuth(&authn.Basic{Username: "testuser", Password: "testpass"})))
		digest, err := index.Digest()
		require.NoError(t, err)
		childDigest, err := arm8.Digest()
		require.NoError(t, err)
		previous := internal.OperatorConfig
		internal.OperatorConfig = &internal.Config{InsecureHttpRegistry: true}
		t.Cleanup(func() { internal.OperatorConfig = previous })
		secret := fmt.Sprintf(`{"auths":{%q:{"auth":"%s"}}}`, ref.Context().RegistryStr(),
			base64.StdEncoding.EncodeToString([]byte("testuser:testpass")))
		platform, err := image.NewPlatform("linux/arm64")
		require.NoError(t, err)
		img := &liboci.RegistryImage{
			ImageID:     ref.Context().Name() + "@" + digest.String(),
			PullSecrets: []*liboci.KubeCreds{{SecretCredsData: []byte(secret)}},
		}
		scanner := New("json", nil, "test", nil, false)
		configName, err := arm8.ConfigName()
		require.NoError(t, err)
		resolved, err := scanner.ResolveRunningPlatform(img, platform, configName.String())
		require.NoError(t, err)
		require.Equal(t, platform.String(), resolved.String())
		document, err := scanner.ExecuteSyftForPlatform(img, platform, nil)
		require.NoError(t, err)
		require.Contains(t, document, childDigest.String())
	})

	t.Run("reject config variant conflicting with index", func(t *testing.T) {
		config, err := arm.ConfigFile()
		require.NoError(t, err)
		config.Variant = "v8"
		arm8, err := mutate.ConfigFile(arm, config)
		require.NoError(t, err)
		index := mutate.AppendManifests(empty.Index, mutate.IndexAddendum{
			Add: arm8, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "arm64", Variant: "v9"}},
		})
		indexRef, err := name.NewTag(ref.Context().Name()+":variant-mismatch", name.Insecure)
		require.NoError(t, err)
		require.NoError(t, remote.WriteIndex(indexRef, index, remote.WithAuth(&authn.Basic{Username: "testuser", Password: "testpass"})))
		node, err := image.NewPlatform("linux/arm64")
		require.NoError(t, err)
		options := &image.RegistryOptions{
			InsecureUseHTTP: true,
			Credentials: []image.RegistryCredentials{{
				Authority: ref.Context().RegistryStr(), Username: "testuser", Password: "testpass",
			}},
		}
		_, err = resolveRuntimeManifest(context.Background(), indexRef.String(), options, node, "")
		require.ErrorContains(t, err, "runtime image config evidence is unavailable")
		configDigest, err := arm8.ConfigName()
		require.NoError(t, err)
		_, err = resolveRuntimeManifest(context.Background(), indexRef.String(), options, node, configDigest.String())
		require.ErrorContains(t, err, "config does not match index platform")
	})

	t.Run("reject compatible fallback architecture", func(t *testing.T) {
		arm32 := makeImage("arm")
		index := mutate.AppendManifests(empty.Index,
			mutate.IndexAddendum{Add: arm, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "arm64", Variant: "v8"}}},
			mutate.IndexAddendum{Add: arm32, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "arm", Variant: "v7"}}},
		)
		fallbackRef, err := name.NewTag(ref.Context().Name()+":fallback", name.Insecure)
		require.NoError(t, err)
		require.NoError(t, remote.WriteIndex(fallbackRef, index, remote.WithAuth(&authn.Basic{Username: "testuser", Password: "testpass"})))
		platform, err := image.NewPlatform("linux/arm64")
		require.NoError(t, err)
		_, err = platformManifestDigest(context.Background(), fallbackRef.String(), &image.RegistryOptions{
			InsecureUseHTTP: true,
			Credentials: []image.RegistryCredentials{{
				Authority: ref.Context().RegistryStr(), Username: "testuser", Password: "testpass",
			}},
		}, platform)
		require.ErrorContains(t, err, "compatible fallback architecture")
	})

	t.Run("runtime config verifies fallback index through authenticated proxy", func(t *testing.T) {
		fallback386, fallbackArm := makeImage("386"), makeImage("arm")
		index := mutate.AppendManifests(empty.Index,
			mutate.IndexAddendum{Add: amd, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "amd64"}}},
			mutate.IndexAddendum{Add: arm, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "arm64", Variant: "v8"}}},
			mutate.IndexAddendum{Add: fallback386, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "386"}}},
			mutate.IndexAddendum{Add: fallbackArm, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "arm", Variant: "v7"}}},
		)
		fallbackRef, err := name.NewTag(ref.Context().Name()+":runtime", name.Insecure)
		require.NoError(t, err)
		require.NoError(t, remote.WriteIndex(fallbackRef, index, remote.WithAuth(&authn.Basic{Username: "testuser", Password: "testpass"})))
		digest, err := index.Digest()
		require.NoError(t, err)
		amdConfig, err := amd.ConfigName()
		require.NoError(t, err)
		armConfig, err := arm.ConfigName()
		require.NoError(t, err)
		previous := internal.OperatorConfig
		internal.OperatorConfig = &internal.Config{InsecureHttpRegistry: true}
		t.Cleanup(func() { internal.OperatorConfig = previous })
		secret := fmt.Sprintf(`{"auths":{%q:{"auth":"%s"}}}`, ref.Context().RegistryStr(),
			base64.StdEncoding.EncodeToString([]byte("testuser:testpass")))
		scanner := New("json", map[string]string{"upstream.example": ref.Context().RegistryStr()}, "test", nil, false)
		img := &liboci.RegistryImage{Image: "upstream.example/sample:runtime", ImageID: "upstream.example/sample@" + digest.String(),
			PullSecrets: []*liboci.KubeCreds{{SecretCredsData: []byte(secret)}}}
		for _, test := range []struct {
			arch   string
			config string
			child  string
		}{{"amd64", amdConfig.String(), amdDigest.String()}, {"arm64", armConfig.String(), armDigest.String()}} {
			platform, err := image.NewPlatform("linux/" + test.arch)
			require.NoError(t, err)
			require.NoError(t, scanner.VerifyImageForPlatform(img, platform, test.config))
			document, err := scanner.ExecuteSyftForPlatformWithConfig(img, platform, test.config, nil)
			require.NoError(t, err)
			require.Contains(t, document, test.child)
			require.Error(t, scanner.VerifyImageForPlatform(img, platform, ""))
			require.Error(t, scanner.VerifyImageForPlatform(img, platform, "sha256:"+strings.Repeat("0", 64)))
		}
		noSecret := *img
		noSecret.PullSecrets = nil
		platform, err := image.NewPlatform("linux/amd64")
		require.NoError(t, err)
		require.Error(t, scanner.VerifyImageForPlatform(&noSecret, platform, amdConfig.String()))

		for _, test := range []struct {
			node, arch string
			img        v1.Image
		}{{"linux/amd64", "386", fallback386}, {"linux/arm64", "arm", fallbackArm},
			{"linux/arm64", "amd64", amd}, {"linux/amd64", "arm64", arm}} {
			node, err := image.NewPlatform(test.node)
			require.NoError(t, err)
			cfg, err := test.img.ConfigName()
			require.NoError(t, err)
			child, err := test.img.Digest()
			require.NoError(t, err)
			resolved, err := resolveRuntimeManifest(context.Background(), fallbackRef.String(), &image.RegistryOptions{
				InsecureUseHTTP: true,
				Credentials: []image.RegistryCredentials{{
					Authority: ref.Context().RegistryStr(), Username: "testuser", Password: "testpass",
				}},
			}, node, cfg.String())
			require.NoError(t, err)
			require.Equal(t, test.arch, resolved.platform.Architecture)
			require.Equal(t, child.String(), resolved.digest)
			resolvedPlatform, err := scanner.ResolveRunningPlatform(img, node, cfg.String())
			require.NoError(t, err)
			document, err := scanner.ExecuteSyftForPlatformWithConfig(img, resolvedPlatform, cfg.String(), nil)
			require.NoError(t, err)
			require.Contains(t, document, child.String())
		}
		node, err := image.NewPlatform("linux/arm64")
		require.NoError(t, err)
		fallbackConfig, err := fallbackArm.ConfigName()
		require.NoError(t, err)
		options := &image.RegistryOptions{
			InsecureUseHTTP: true,
			Credentials: []image.RegistryCredentials{{
				Authority: ref.Context().RegistryStr(), Username: "testuser", Password: "testpass",
			}},
		}
		_, err = resolveRuntimeManifest(context.Background(), fallbackRef.String(), options, node, "")
		require.Error(t, err)
		_, err = resolveRuntimeManifest(context.Background(), fallbackRef.String(), options, node, "sha256:"+strings.Repeat("0", 64))
		require.Error(t, err)
		_, err = resolveRuntimeManifest(context.Background(), fallbackRef.String(), &image.RegistryOptions{InsecureUseHTTP: true}, node, fallbackConfig.String())
		require.Error(t, err)
		amdNode, err := image.NewPlatform("linux/amd64")
		require.NoError(t, err)
		resolved, err := resolveRuntimeManifest(context.Background(), fallbackRef.String(), options, amdNode, fallbackConfig.String())
		require.NoError(t, err)
		require.Equal(t, "arm", resolved.platform.Architecture)

		singleRef, err := name.NewTag(ref.Context().Name()+":single-arm64", name.Insecure)
		require.NoError(t, err)
		require.NoError(t, remote.Write(singleRef, arm, remote.WithAuth(&authn.Basic{Username: "testuser", Password: "testpass"})))
		resolved, err = resolveRuntimeManifest(context.Background(), singleRef.String(), options, amdNode, armConfig.String())
		require.NoError(t, err)
		require.Equal(t, "arm64", resolved.platform.Architecture)
		require.Equal(t, armDigest.String(), resolved.digest)

		windowsNode, err := image.NewPlatform("windows/amd64")
		require.NoError(t, err)
		_, err = resolveRuntimeManifest(context.Background(), fallbackRef.String(), options, windowsNode, armConfig.String())
		require.ErrorContains(t, err, "incompatible with node")
		_, err = resolveRuntimeManifest(context.Background(), singleRef.String(), options, windowsNode, armConfig.String())
		require.ErrorContains(t, err, "incompatible with node")

		otherManifest := mutate.Annotations(amd, map[string]string{"fixture": "different manifest"}).(v1.Image)
		collision := mutate.AppendManifests(empty.Index,
			mutate.IndexAddendum{Add: amd, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "amd64"}}},
			mutate.IndexAddendum{Add: otherManifest, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "386"}}},
		)
		collisionRef, err := name.NewTag(ref.Context().Name()+":shared-config", name.Insecure)
		require.NoError(t, err)
		require.NoError(t, remote.WriteIndex(collisionRef, collision, remote.WithAuth(&authn.Basic{Username: "testuser", Password: "testpass"})))
		collisionDigest, err := collision.Digest()
		require.NoError(t, err)
		img.ImageID = "upstream.example/sample@" + collisionDigest.String()
		require.Error(t, scanner.VerifyImageForPlatform(img, platform, amdConfig.String()))
		_, err = resolveRuntimeManifest(context.Background(), collisionRef.String(), options, amdNode, amdConfig.String())
		require.Error(t, err)

		otherConfig, err := amd.ConfigFile()
		require.NoError(t, err)
		otherConfig.Config.Env = append(otherConfig.Config.Env, "FIXTURE=different")
		otherImage, err := mutate.ConfigFile(amd, otherConfig)
		require.NoError(t, err)
		samePlatform := mutate.AppendManifests(empty.Index,
			mutate.IndexAddendum{Add: amd, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "amd64"}}},
			mutate.IndexAddendum{Add: otherImage, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "amd64"}}},
		)
		sameRef, err := name.NewTag(ref.Context().Name()+":same-platform", name.Insecure)
		require.NoError(t, err)
		require.NoError(t, remote.WriteIndex(sameRef, samePlatform, remote.WithAuth(&authn.Basic{Username: "testuser", Password: "testpass"})))
		_, err = resolveRuntimeManifest(context.Background(), sameRef.String(), options, amdNode, amdConfig.String())
		require.ErrorContains(t, err, "multiple manifests share the selected platform")
	})

	t.Run("reject index entries with unknown platform", func(t *testing.T) {
		index := mutate.AppendManifests(empty.Index, mutate.IndexAddendum{Add: amd})
		ref, err := name.NewTag(ref.Context().Name()+":unknown", name.Insecure)
		require.NoError(t, err)
		require.NoError(t, remote.WriteIndex(ref, index, remote.WithAuth(&authn.Basic{Username: "testuser", Password: "testpass"})))
		manifest, err := index.IndexManifest()
		require.NoError(t, err)
		require.Nil(t, manifest.Manifests[0].Platform)
		platform, err := image.NewPlatform("linux/amd64")
		require.NoError(t, err)
		_, err = platformManifestDigest(context.Background(), ref.String(), &image.RegistryOptions{
			InsecureUseHTTP: true,
			Credentials: []image.RegistryCredentials{{
				Authority: ref.Context().RegistryStr(), Username: "testuser", Password: "testpass",
			}},
		}, platform)
		require.ErrorContains(t, err, "unknown platform")
	})
}
