package git

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	liboci "github.com/ckotzbauer/libk8soci/pkg/oci"
	"github.com/ckotzbauer/sbom-operator/internal/target"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type testData struct {
	input    string
	expected string
	g        *GitTarget
}

func TestPlatformPathsKeepImageVariantsSeparate(t *testing.T) {
	dir := t.TempDir()
	g := NewGitTarget(dir, "", "", "", "", "", "", "", "", "", "", "", "json")
	id := "registry.example/app@sha256:abc123"
	for _, platform := range []string{"linux/amd64", "linux/arm64"} {
		p, err := g.imagePlatformFilePath(id, platform)
		require.NoError(t, err)
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0750))
		require.NoError(t, os.WriteFile(p, []byte(platform), 0600))
	}
	legacy := g.ImageIDToFilePath(id)
	require.NoError(t, os.MkdirAll(filepath.Dir(legacy), 0750))
	require.NoError(t, os.WriteFile(legacy, []byte("legacy"), 0600))

	images, err := g.LoadImages(context.Background())
	require.NoError(t, err)
	require.Len(t, images, 2)
	assert.ElementsMatch(t, []string{"linux/amd64", "linux/arm64"}, []string{images[0].Platform, images[1].Platform})
	assert.Equal(t, id, images[0].ImageID)
	assert.Equal(t, id, images[1].ImageID)

	files, err := g.mapToFiles([]*target.TargetImage{{RegistryImage: &liboci.RegistryImage{ImageID: id}, Platform: "linux/arm64"}})
	require.NoError(t, err)
	require.Len(t, files, 1)
	assert.Contains(t, files[0], filepath.Join("_platform", "linux", "arm64"))
	_, err = g.mapToFiles([]*target.TargetImage{{RegistryImage: &liboci.RegistryImage{ImageID: id}}})
	assert.Error(t, err)
}

func TestImageIDToFilePath(t *testing.T) {
	tests := []testData{
		{
			input:    "alpine:latest",
			expected: "alpine_latest/sbom.json",
			g:        NewGitTarget("", "", "", "", "", "", "", "", "", "", "", "", ""),
		},
		{
			input:    "alpine@sha256:21a3deaa0d32a8057914f36584b5288d2e5ecc984380bc0118285c70fa8c9300",
			expected: "alpine/sha256_21a3deaa0d32a8057914f36584b5288d2e5ecc984380bc0118285c70fa8c9300/sbom.json",
			g:        NewGitTarget("", "", "", "", "", "", "", "", "", "", "", "", ""),
		},
		{
			input:    "",
			expected: "sbom.json",
			g:        NewGitTarget("", "", "", "", "", "", "", "", "", "", "", "", ""),
		},
		{
			input:    "alpine:latest",
			expected: "/git/dev/alpine_latest/sbom.spdx",
			g:        NewGitTarget("/git", "dev", "", "", "", "", "", "", "", "", "", "", "spdx"),
		},
		{
			input:    "alpine@sha256:21a3deaa0d32a8057914f36584b5288d2e5ecc984380bc0118285c70fa8c9300",
			expected: "/git/sbom/prod/cluster1/alpine/sha256_21a3deaa0d32a8057914f36584b5288d2e5ecc984380bc0118285c70fa8c9300/sbom.spdx",
			g:        NewGitTarget("/git/sbom", "prod/cluster1", "", "", "", "", "", "", "", "", "", "", "spdx"),
		},
		{
			input:    "",
			expected: "/git/sbom.json",
			g:        NewGitTarget("/git", "", "", "", "", "", "", "", "", "", "", "", ""),
		},
	}

	for _, v := range tests {
		t.Run("", func(t *testing.T) {
			out := v.g.ImageIDToFilePath(v.input)
			assert.Equal(t, v.expected, out)
		})
	}
}
