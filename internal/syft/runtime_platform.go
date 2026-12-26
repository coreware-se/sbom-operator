package syft

import (
	"context"
	"fmt"

	"github.com/anchore/stereoscope/pkg/image"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

type runtimeManifest struct {
	digest   string
	platform *image.Platform
	indexKey string
}

// resolveRuntimeManifest uses the runtime's config digest to identify a unique
// manifest, including a supported fallback architecture on a 64-bit node.
func resolveRuntimeManifest(ctx context.Context, imageID string, registryOptions *image.RegistryOptions, node *image.Platform, configDigest string) (*runtimeManifest, error) {
	if node == nil {
		return nil, fmt.Errorf("node platform is unavailable")
	}
	if configDigest == "" {
		return nil, fmt.Errorf("runtime image config evidence is unavailable")
	}
	ref, nameOptions, options, cleanup, err := registryAccess(ctx, imageID, registryOptions)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	descriptor, err := remote.Get(ref, options...)
	if err != nil {
		return nil, fmt.Errorf("resolve image manifest: %w", err)
	}
	var matches []runtimeManifest
	check := func(desc *remote.Descriptor, declared *v1.Platform) error {
		img, err := desc.Image()
		if err != nil {
			return fmt.Errorf("read image manifest: %w", err)
		}
		manifest, err := img.Manifest()
		if err != nil {
			return fmt.Errorf("read image manifest: %w", err)
		}
		if manifest.Config.Digest.String() != configDigest {
			return nil
		}
		config, err := img.ConfigFile()
		if err != nil {
			return fmt.Errorf("read image config: %w", err)
		}
		if config.OS == "" || config.Architecture == "" {
			return fmt.Errorf("runtime image config has no platform")
		}
		variant := config.Variant
		if declared != nil {
			if declared.OS != config.OS || declared.Architecture != config.Architecture ||
				(declared.Variant != "" && config.Variant != "" && declared.Variant != config.Variant) {
				return fmt.Errorf("runtime image config does not match index platform")
			}
			if declared.Variant != "" {
				variant = declared.Variant
			}
		}
		actual := &image.Platform{OS: config.OS, Architecture: config.Architecture, Variant: variant}
		if actual.OS != node.OS ||
			(actual.Architecture != node.Architecture &&
				!(node.Architecture == "arm64" && actual.Architecture == "arm") &&
				!(node.Architecture == "amd64" && actual.Architecture == "386")) {
			return fmt.Errorf("runtime image platform %s is incompatible with node %s", actual, node)
		}
		if actual.Architecture == node.Architecture && node.Variant != "" && actual.Variant != node.Variant {
			return fmt.Errorf("runtime image platform %s is incompatible with node %s", actual, node)
		}
		key := ""
		if declared != nil {
			key = declared.OS + "/" + declared.Architecture + "/" + declared.Variant
		}
		matches = append(matches, runtimeManifest{digest: desc.Digest.String(), platform: actual, indexKey: key})
		return nil
	}
	if descriptor.MediaType != types.OCIImageIndex && descriptor.MediaType != types.DockerManifestList {
		if err := check(descriptor, nil); err != nil {
			return nil, err
		}
		if len(matches) == 1 && node.Variant == "" {
			matches[0].platform.Variant = ""
		}
	} else {
		index, err := descriptor.ImageIndex()
		if err != nil {
			return nil, fmt.Errorf("read image index: %w", err)
		}
		manifest, err := index.IndexManifest()
		if err != nil {
			return nil, fmt.Errorf("read image index manifest: %w", err)
		}
		seen := make(map[string]bool)
		platformCounts := make(map[string]int)
		architectureCounts := make(map[string]int)
		unspecifiedVariants := make(map[string]int)
		for _, entry := range manifest.Manifests {
			if entry.Platform == nil || entry.Platform.OS == "" || entry.Platform.Architecture == "" {
				return nil, fmt.Errorf("image index contains a manifest with unknown platform")
			}
			if entry.MediaType == types.OCIImageIndex || entry.MediaType == types.DockerManifestList {
				return nil, fmt.Errorf("nested image index prevents verifying runtime evidence")
			}
			platformCounts[entry.Platform.OS+"/"+entry.Platform.Architecture+"/"+entry.Platform.Variant]++
			architectureCounts[entry.Platform.OS+"/"+entry.Platform.Architecture]++
			if entry.Platform.Variant == "" {
				unspecifiedVariants[entry.Platform.OS+"/"+entry.Platform.Architecture]++
			}
			if seen[entry.Digest.String()] {
				return nil, fmt.Errorf("image index has duplicate manifest descriptors")
			}
			seen[entry.Digest.String()] = true
			childRef, err := name.NewDigest(ref.Context().Name()+"@"+entry.Digest.String(), nameOptions...)
			if err != nil {
				return nil, fmt.Errorf("parse image manifest digest: %w", err)
			}
			child, err := remote.Get(childRef, options...)
			if err != nil {
				return nil, fmt.Errorf("read image manifest: %w", err)
			}
			if err := check(child, entry.Platform); err != nil {
				return nil, err
			}
		}
		if len(matches) == 1 && platformCounts[matches[0].indexKey] != 1 {
			return nil, fmt.Errorf("multiple manifests share the selected platform; refusing to merge their results")
		}
		if len(matches) == 1 {
			selected := matches[0].platform
			if architectureCounts[selected.OS+"/"+selected.Architecture] == 1 && node.Variant == "" {
				selected.Variant = ""
			} else if architectureCounts[selected.OS+"/"+selected.Architecture] > 1 &&
				(selected.Variant == "" || unspecifiedVariants[selected.OS+"/"+selected.Architecture] > 0) {
				return nil, fmt.Errorf("multiple architecture variants cannot be distinguished")
			}
		}
	}
	if len(matches) != 1 {
		return nil, fmt.Errorf("runtime config matches %d image manifests; refusing to guess", len(matches))
	}
	return &matches[0], nil
}
