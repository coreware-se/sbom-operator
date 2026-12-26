package syft

import (
	"context"
	"fmt"
	"net/http"

	"github.com/anchore/stereoscope/pkg/image"
	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

// Node metadata does not identify which architecture variant an image runtime selected.
func platformManifestDigest(ctx context.Context, imageID string, registryOptions *image.RegistryOptions, platform *image.Platform) (string, error) {
	return platformManifestDigestForConfig(ctx, imageID, registryOptions, platform, "")
}

func platformManifestDigestForConfig(ctx context.Context, imageID string, registryOptions *image.RegistryOptions, platform *image.Platform, configDigest string) (string, error) {
	ref, nameOptions, options, cleanup, err := registryAccess(ctx, imageID, registryOptions)
	if err != nil {
		return "", err
	}
	defer cleanup()
	descriptor, err := remote.Get(ref, options...)
	if err != nil {
		return "", fmt.Errorf("resolve image manifest %s: %w", imageID, err)
	}
	verifyNative := func(img v1.Image, declared *v1.Platform) error {
		manifest, err := img.Manifest()
		if err != nil {
			return fmt.Errorf("read image manifest %s: %w", imageID, err)
		}
		if configDigest != "" && manifest.Config.Digest.String() != configDigest {
			return fmt.Errorf("image %s config does not match the running container", imageID)
		}
		config, err := img.ConfigFile()
		if err != nil {
			return fmt.Errorf("read image config %s: %w", imageID, err)
		}
		if config.OS != platform.OS || config.Architecture != platform.Architecture ||
			(platform.Variant != "" && config.Variant != platform.Variant) {
			return fmt.Errorf("image %s has platform %s/%s/%s, expected %s", imageID, config.OS, config.Architecture, config.Variant, platform)
		}
		if declared != nil && (config.OS != declared.OS || config.Architecture != declared.Architecture ||
			(declared.Variant != "" && config.Variant != "" && config.Variant != declared.Variant)) {
			return fmt.Errorf("image %s config does not match index platform", imageID)
		}
		return nil
	}
	if descriptor.MediaType != types.OCIImageIndex && descriptor.MediaType != types.DockerManifestList {
		img, err := descriptor.Image()
		if err != nil {
			return "", fmt.Errorf("read image manifest %s: %w", imageID, err)
		}

		if err := verifyNative(img, nil); err != nil {
			return "", err
		}
		return descriptor.Digest.String(), nil
	}
	index, err := descriptor.ImageIndex()
	if err != nil {
		return "", fmt.Errorf("read image index %s: %w", imageID, err)
	}
	manifest, err := index.IndexManifest()
	if err != nil {
		return "", fmt.Errorf("read image index manifest %s: %w", imageID, err)
	}
	matches := make(map[string]v1.Platform)
	hasFallback := false
	seen := make(map[string]struct{})
	for _, entry := range manifest.Manifests {
		if entry.Platform == nil || entry.Platform.OS == "" || entry.Platform.Architecture == "" {
			return "", fmt.Errorf("image index %s contains a manifest with unknown platform; refusing to guess", imageID)
		}
		if entry.MediaType == types.OCIImageIndex || entry.MediaType == types.DockerManifestList {
			return "", fmt.Errorf("nested image index in %s prevents verifying the running platform", imageID)
		}
		if _, exists := seen[entry.Digest.String()]; exists {
			return "", fmt.Errorf("image index %s has duplicate manifest descriptors", imageID)
		}
		seen[entry.Digest.String()] = struct{}{}
		if entry.Platform.OS == platform.OS &&
			((platform.Architecture == "arm64" && entry.Platform.Architecture == "arm") ||
				(platform.Architecture == "amd64" && entry.Platform.Architecture == "386")) {
			hasFallback = true
		}
		if entry.Platform.OS != platform.OS || entry.Platform.Architecture != platform.Architecture {
			continue
		}
		if platform.Variant != "" && entry.Platform.Variant != platform.Variant {
			continue
		}
		if entry.MediaType == types.OCIImageIndex || entry.MediaType == types.DockerManifestList {
			return "", fmt.Errorf("nested image index for %s and platform %s cannot be resolved unambiguously", imageID, platform)
		}
		matches[entry.Digest.String()] = *entry.Platform
	}
	if len(matches) != 1 {
		return "", fmt.Errorf("image index %s has %d matching manifests for platform %s; refusing to guess", imageID, len(matches), platform)
	}
	if hasFallback && configDigest == "" {
		return "", fmt.Errorf("image index %s contains a compatible fallback architecture for %s without runtime config evidence; refusing to guess", imageID, platform)
	}
	for digest, declared := range matches {
		refDigest, err := name.NewDigest(ref.Context().Name()+"@"+digest, nameOptions...)
		if err != nil {
			return "", fmt.Errorf("parse selected manifest digest: %w", err)
		}
		selected, err := remote.Get(refDigest, options...)
		if err != nil {
			return "", fmt.Errorf("read selected image manifest %s: %w", digest, err)
		}
		selectedImage, err := selected.Image()
		if err != nil {
			return "", fmt.Errorf("read selected image manifest %s: %w", digest, err)
		}
		if err := verifyNative(selectedImage, &declared); err != nil {
			return "", err
		}
		if configDigest != "" {
			configMatches := make(map[string]struct{})
			for _, entry := range manifest.Manifests {
				childDigest := entry.Digest.String()
				if childDigest == digest {
					configMatches[childDigest] = struct{}{}
					continue
				}
				refDigest, err := name.NewDigest(ref.Context().Name()+"@"+childDigest, nameOptions...)
				if err != nil {
					return "", fmt.Errorf("parse image manifest digest: %w", err)
				}
				child, err := remote.Get(refDigest, options...)
				if err != nil {
					return "", fmt.Errorf("read image manifest %s: %w", childDigest, err)
				}
				img, err := child.Image()
				if err != nil {
					return "", fmt.Errorf("read image manifest %s: %w", childDigest, err)
				}
				childManifest, err := img.Manifest()
				if err != nil {
					return "", fmt.Errorf("read image manifest %s: %w", childDigest, err)
				}
				if childManifest.Config.Digest.String() == configDigest {
					configMatches[childDigest] = struct{}{}
				}
			}
			if _, selected := configMatches[digest]; !selected || len(configMatches) != 1 {
				return "", fmt.Errorf("image %s config does not match the running container", imageID)
			}
		}
		return digest, nil
	}
	return "", fmt.Errorf("image index %s has no matching platform %s", imageID, platform)
}

func registryAccess(ctx context.Context, imageID string, registryOptions *image.RegistryOptions) (name.Reference, []name.Option, []remote.Option, func(), error) {
	var nameOptions []name.Option
	if registryOptions.InsecureUseHTTP {
		nameOptions = append(nameOptions, name.Insecure)
	}
	ref, err := name.ParseReference(imageID, nameOptions...)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("parse image reference %q: %w", imageID, err)
	}
	baseTransport, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return nil, nil, nil, nil, fmt.Errorf("cannot configure registry transport for %s", ref.Context().RegistryStr())
	}
	transport := baseTransport.Clone()
	transport.TLSClientConfig, err = registryOptions.TLSConfig(ref.Context().RegistryStr())
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("configure registry TLS: %w", err)
	}
	options := []remote.Option{remote.WithContext(ctx), remote.WithTransport(transport)}
	if authenticator := registryOptions.Authenticator(ref.Context().RegistryStr()); authenticator != nil {
		options = append(options, remote.WithAuth(authenticator))
	} else if registryOptions.Keychain != nil {
		options = append(options, remote.WithAuthFromKeychain(registryOptions.Keychain))
	} else {
		options = append(options, remote.WithAuthFromKeychain(authn.DefaultKeychain))
	}
	return ref, nameOptions, options, transport.CloseIdleConnections, nil
}
