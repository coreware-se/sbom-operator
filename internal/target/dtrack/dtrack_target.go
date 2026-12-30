package dtrack

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	dtrack "github.com/DependencyTrack/client-go"
	"github.com/Masterminds/sprig/v3"
	stereoscopeimage "github.com/anchore/stereoscope/pkg/image"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/google/uuid"
	parser "github.com/novln/docker-parser"
	"github.com/sirupsen/logrus"

	"text/template"

	"github.com/ckotzbauer/libk8soci/pkg/kubernetes"
	libk8s "github.com/ckotzbauer/libk8soci/pkg/oci"
	"github.com/ckotzbauer/sbom-operator/internal"
	"github.com/ckotzbauer/sbom-operator/internal/oci"
	"github.com/ckotzbauer/sbom-operator/internal/target"
)

type DependencyTrackTarget struct {
	clientOptions []dtrack.ClientOption

	baseUrl                    string
	apiKey                     string
	podLabelTagMatcher         string
	defaultParentProject       string
	parentProjectAnnotationKey string
	projectNameAnnotationKey   string
	caCertFile                 string
	clientCertFile             string
	clientKeyFile              string
	k8sClusterId               string
	k8sClusterIdMode           string
	useShortName               bool
	manageProjectActiveStatus  bool
	imageProjectMap            map[string]map[string]map[uuid.UUID]struct{}
	defaultParentProjectParsed *uuid.UUID
	templateProjectName        string
	parsedProjectTemplate      *template.Template
	templatedTags              []string
	parsedTagTemplates         []*template.Template
	deploymentHistoryEnabled   bool
	deploymentGapTolerance     time.Duration
	wifTokenFile               string
	wifProvider                string
	wifServiceAccount          string
	wifJwtHeader               string
	// session is a pointer, so that the token is not printed with the target (%v).
	session     *sessionCache
	pendingMu   sync.Mutex
	pendingBOMs map[uuid.UUID]pendingBOM
}

var jwtHeaderNamePattern = regexp.MustCompile(`^[A-Za-z0-9-]+$`)

// isReservedJwtHeader reports headers that must not carry the workload identity JWT:
// Authorization is used for the exchanged token, and a gateway may forward X-Api-Key
// to Dependency-Track, which would read the JWT as an API key (persistent 401s).
func isReservedJwtHeader(name string) bool {
	return strings.EqualFold(name, "Authorization") || strings.EqualFold(name, "X-Api-Key")
}

const (
	kubernetesCluster        string = "kubernetes-cluster"
	sbomOperator             string = "sbom-operator"
	sbomUploaded             string = "sbom-operator-uploaded"
	rawImageId               string = "raw-image-id"
	platformTagKey           string = "platform"
	sbomScopeTagKey          string = "sbom-scope"
	podNamespaceTagKey       string = "namespace"
	deployedStageTagKey      string = "deployed-stage"
	deploymentTimestampGroup string = "deployment-timestamp"
)

func isReservedProjectTag(tag string) bool {
	key, _, _ := strings.Cut(tag, "=")
	switch key {
	case kubernetesCluster, sbomOperator, sbomUploaded, rawImageId, platformTagKey, sbomScopeTagKey, podNamespaceTagKey, deployedStageTagKey:
		return true
	default:
		return false
	}
}

func projectIdentityMatches(tags []dtrack.Tag, imageID, platform string) bool {
	if imageID == "" || platform == "" {
		return false
	}
	foundImage, foundPlatform := false, false
	for _, tag := range tags {
		if value, ok := strings.CutPrefix(tag.Name, rawImageId+"="); ok {
			if value != imageID {
				return false
			}
			foundImage = true
		}
		if value, ok := strings.CutPrefix(tag.Name, platformTagKey+"="); ok {
			if value != platform {
				return false
			}
			foundPlatform = true
		}
	}
	return foundImage && foundPlatform
}

func dtrackImageKey(imageID, platform string) string {
	if platform == "" {
		return imageID
	}
	return imageID + "\x00" + platform
}

func appendPlatformToVersion(name, version, platform string) (string, string) {
	if platform == "" {
		return name, version
	}
	suffix := strings.NewReplacer("/", "-", ".", "-").Replace(platform)
	if version == "" {
		return name, suffix
	}
	return name, version + "-" + suffix
}

func getPlatformTag(tags []dtrack.Tag) string {
	prefix := platformTagKey + "="
	for _, tag := range tags {
		if strings.HasPrefix(tag.Name, prefix) {
			return strings.TrimPrefix(tag.Name, prefix)
		}
	}
	return ""
}

func removeTagWithPrefix(tags []dtrack.Tag, prefix string) []dtrack.Tag {
	filtered := make([]dtrack.Tag, 0, len(tags))
	for _, tag := range tags {
		if !strings.HasPrefix(tag.Name, prefix) {
			filtered = append(filtered, tag)
		}
	}
	return filtered
}

func NewDependencyTrackTarget(baseUrl, apiKey, podLabelTagMatcher, caCertFile, clientCertFile, clientKeyFile, k8sClusterId string, k8sClusterIdMode string, defaultParentProject string, parentProjectAnnotationKey string, projectNameAnnotationKey string, useShortName bool, manageProjectActiveStatus bool, templateProjectName string, deploymentHistoryEnabled bool) *DependencyTrackTarget {
	return &DependencyTrackTarget{
		baseUrl:                    baseUrl,
		apiKey:                     apiKey,
		podLabelTagMatcher:         podLabelTagMatcher,
		caCertFile:                 caCertFile,
		clientCertFile:             clientCertFile,
		clientKeyFile:              clientKeyFile,
		k8sClusterId:               k8sClusterId,
		k8sClusterIdMode:           k8sClusterIdMode,
		defaultParentProject:       defaultParentProject,
		parentProjectAnnotationKey: parentProjectAnnotationKey,
		projectNameAnnotationKey:   projectNameAnnotationKey,
		useShortName:               useShortName,
		manageProjectActiveStatus:  manageProjectActiveStatus,
		templateProjectName:        templateProjectName,
		deploymentHistoryEnabled:   deploymentHistoryEnabled,
		deploymentGapTolerance:     DefaultDeploymentGapTolerance,
	}
}

// WithTemplatedTags sets go templates of additional project tags, rendered with the same
// fields as the project name template.
func (g *DependencyTrackTarget) WithTemplatedTags(templates []string) *DependencyTrackTarget {
	g.templatedTags = templates
	return g
}

// WithDeploymentGapTolerance sets how long after the end of a closed deployment interval a
// new pod of the same project may start and still be treated as the same deployment (pod
// restart, Recreate strategy, node drain) instead of as a redeployment. 0 disables merging.
func (g *DependencyTrackTarget) WithDeploymentGapTolerance(d time.Duration) *DependencyTrackTarget {
	g.deploymentGapTolerance = d
	return g
}

// WithWorkloadIdentity configures workload identity federation: instead of an API key,
// the token in tokenFile is exchanged for a Dependency-Track session, which is reused
// until shortly before it expires.
func (g *DependencyTrackTarget) WithWorkloadIdentity(tokenFile, provider, serviceAccount string) *DependencyTrackTarget {
	g.wifTokenFile = tokenFile
	g.wifProvider = provider
	g.wifServiceAccount = serviceAccount
	g.session = &sessionCache{now: time.Now}
	return g
}

// WithWorkloadIdentityJwtHeader additionally sends the workload identity token in the
// given request header on every request (e.g. for a proxy in front of Dependency-Track).
func (g *DependencyTrackTarget) WithWorkloadIdentityJwtHeader(name string) *DependencyTrackTarget {
	g.wifJwtHeader = name
	return g
}

func (g *DependencyTrackTarget) ValidateConfig() error {
	if g.baseUrl == "" {
		return fmt.Errorf("%s is empty", internal.ConfigKeyDependencyTrackBaseUrl)
	}
	if g.apiKey == "" && g.wifTokenFile == "" {
		return fmt.Errorf("either %s or %s must be set", internal.ConfigKeyDependencyTrackApiKey, internal.ConfigKeyDependencyTrackWifTokenFile)
	}
	if g.apiKey != "" && g.wifTokenFile != "" {
		return fmt.Errorf("%s and %s are mutually exclusive", internal.ConfigKeyDependencyTrackApiKey, internal.ConfigKeyDependencyTrackWifTokenFile)
	}
	if g.wifTokenFile != "" {
		if g.wifProvider == "" {
			return fmt.Errorf("%s provided but %s is empty", internal.ConfigKeyDependencyTrackWifTokenFile, internal.ConfigKeyDependencyTrackWifProvider)
		}
		if g.wifServiceAccount == "" {
			return fmt.Errorf("%s provided but %s is empty", internal.ConfigKeyDependencyTrackWifTokenFile, internal.ConfigKeyDependencyTrackWifServiceAccount)
		}
		// The token exchange uses its own HTTP client without the mTLS settings.
		if g.caCertFile != "" {
			return fmt.Errorf("%s is not supported together with %s", internal.ConfigKeyDependencyTrackWifTokenFile, internal.ConfigKeyDependencyTrackCaCertFile)
		}
	}
	if g.wifJwtHeader != "" {
		if g.wifTokenFile == "" {
			return fmt.Errorf("%s requires %s", internal.ConfigKeyDependencyTrackWifJwtHeader, internal.ConfigKeyDependencyTrackWifTokenFile)
		}
		if !jwtHeaderNamePattern.MatchString(g.wifJwtHeader) || isReservedJwtHeader(g.wifJwtHeader) {
			return fmt.Errorf("%s: invalid header name %q", internal.ConfigKeyDependencyTrackWifJwtHeader, g.wifJwtHeader)
		}
	}
	if g.caCertFile != "" {
		if g.clientCertFile == "" {
			return fmt.Errorf(
				"%s provided but %s is empty",
				internal.ConfigKeyDependencyTrackCaCertFile,
				internal.ConfigKeyDependencyTrackClientCertFile,
			)
		}

		if g.clientKeyFile == "" {
			return fmt.Errorf(
				"%s provided but %s is empty",
				internal.ConfigKeyDependencyTrackCaCertFile,
				internal.ConfigKeyDependencyTrackClientKeyFile,
			)
		}
	}
	if g.defaultParentProject != "" {
		// Anything that is not a UUID is a project name, which is only resolved when an SBOM
		// is uploaded: the project may not exist yet when the operator starts.
		if parsed, err := uuid.Parse(g.defaultParentProject); err == nil {
			g.defaultParentProjectParsed = &parsed
		} else {
			name, _ := getNameAndVersionFromString(g.defaultParentProject, ":")
			if name == "" {
				return fmt.Errorf("%s: %q is neither a UUID nor a project name", internal.ConfigKeyDefaultParentProject, g.defaultParentProject)
			}
			g.defaultParentProjectParsed = nil
		}
	} else {
		g.defaultParentProjectParsed = nil
	}

	if g.manageProjectActiveStatus && g.parentProjectAnnotationKey == "" && g.defaultParentProject == "" {
		return fmt.Errorf(
			"%s is enabled but no parent project is configured (set %s or %s)",
			internal.ConfigKeyDependencyTrackManageProjectActiveStatus,
			internal.ConfigKeyDependencyTrackDtrackParentProjectAnnotationKey,
			internal.ConfigKeyDefaultParentProject,
		)
	}
	if g.k8sClusterIdMode != "" {
		switch g.k8sClusterIdMode {
		case "tag", "tag-namespace", "prefix":
			break
		default:
			return fmt.Errorf("'dtrack-kubernetes-cluster-id-mode' has unknown value: %s", g.k8sClusterIdMode)
		}
	}
	if g.templateProjectName != "" {
		tmpl, err := createTemplate("GlobalNameTemplate", g.templateProjectName)
		if err != nil {
			return fmt.Errorf("invalid global project name template %q: %w", g.templateProjectName, err)
		}
		g.parsedProjectTemplate = tmpl
	}
	g.parsedTagTemplates = nil
	for _, t := range g.templatedTags {
		tmpl, err := createTemplate("TagTemplate", t)
		if err != nil {
			return fmt.Errorf("invalid %s template %q: %w", internal.ConfigKeyDtrackTemplatedTags, t, err)
		}
		g.parsedTagTemplates = append(g.parsedTagTemplates, tmpl)
	}
	return nil
}

func (g *DependencyTrackTarget) Initialize() error {
	g.clientOptions = []dtrack.ClientOption{}

	if g.apiKey != "" {
		g.clientOptions = append(g.clientOptions, dtrack.WithAPIKey(g.apiKey))
	}

	if len(g.caCertFile) > 0 {
		g.clientOptions = append(g.clientOptions, dtrack.WithMTLS(g.caCertFile, g.clientCertFile, g.clientKeyFile))
	}

	return nil
}

// newClient creates a Dependency-Track client. With workload identity federation
// configured, the cached session is used, or a new one exchanged if it is (about to be)
// expired or was rejected with 401.
func (g *DependencyTrackTarget) newClient(ctx context.Context) (*dtrack.Client, error) {
	client, _, err := g.newClientWithHTTP(ctx)
	return client, err
}

func (g *DependencyTrackTarget) newClientWithHTTP(ctx context.Context) (*dtrack.Client, *http.Client, error) {
	transport := http.DefaultTransport
	if g.caCertFile != "" {
		if base, ok := transport.(*http.Transport); ok {
			transport = base.Clone()
		}
	}
	httpClient := &http.Client{Timeout: dtrack.DefaultTimeout, Transport: transport}
	if g.wifTokenFile == "" {
		options := append([]dtrack.ClientOption{dtrack.WithHttpClient(httpClient)}, g.clientOptions...)
		client, err := dtrack.NewClient(g.baseUrl, options...)
		return client, httpClient, err
	}

	exchanger := newTokenExchanger(g.baseUrl, g.wifTokenFile, g.wifProvider, g.wifServiceAccount)
	exchanger.jwtHeader = g.wifJwtHeader
	token, err := g.session.get(ctx, exchanger.Exchange)
	if err != nil {
		return nil, nil, fmt.Errorf("workload identity token exchange failed: %w", err)
	}

	base, err := url.Parse(g.baseUrl)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid %s: %w", internal.ConfigKeyDependencyTrackBaseUrl, err)
	}
	if g.wifJwtHeader != "" {
		transport = &jwtHeaderTransport{header: g.wifJwtHeader, tokenFile: g.wifTokenFile, host: hostPort(base), base: transport}
	}
	transport = &sessionInvalidatingTransport{cache: g.session, host: hostPort(base), base: transport}
	// Must come first: WithBearerToken wraps the transport that is set at that point.
	httpClient.Transport = transport
	options := []dtrack.ClientOption{dtrack.WithHttpClient(httpClient)}
	options = append(options, g.clientOptions...)
	options = append(options, dtrack.WithBearerToken(token))
	client, err := dtrack.NewClient(g.baseUrl, options...)
	return client, httpClient, err
}

func (g *DependencyTrackTarget) identifyProjectNameAndVersion(ctx *target.TargetContext) (string, string) {
	projectName, version := g.getRepoWithVersion(ctx, g.useShortName, g.k8sClusterId)
	if g.templateProjectName != "" {
		var err error
		projectName, version, err = g.getTemplatedNameAndVersion(ctx, g.templateProjectName, ctx.Containers, projectName, version)
		if err != nil {
			logrus.WithError(err).Warnf("Failed to parse templated project name '%s'.", g.templateProjectName)
		}
	}

	// 1. Priority: Custom project name via Kubernetes pod annotation
	if g.projectNameAnnotationKey != "" && ctx.Pod != nil {
		logrus.Debugf("Try to set project name by configured annotationkey '%s'", g.projectNameAnnotationKey)

		// Step 1a: Evaluate pod-wide annotation first (exact key match)
		if podWideValue, ok := ctx.Pod.Annotations[g.projectNameAnnotationKey]; ok {
			var err error
			_, projectName, version, err = g.getContainerNameAndVersion(projectName, version, g.projectNameAnnotationKey, podWideValue, g.projectNameAnnotationKey, ctx)
			if err != nil {
				logrus.WithError(err).Errorf("Wrong project name configuration. Skip setting custom project name for image '%s'", ctx.Image.Image)
			}
		}

		// Step 1b: Evaluate container-specific annotations ("<key>/<containerName>"), taking precedence
		containerPrefix := g.projectNameAnnotationKey + "/"
		for podAnnotationKey, podAnnotationValue := range ctx.Pod.Annotations {
			if !strings.HasPrefix(podAnnotationKey, containerPrefix) {
				continue
			}

			var err error
			var found bool
			found, projectName, version, err = g.getContainerNameAndVersion(projectName, version, podAnnotationKey, podAnnotationValue, g.projectNameAnnotationKey, ctx)
			if err != nil {
				logrus.WithError(err).Errorf("Wrong project name configuration. Skip setting custom project name for image '%s'", ctx.Image.Image)
				continue
			}
			if found {
				break
			}
		}
	}

	if ctx.Platform != "" {
		sum := sha256.Sum256([]byte(ctx.Image.ImageID))
		version = fmt.Sprintf("%s-image-%x", version, sum)
	}
	return appendPlatformToVersion(projectName, version, ctx.Platform)
}

func (g *DependencyTrackTarget) identifyParentProjectUuid(ctx context.Context, tctx *target.TargetContext, client *dtrack.Client) (*uuid.UUID, error) {
	if g.parentProjectAnnotationKey != "" && tctx.Pod != nil {
		logrus.Debugf("Try to set parent project by configured annotationkey %s", g.parentProjectAnnotationKey)

		parentProjectName := ""
		parentProjectVersion := ""
		matchedAnnotationKey := ""
		matchedAnnotationValue := ""

		// 1. Evaluate pod-wide parent annotation first (exact key match)
		if podWideValue, ok := tctx.Pod.Annotations[g.parentProjectAnnotationKey]; ok {
			found, name, version, err := g.getContainerNameAndVersion(parentProjectName, parentProjectVersion, g.parentProjectAnnotationKey, podWideValue, g.parentProjectAnnotationKey, tctx)
			if err != nil {
				logrus.WithError(err).Errorf("Wrong parent project configuration. Skipping parent for image '%s'", tctx.Image.Image)
			} else if found {
				parentProjectName = name
				parentProjectVersion = version
				matchedAnnotationKey = g.parentProjectAnnotationKey
				matchedAnnotationValue = podWideValue
			}
		}

		// 2. Evaluate container-specific parent annotations ("<key>/<containerName>"), taking precedence
		containerPrefix := g.parentProjectAnnotationKey + "/"
		for podAnnotationKey, podAnnotationValue := range tctx.Pod.Annotations {
			if !strings.HasPrefix(podAnnotationKey, containerPrefix) {
				continue
			}
			logrus.Debugf("AnnotationKey %s starts with %s?", podAnnotationKey, g.parentProjectAnnotationKey)

			found, name, version, err := g.getContainerNameAndVersion(parentProjectName, parentProjectVersion, podAnnotationKey, podAnnotationValue, g.parentProjectAnnotationKey, tctx)
			if err != nil {
				logrus.WithError(err).Errorf("Wrong parent project configuration. Skipping parent for image '%s'", tctx.Image.Image)
				continue
			}
			if found {
				parentProjectName = name
				parentProjectVersion = version
				matchedAnnotationKey = podAnnotationKey
				matchedAnnotationValue = podAnnotationValue
				break
			}
		}

		if parentProjectName != "" {
			// Directly return if the resolved parent project name is already a valid UUID
			parentProjectUuid, err := uuid.Parse(parentProjectName)
			if err == nil {
				return &parentProjectUuid, nil
			}

			// Only check for explicit version if the annotation value actually contained ":"
			// (because getNameAndVersionFromString defaults version to "latest" when ":" is absent)
			hasExplicitVersion := strings.Contains(matchedAnnotationValue, ":")
			logrus.Debugf("Try to find parent project by name from annotation \"%s\", for image %s, parentProjectName \"%s\" and parentProjectVersion \"%s\"", matchedAnnotationKey, tctx.Image.Image, parentProjectName, parentProjectVersion)
			parentProjects, err := client.Project.GetProjectsForName(ctx, parentProjectName, false, true)
			if err != nil {
				logrus.WithError(err).Errorf("Could not find parent project \"%s\"", parentProjectName)
			} else if len(parentProjects) == 0 {
				logrus.Errorf("No parent project found with name \"%s\"", parentProjectName)
			} else {
				var parentProject dtrack.Project
				found := false
				if hasExplicitVersion {
					for _, p := range parentProjects {
						if p.Version == parentProjectVersion {
							parentProject = p
							found = true
							break
						}
					}
					if !found {
						logrus.Errorf("No parent project found with name \"%s\" and version \"%s\"", parentProjectName, parentProjectVersion)
					}
				} else {
					if len(parentProjects) > 1 {
						logrus.Warnf("Multiple root projects found with name \"%s\", using the first one", parentProjectName)
					}
					parentProject = parentProjects[0]
					found = true
				}
				if found {
					logrus.Infof("Found parent project with name \"%s\" and UUID \"%s\" for image \"%s\"", parentProjectName, parentProject.UUID, tctx.Image.Image)
					return &parentProject.UUID, nil
				}
			}
		}
	}
	return g.resolveDefaultParentProject(ctx, client)
}

// resolveDefaultParentProject returns the UUID of the configured default parent project
// (nil if none is configured). A name is looked up on every call, so that a project which
// is created or recreated later is picked up without restarting the operator.
func (g *DependencyTrackTarget) resolveDefaultParentProject(ctx context.Context, client *dtrack.Client) (*uuid.UUID, error) {
	if g.defaultParentProjectParsed != nil || g.defaultParentProject == "" {
		return g.defaultParentProjectParsed, nil
	}

	name, version := getNameAndVersionFromString(g.defaultParentProject, ":")
	if version != "" {
		project, err := client.Project.Lookup(ctx, name, version)
		if err != nil {
			return nil, fmt.Errorf("could not find default parent project %q with version %q: %w", name, version, err)
		}
		return &project.UUID, nil
	}

	// Not limited to root projects, as the parent may itself be a child (e.g. of a "clusters" project).
	projects, err := client.Project.GetProjectsForName(ctx, name, false, false)
	if err != nil {
		return nil, fmt.Errorf("could not look up default parent project %q: %w", name, err)
	}
	// Dependency-Track allows one project without version per name, regardless of its position in the hierarchy.
	for i := range projects {
		if projects[i].Version == "" {
			return &projects[i].UUID, nil
		}
	}
	switch len(projects) {
	case 0:
		return nil, fmt.Errorf("default parent project %q does not exist or is not accessible", name)
	case 1:
		return &projects[0].UUID, nil
	default:
		return nil, fmt.Errorf("default parent project %q is ambiguous (%d versions found), use \"name:version\"", name, len(projects))
	}
}

func (g *DependencyTrackTarget) isTagMode() bool {
	return strings.HasPrefix(g.k8sClusterIdMode, "tag")
}

func (g *DependencyTrackTarget) isNamespaceMode() bool {
	return strings.HasSuffix(g.k8sClusterIdMode, "namespace")
}

func (g *DependencyTrackTarget) isPrefixMode() bool {
	return strings.HasPrefix(g.k8sClusterIdMode, "prefix")
}

func (g *DependencyTrackTarget) ProcessSbom(ctx context.Context, tctx *target.TargetContext) error {
	if tctx.Attestation.MediaType != "" && !slices.Contains(g.SupportedMediaTypes(), tctx.Attestation.MediaType) {
		return fmt.Errorf("%w: media type %s (scope=%s) for Dependency-Track", target.ErrUnsupportedSbom, tctx.Attestation.MediaType, tctx.Attestation.Scope)
	}

	projectName, version := g.identifyProjectNameAndVersion(tctx)

	if tctx.Attestation.Sbom == "" {
		logrus.Infof("Empty SBOM - skip image (image=%s)", tctx.Image.ImageID)
		return nil
	}

	client, httpClient, err := g.newClientWithHTTP(ctx)
	if err != nil {
		logrus.WithError(err).Errorf("failed to init dtrack client")
		return err
	}
	// When active-status management is enabled, try to reactivate an existing
	// inactive project without re-uploading the SBOM (e.g. a rollback to a
	// previously deployed image with a matching digest).
	project, skipUpload := dtrack.Project{}, false
	if g.manageProjectActiveStatus && tctx.Platform == "" {
		existing, lookupErr := client.Project.Lookup(ctx, projectName, version)
		if lookupErr == nil && !existing.Active && getRawImageId(existing.Tags) == tctx.Image.ImageID && getPlatformTag(existing.Tags) == tctx.Platform {
			project = existing
			skipUpload = true
			logrus.Infof("Reactivating existing project %s:%s without re-uploading SBOM", projectName, version)
		}
	}

	// Fail instead of uploading without parent: the image would be marked as processed
	// and the project would stay at the root level.
	parentUuid, err := g.identifyParentProjectUuid(ctx, tctx, client)
	if err != nil {
		logrus.WithError(err).Errorf("Could not determine parent project for '%s:%s'", projectName, version)
		return err
	}
	if tctx.Platform != "" {
		project, err = g.ensurePlatformProject(ctx, client, tctx, projectName, version, parentUuid)
		if err != nil {
			return err
		}
		skipUpload = g.manageProjectActiveStatus && !project.Active && containsTag(project.Tags, sbomUploaded)
	}
	if !skipUpload {
		logrus.Infof("Sending SBOM to Dependency Track (project=%s, version=%s, parent=%s)", projectName, version, parentUuid)
		request := dtrack.BOMUploadRequest{ProjectName: projectName, ProjectVersion: version, ParentUUID: parentUuid, AutoCreate: true, BOM: tctx.Attestation.Sbom}
		if tctx.Platform != "" {
			request = dtrack.BOMUploadRequest{ProjectUUID: &project.UUID, BOM: tctx.Attestation.Sbom}
		}
		if tctx.Platform != "" {
			if err := g.confirmPlatformBOM(ctx, client, httpClient, project.UUID, request); err != nil {
				return err
			}
		} else {
			if _, err := client.BOM.PostBom(ctx, request); err != nil {
				logrus.Errorf("Could not upload BOM: %v", err)
				return err
			}
		}
		logrus.Infof("Uploaded SBOM for project '%s:%s'", projectName, version)
	}

	if !skipUpload && tctx.Platform == "" {
		project, err = client.Project.Lookup(ctx, projectName, version)
		if err != nil {
			logrus.Errorf("Could not find project '%s:%s': %v", projectName, version, err)
			return err
		}
	}

	if parentUuid != nil {
		project.ParentRef = &dtrack.ParentRef{UUID: *parentUuid}
	}

	// Ensure the raw-image-id tag reflects the current container digest. Previously
	// `containsTag(project.Tags, rawImageId)` was a prefix match, so any
	// `raw-image-id=...` tag prevented the new one from being added. When the same
	// (projectName, version) pair was backed by different digests (mutable `:latest`,
	// re-pushed tag, multiple pods), DT kept the first digest forever. During cleanup
	// this caused `LoadImages()` to emit a stale digest and `Remove()` to operate on
	// the still-live project, deleting it.
	// This only changes the tags in memory, they are persisted by Project.Update below (after the
	// interval sync). A different image on an existing project (same name and version) is a new
	// release of a mutable version (rolling release). That is not decidable for projects shared
	// with another cluster or namespace: raw-image-id is a single value each of them overwrites.
	var rawImageIdChanged bool
	project.Tags, rawImageIdChanged = rotateRawImageIdTag(project.Tags, tctx.Image.ImageID)
	imageChanged := rawImageIdChanged &&
		!g.isSharedWithOtherScope(&project, &target.TargetImage{RegistryImage: tctx.Image, Platform: tctx.Platform, Namespace: tctx.Pod.PodNamespace})

	clusterId := g.k8sClusterId
	if g.isNamespaceMode() {
		clusterId += "/" + tctx.Pod.PodNamespace
	} else {
		// don't add namespace tag in namespace mode as it is already in clusterId tag
		podNamespaceTag := podNamespaceTagKey + "=" + tctx.Pod.PodNamespace
		if !containsTag(project.Tags, podNamespaceTag) {
			project.Tags = append(project.Tags, dtrack.Tag{Name: podNamespaceTag})
		}
	}

	// The interval is synced before the project is updated: Project.Update persists the new
	// raw-image-id, which is what tells a new release apart. If the sync fails, the old id stays on
	// the project and the retry detects the change again; a repeated sync of the same pod does not
	// change the intervals.
	if syncErr := g.syncStageIntervalProperty(ctx, client, project, clusterId, tctx.DeploymentTime, tctx.PodCreationTime, imageChanged); syncErr != nil {
		return syncErr
	}

	kubernetesClusterTag := kubernetesCluster + "=" + clusterId
	if g.isTagMode() {
		if !containsTag(project.Tags, kubernetesClusterTag) {
			project.Tags = append(project.Tags, dtrack.Tag{Name: kubernetesClusterTag})
		}
	} else {
		if containsTag(project.Tags, kubernetesClusterTag) {
			project.Tags = removeTag(project.Tags, kubernetesClusterTag)
		}
	}

	if !containsTag(project.Tags, sbomOperator) {
		project.Tags = append(project.Tags, dtrack.Tag{Name: sbomOperator})
	}
	if tctx.Platform != "" {
		if !containsTag(project.Tags, sbomUploaded) {
			project.Tags = append(project.Tags, dtrack.Tag{Name: sbomUploaded})
		}
		project.Tags = removeTagWithPrefix(project.Tags, platformTagKey+"=")
		project.Tags = append(project.Tags, dtrack.Tag{Name: platformTagKey + "=" + tctx.Platform})
	}
	if g.deploymentHistoryEnabled {
		deployedStageTag := deployedStageTagKey + "=" + clusterId
		if !containsTag(project.Tags, deployedStageTag) {
			project.Tags = append(project.Tags, dtrack.Tag{Name: deployedStageTag})
		}
	}

	if tctx.Attestation.Scope != "" && tctx.Attestation.Scope != oci.ScopeAll {
		scopeTag := sbomScopeTagKey + "=" + tctx.Attestation.Scope
		if !containsTag(project.Tags, scopeTag) {
			project.Tags = append(project.Tags, dtrack.Tag{Name: scopeTag})
		}
	}
	var reg *regexp.Regexp
	if g.podLabelTagMatcher != "" {
		reg, err = regexp.Compile(g.podLabelTagMatcher)
		if err != nil {
			logrus.Errorf("Could not parse regex: %v", err)
			return err
		}
	}

	for podLabelKey, podLabelValue := range tctx.Pod.Labels {
		podLabel := fmt.Sprintf("%s=%s", podLabelKey, podLabelValue)
		if tctx.Platform != "" && isReservedProjectTag(podLabel) {
			logrus.Warnf("Skipping pod label %q because it uses a reserved Dependency-Track tag", podLabelKey)
			continue
		}
		if !containsTag(project.Tags, podLabel) && (reg == nil || reg.MatchString(podLabelKey)) {
			project.Tags = append(project.Tags, dtrack.Tag{Name: podLabel})
		}
	}

	for _, tag := range g.renderTemplatedTags(tctx, projectName, version) {
		if tctx.Platform != "" && isReservedProjectTag(tag) {
			logrus.Warn("Skipping templated tag because it uses a reserved Dependency-Track tag")
			continue
		}
		if !containsTag(project.Tags, tag) {
			project.Tags = append(project.Tags, dtrack.Tag{Name: tag})
		}
	}

	if g.manageProjectActiveStatus {
		project.Active = true
		if tctx.Platform == "" {
			project.IsLatest = dtrack.OptionalBoolOf(true)
		} else {
			project.IsLatest = nil
		}
	}

	// With deployment history or active-status management the update is essential: a stale
	// raw-image-id breaks rolling-release detection and lets a later cleanup treat the running image
	// as an orphan. There a failed update is returned, so the pod stays unannotated and is retried
	// (safe: the upload is idempotent and so is the interval sync, see above).
	// Without them only tags are lost. An API key that may upload BOMs but not manage projects must
	// keep working, so the failure is only logged and the pod is annotated, as before.
	_, err = client.Project.Update(ctx, project)
	if err != nil && project.IsLatest != nil && isForbidden(err) {
		// isLatest is unique per project name across all parents in Dependency-Track. Taking over the
		// flag requires access to the project that currently holds it. If that project belongs to
		// another team (e.g. same image name under a different parent, managed by another operator),
		// the whole update is rejected with 403 and the tags would be lost. Retry without isLatest so
		// tags, raw-image-id and active are still persisted.
		logrus.WithError(err).Warnf("Project '%s:%s': isLatest could not be taken over (the current latest version of this name is not accessible); retrying the update without isLatest", project.Name, project.Version)
		project.IsLatest = nil
		_, err = client.Project.Update(ctx, project)
	}
	if err != nil {
		logrus.WithError(err).Errorf("Could not update project '%s:%s'", project.Name, project.Version)
		if g.deploymentHistoryEnabled || g.manageProjectActiveStatus || tctx.Platform != "" {
			return err
		}
	}

	if g.manageProjectActiveStatus && tctx.Platform == "" {
		g.deactivateSiblingVersionsForPlatform(ctx, client, &project, tctx.Image, tctx.Platform, tctx.Pod, tctx.PodCreationTime)
	}

	if err := g.addProjectToCacheForPlatform(ctx, tctx.Pod.PodNamespace, tctx.Image.ImageID, tctx.Platform, project); err != nil {
		return err
	}
	if tctx.Platform != "" && !skipUpload {
		g.forgetPendingBOM(project.UUID)
	}
	return nil
}

// ensurePlatformProject creates ownership tags together with the project, before any BOM upload.
func (g *DependencyTrackTarget) ensurePlatformProject(ctx context.Context, client *dtrack.Client, tctx *target.TargetContext, name, version string, parent *uuid.UUID) (dtrack.Project, error) {
	if strings.TrimSpace(g.k8sClusterId) == "" || (g.k8sClusterIdMode != "tag" && g.k8sClusterIdMode != "tag-namespace" && g.k8sClusterIdMode != "prefix") {
		return dtrack.Project{}, fmt.Errorf("a non-empty Kubernetes cluster ID and tag or prefix mode are required for platform-specific Dependency-Track projects")
	}
	project, err := client.Project.Lookup(ctx, name, version)
	if err != nil {
		var apiErr *dtrack.APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusNotFound {
			return dtrack.Project{}, fmt.Errorf("lookup Dependency-Track project %s:%s: %w", name, version, err)
		}
		clusterID := g.k8sClusterId
		if g.isNamespaceMode() {
			clusterID += "/" + tctx.Pod.PodNamespace
		}
		project = dtrack.Project{
			Name: name, Version: version, Active: true,
			Tags: []dtrack.Tag{
				{Name: sbomOperator},
				{Name: rawImageId + "=" + tctx.Image.ImageID},
				{Name: platformTagKey + "=" + tctx.Platform},
			},
		}
		if g.isTagMode() {
			project.Tags = append(project.Tags, dtrack.Tag{Name: kubernetesCluster + "=" + clusterID})
			if !g.isNamespaceMode() {
				project.Tags = append(project.Tags, dtrack.Tag{Name: podNamespaceTagKey + "=" + tctx.Pod.PodNamespace})
			}
		}
		if parent != nil {
			project.ParentRef = &dtrack.ParentRef{UUID: *parent}
		}
		project, err = client.Project.Create(ctx, project)
		if err != nil {
			return dtrack.Project{}, fmt.Errorf("create Dependency-Track project %s:%s: %w", name, version, err)
		}
	}

	if project.UUID == uuid.Nil {
		return dtrack.Project{}, fmt.Errorf("Dependency-Track project %s:%s has no UUID", name, version)
	}
	projectUUID := project.UUID
	project, err = client.Project.Get(ctx, projectUUID)
	if err != nil {
		return dtrack.Project{}, fmt.Errorf("read Dependency-Track project %s:%s: %w", name, version, err)
	}
	if project.UUID != projectUUID || project.Name != name || project.Version != version ||
		!projectIdentityMatches(project.Tags, tctx.Image.ImageID, tctx.Platform) || !containsTag(project.Tags, sbomOperator) ||
		!g.projectBelongsToCluster(&project) {
		return dtrack.Project{}, fmt.Errorf("Dependency-Track project %s:%s is not owned by this operator for image %s and platform %s", name, version, tctx.Image.ImageID, tctx.Platform)
	}
	if (parent == nil && project.ParentRef != nil) ||
		(parent != nil && (project.ParentRef == nil || project.ParentRef.UUID != *parent)) {
		return dtrack.Project{}, fmt.Errorf("Dependency-Track project %s:%s has a different parent", name, version)
	}
	return project, nil
}

func (g *DependencyTrackTarget) projectBelongsToCluster(project *dtrack.Project) bool {
	if g.k8sClusterId == "" {
		return false
	}
	if g.isPrefixMode() {
		return strings.HasPrefix(project.Name, g.k8sClusterId+"-")
	}
	if g.isTagMode() {
		expected := kubernetesCluster + "=" + g.k8sClusterId
		for _, tag := range project.Tags {
			if tag.Name == expected || (g.isNamespaceMode() && strings.HasPrefix(tag.Name, expected+"/") && len(tag.Name) > len(expected)+1) {
				return true
			}
		}
	}
	return false
}

// addProjectToCache ensures g.imageProjectMap is initialized, evicts any stale
// digest entries for the same projectUUID within the same namespace, and inserts (imageId, namespace, project.UUID).
func (g *DependencyTrackTarget) addProjectToCache(ctx context.Context, namespace, imageId string, project dtrack.Project) error {
	return g.addProjectToCacheForPlatform(ctx, namespace, imageId, "", project)
}

func (g *DependencyTrackTarget) addProjectToCacheForPlatform(ctx context.Context, namespace, imageId, platform string, project dtrack.Project) error {
	if g.imageProjectMap == nil {
		// prepopulate imageProjectMap
		if _, err := g.LoadImages(ctx); err != nil {
			return err
		}
	}

	key := dtrackImageKey(imageId, platform)
	g.evictStaleProjectDigests(namespace, key, project.UUID)
	g.putProjectInCache(namespace, key, project.UUID)
	return nil
}

// evictStaleProjectDigests removes stale digest entries for projectUUID within
// the same namespace when a mutable version (e.g. SNAPSHOT) moves to a new digest.
func (g *DependencyTrackTarget) evictStaleProjectDigests(namespace string, currentImageKey string, projectUUID uuid.UUID) {
	for oldImageKey, nsMap := range g.imageProjectMap {
		if oldImageKey == currentImageKey {
			continue
		}
		if projects, ok := nsMap[namespace]; ok {
			delete(projects, projectUUID)
			if len(projects) == 0 {
				delete(nsMap, namespace)
				if len(nsMap) == 0 {
					delete(g.imageProjectMap, oldImageKey)
				}
			}
		}
	}
}

// putProjectInCache inserts (imageId, namespace, projectUUID) into g.imageProjectMap in O(1).
func (g *DependencyTrackTarget) putProjectInCache(namespace string, imageId string, projectUUID uuid.UUID) {
	if g.imageProjectMap == nil {
		g.imageProjectMap = make(map[string]map[string]map[uuid.UUID]struct{})
	}
	putProjectInMap(g.imageProjectMap, namespace, imageId, projectUUID)
}

func putProjectInMap(projectMap map[string]map[string]map[uuid.UUID]struct{}, namespace, imageId string, projectUUID uuid.UUID) {
	if _, ok := projectMap[imageId]; !ok {
		projectMap[imageId] = make(map[string]map[uuid.UUID]struct{})
	}
	if _, ok := projectMap[imageId][namespace]; !ok {
		projectMap[imageId][namespace] = make(map[uuid.UUID]struct{})
	}
	projectMap[imageId][namespace][projectUUID] = struct{}{}
}

// TemplateData holds the context fields exposed to project name templates.
type TemplateData struct {
	ContainerNames    []string
	SbomScope         string
	ImageId           string
	ImageName         string
	ShortName         string
	Repository        string
	Tag               string
	Digest            string
	ExplicitDigest    bool
	Platform          string
	Namespace         string // Helpful for cluster-wide templates!
	PredefinedName    string
	PredefinedVersion string
}

// novln/docker-parser's docker.Parse() strips the tag when parsing image references containing both tag and digest (e.g., image:tag@sha256:...). We manually extract the tag from the part before '@' so it is preserved.
func parseImageRef(ref string) (shortName, repository, tag, digest string, hasTagAndDigest bool, err error) {
	imageRef, err := parser.Parse(ref)
	if err != nil {
		return "", "", "", "", false, err
	}
	if imageRef == nil {
		return "", "", "", "", false, nil
	}

	shortName = imageRef.ShortName()
	repository = imageRef.Repository()
	tag = imageRef.Tag()

	if beforeAt, afterAt, ok := strings.Cut(ref, "@"); ok {
		digest = afterAt
		lastSlash := strings.LastIndex(beforeAt, "/")
		if strings.Contains(beforeAt[lastSlash+1:], ":") {
			if taggedRef, tagErr := parser.Parse(beforeAt); tagErr == nil && taggedRef != nil {
				tag = taggedRef.Tag()
				hasTagAndDigest = true
			}
		}
	}

	return shortName, repository, tag, digest, hasTagAndDigest, nil
}

func extractTemplateData(ctx *target.TargetContext, containers []*kubernetes.ContainerInfo, predefinedName string, predefinedVersion string) TemplateData {
	var shortName, repository, tag, digest string
	var explicitDigest bool

	if s, r, t, d, td, err := parseImageRef(ctx.Image.ImageID); err != nil {
		logrus.WithError(err).Errorf("Could not parse image %s", ctx.Image.ImageID)
	} else {
		shortName = s
		repository = r
		tag = t
		digest = d
		explicitDigest = td
	}

	if !strings.HasPrefix(ctx.Image.Image, "sha256") {
		if s, r, t, d, td, err := parseImageRef(ctx.Image.Image); err != nil {
			logrus.WithError(err).Errorf("Could not parse image %s", ctx.Image.Image)
		} else {
			if shortName == "" {
				shortName = s
			}
			if repository == "" {
				repository = r
			}
			tag = t
			if d != "" {
				digest = d
			}
			explicitDigest = td
		}
	}

	cNames := make([]string, 0, len(containers))
	for _, container := range containers {
		if container != nil {
			cNames = append(cNames, container.Name)
		}
	}

	var namespace string
	if ctx.Pod != nil {
		namespace = ctx.Pod.PodNamespace
	}

	var sbomScope string
	if ctx.Attestation != nil {
		sbomScope = ctx.Attestation.Scope
	}

	return TemplateData{
		ContainerNames:    cNames,
		SbomScope:         sbomScope,
		ImageId:           ctx.Image.ImageID,
		ImageName:         ctx.Image.Image,
		ShortName:         shortName,
		Repository:        repository,
		Tag:               tag,
		Digest:            digest,
		ExplicitDigest:    explicitDigest,
		Platform:          ctx.Platform,
		Namespace:         namespace,
		PredefinedName:    predefinedName,
		PredefinedVersion: predefinedVersion,
	}
}

// renderTemplatedTags renders the tag templates, skipping empty results and templates that fail.
func (g *DependencyTrackTarget) renderTemplatedTags(ctx *target.TargetContext, projectName string, version string) []string {
	if len(g.parsedTagTemplates) == 0 {
		return nil
	}
	data := extractTemplateData(ctx, ctx.Containers, projectName, version)
	tags := make([]string, 0, len(g.parsedTagTemplates))
	for _, tmpl := range g.parsedTagTemplates {
		var buf bytes.Buffer
		if err := tmpl.Execute(&buf, data); err != nil {
			logrus.WithError(err).Warnf("Failed to render tag template for image '%s'", ctx.Image.ImageID)
			continue
		}
		if tag := strings.TrimSpace(buf.String()); tag != "" {
			tags = append(tags, tag)
		}
	}
	return tags
}

func createTemplate(templateName string, templateContent string) (*template.Template, error) {
	return template.New(templateName).Option("missingkey=error").Funcs(sprig.TxtFuncMap()).Parse(templateContent)
}

// getTemplatedNameAndVersion parses and executes a template string (used for dynamic pod annotations).
func (g *DependencyTrackTarget) getTemplatedNameAndVersion(ctx *target.TargetContext, templateContent string, containers []*kubernetes.ContainerInfo, predefinedName string, predefinedVersion string) (string, string, error) {
	if templateContent == "" {
		return predefinedName, predefinedVersion, nil
	}

	// Reuse pre-compiled template if it matches the global template configuration
	var tmpl *template.Template
	if templateContent == g.templateProjectName && g.parsedProjectTemplate != nil {
		tmpl = g.parsedProjectTemplate
	} else {
		var err error
		tmpl, err = createTemplate("NameTemplate", templateContent)
		if err != nil {
			return predefinedName, predefinedVersion, err
		}
	}

	return g.executeNameTemplate(ctx, tmpl, containers, predefinedName, predefinedVersion)
}

func (g *DependencyTrackTarget) executeNameTemplate(ctx *target.TargetContext, tmpl *template.Template, containers []*kubernetes.ContainerInfo, predefinedName string, predefinedVersion string) (string, string, error) {
	data := extractTemplateData(ctx, containers, predefinedName, predefinedVersion)

	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		return predefinedName, predefinedVersion, err
	}

	parsedValue := strings.TrimSpace(buf.String())
	if parsedValue == "" {
		return predefinedName, predefinedVersion, nil
	}

	name, version := getNameAndVersionFromString(parsedValue, ":")
	if name == "" {
		name = predefinedName
	}
	if version == "" {
		if predefinedVersion != "" {
			version = predefinedVersion
		} else {
			version = "latest"
		}
	}
	return name, version, nil
}

func (g *DependencyTrackTarget) getContainerNameAndVersion(foundProjectName string, foundVersion string, podAnnotationKey string, podAnnotationValue string, expectedAnnotationKey string, ctx *target.TargetContext) (bool, string, string, error) {
	// Match only exact pod-wide key ("<key>") or container-specific key ("<key>/<container>")
	if podAnnotationKey == expectedAnnotationKey || strings.HasPrefix(podAnnotationKey, expectedAnnotationKey+"/") {
		// Extract container name relative to expectedAnnotationKey so slashes inside expectedAnnotationKey do not break parsing
		containerName := strings.TrimPrefix(podAnnotationKey, expectedAnnotationKey)
		containerName = strings.TrimPrefix(containerName, "/")

		if podAnnotationValue != "" {
			var containers []*kubernetes.ContainerInfo
			if containerName == "" {
				containers = ctx.Containers
			} else {
				for _, c := range ctx.Containers {
					if containerName == c.Name {
						containers = []*kubernetes.ContainerInfo{c}
						break
					} else {
						logrus.Debugf("skipping container '%s' as not configured for annotation key '%s'", c.Name, expectedAnnotationKey)
					}
				}
			}
			if len(containers) > 0 {
				name, version, err := g.getTemplatedNameAndVersion(ctx, podAnnotationValue, containers, foundProjectName, foundVersion)
				if err != nil {
					return false, foundProjectName, foundVersion, err
				}

				logger := logrus.WithFields(logrus.Fields{
					"expectedAnnotation": expectedAnnotationKey,
					"podAnnotation":      podAnnotationKey,
					"container":          containerName,
					"name":               name,
					"version":            version,
				})

				if ctx.Attestation != nil {
					logger = logger.WithField("scope", ctx.Attestation.Scope)
				}
				logger.Info("Custom name annotation found")
				return true, name, version, nil
			}
		} else {
			return false, foundProjectName, foundVersion, fmt.Errorf("empty value for annotation '%s' in image '%s'", podAnnotationKey, ctx.Image.Image)
		}
	}
	return false, foundProjectName, foundVersion, nil
}

func (g *DependencyTrackTarget) LoadImages(ctx context.Context) ([]*target.TargetImage, error) {
	client, err := g.newClient(ctx)
	if err != nil {
		logrus.WithError(err).Errorf("failed to init dtrack client")
		return nil, err
	}

	// Publish only a complete inventory; a failed page must not replace the cache.
	projectMap := make(map[string]map[string]map[uuid.UUID]struct{})

	var (
		pageNumber = 1
		pageSize   = 50
	)

	images := make([]*target.TargetImage, 0)
	for {
		projectsPage, err := client.Project.GetAll(ctx, dtrack.PageOptions{
			PageNumber: pageNumber,
			PageSize:   pageSize,
		})
		if err != nil {
			logrus.Errorf("Could not load projects: %v", err)
			return nil, err
		}

		var imageId string

		for _, project := range projectsPage.Items {
			// When active-status management is enabled, inactive projects are not
			// returned so they neither appear as orphans on every cycle nor block
			// re-scanning of a rolled-back image.
			if g.manageProjectActiveStatus && !project.Active {
				continue
			}

			sbomOperatorPropFound := false
			imageRelatesToCluster := false
			imageId = ""
			platform := ""
			var namespaces []string

			if g.isPrefixMode() {
				imageRelatesToCluster = strings.HasPrefix(project.Name, g.k8sClusterId+"-")
			}

			podNsPrefix := podNamespaceTagKey + "="
			clusterPrefix := kubernetesCluster + "="
			rawImgPrefix := rawImageId + "="

			for _, tag := range project.Tags {
				if strings.HasPrefix(tag.Name, podNsPrefix) {
					namespaces = append(namespaces, strings.TrimPrefix(tag.Name, podNsPrefix))
				}

				if g.isTagMode() && strings.HasPrefix(tag.Name, clusterPrefix) {
					clusterId := strings.TrimPrefix(tag.Name, clusterPrefix)

					if g.isNamespaceMode() {
						ownClusterPrefix := g.k8sClusterId + "/"
						if strings.HasPrefix(clusterId, ownClusterPrefix) {
							imageRelatesToCluster = true
							ns := strings.TrimPrefix(clusterId, ownClusterPrefix)
							if ns != "" {
								namespaces = append(namespaces, ns)
							}

						}
					} else if clusterId == g.k8sClusterId {
						imageRelatesToCluster = true
					}
				}

				if tag.Name == sbomOperator {
					sbomOperatorPropFound = true
				}

				if strings.HasPrefix(tag.Name, rawImgPrefix) {
					imageId = strings.TrimPrefix(tag.Name, rawImgPrefix)
				}

				if strings.HasPrefix(tag.Name, platformTagKey+"=") {
					platform = strings.TrimPrefix(tag.Name, platformTagKey+"=")
				}
			}

			if imageRelatesToCluster && sbomOperatorPropFound && containsTag(project.Tags, sbomUploaded) {
				if !projectIdentityMatches(project.Tags, imageId, platform) {
					return nil, fmt.Errorf("Dependency-Track project %s:%s has missing or conflicting image and platform tags", project.Name, project.Version)
				}
				parsedPlatform, err := stereoscopeimage.NewPlatform(platform)
				if err != nil {
					return nil, fmt.Errorf("Dependency-Track project %s:%s has an invalid platform tag: %w", project.Name, project.Version, err)
				}
				platform = parsedPlatform.String()
				if !g.isNamespaceMode() && len(namespaces) == 0 {
					namespaces = []string{""}
				}

				seenNs := make(map[string]struct{}, len(namespaces))
				for _, ns := range namespaces {
					if _, dup := seenNs[ns]; dup {
						continue
					}
					seenNs[ns] = struct{}{}

					images = append(images, &target.TargetImage{
						RegistryImage: &libk8s.RegistryImage{ImageID: imageId},
						Platform:      platform,
						Namespace:     ns,
					})
					putProjectInMap(projectMap, ns, dtrackImageKey(imageId, platform), project.UUID)
				}
			}
		}

		if pageNumber*pageSize >= projectsPage.TotalCount {
			break
		}

		pageNumber++
	}

	g.imageProjectMap = projectMap
	return images, nil
}

func (g *DependencyTrackTarget) projectDeleted(project *dtrack.Project, img *target.TargetImage) {
	imageKey := dtrackImageKey(img.ImageID, img.Platform)
	nsMap, ok := g.imageProjectMap[imageKey]
	if !ok {
		return
	}
	// If Namespace is empty (e.g. prefix mode / non-namespace-aware),
	// remove the project UUID across all cached namespaces for this image.
	if img.Namespace == "" {
		for ns, projects := range nsMap {
			delete(projects, project.UUID)
			if len(projects) == 0 {
				delete(nsMap, ns)
			}
		}
		if len(nsMap) == 0 {
			delete(g.imageProjectMap, imageKey)
		}
		return
	}

	if projects, ok := nsMap[img.Namespace]; ok {
		delete(projects, project.UUID)
		if len(projects) == 0 {
			delete(nsMap, img.Namespace)
			if len(nsMap) == 0 {
				delete(g.imageProjectMap, imageKey)
			}
		}
	}
}

func (g *DependencyTrackTarget) removeOrDeactivate(ctx context.Context, images []*target.TargetImage, remove bool) error {
	if g.imageProjectMap == nil {
		_, err := g.LoadImages(ctx)
		if err != nil {
			return err
		}
	}

	client, err := g.newClient(ctx)
	if err != nil {
		logrus.WithError(err).Errorf("failed to init dtrack client")
		return err
	}

	var cleanupErrors []error
	for _, img := range images {
		imageKey := dtrackImageKey(img.ImageID, img.Platform)
		var projects map[uuid.UUID]struct{}
		if img.Namespace == "" {
			projects = make(map[uuid.UUID]struct{})
			for _, nsProjects := range g.imageProjectMap[imageKey] {
				for projectUUID := range nsProjects {
					projects[projectUUID] = struct{}{}
				}
			}
		} else {
			projects = g.imageProjectMap[imageKey][img.Namespace]
		}

		for projectUUID := range projects {
			if projectUUID == uuid.Nil {
				logrus.Warnf("No project found for imageID: %s", img.ImageID)
				continue
			}
			project, err := client.Project.Get(ctx, projectUUID)
			if err != nil {
				cleanupErrors = append(cleanupErrors, fmt.Errorf("load Dependency-Track project %s: %w", projectUUID, err))
				continue
			}

			// Guard against stale cleanup events during rolling updates of mutable versions (e.g. SNAPSHOT): if Dependency-Track already records a newer digest on this
			// project, drop only the stale in-memory mapping and leave the project active. Placed here (not in handleProjectDeactivation) so deactivateSiblingVersions
			// can still deactivate older sibling versions that carry their own raw-image-id.
			// The guard is skipped for projects shared with other clusters/namespaces (tag mode): raw-image-id is a single value that any of them
			// overwrites, so a mismatch does not prove that *this* deployment moved on and its own tags must still be cleaned up.
			if img.ImageID != "" && !g.isSharedWithOtherScope(&project, img) {
				if currentRawId := getRawImageId(project.Tags); currentRawId != "" && currentRawId != img.ImageID {
					logrus.Infof("Skipping cleanup of project '%s:%s' for image '%s' - already updated to '%s'", project.Name, project.Version, img.ImageID, currentRawId)
					g.projectDeleted(&project, img)
					continue
				}
			}

			if err := g.handleProjectDeactivation(ctx, client, &project, img, remove); err != nil {
				cleanupErrors = append(cleanupErrors, fmt.Errorf("clean up Dependency-Track project %s: %w", projectUUID, err))
			}
		}
	}

	return errors.Join(cleanupErrors...)
}

func (g *DependencyTrackTarget) Remove(ctx context.Context, images []*target.TargetImage) error {
	return g.removeOrDeactivate(ctx, images, true)
}

// Deactivate sets the given projects as inactive (and not latest) instead of
// deleting them, preserving them for version history. Only invoked when
// ShouldDeactivateOrphans returns true. All tags are kept.
func (g *DependencyTrackTarget) Deactivate(ctx context.Context, images []*target.TargetImage) error {
	return g.removeOrDeactivate(ctx, images, false)
}

func (g *DependencyTrackTarget) ShouldDeactivateOrphans() bool {
	return g.manageProjectActiveStatus
}

// deactivateSiblingVersions sets all other versions of the same project name
// under the same parent as inactive (and not latest), so that only the currently
// running version stays active. replacedAt is when the new version started running (creation time
// of its pod); it ends the deployment interval of the replaced versions. Zero means unknown.
func (g *DependencyTrackTarget) deactivateSiblingVersions(ctx context.Context, client *dtrack.Client, project *dtrack.Project, img *libk8s.RegistryImage, pod *kubernetes.PodInfo, replacedAt time.Time) {
	g.deactivateSiblingVersionsForPlatform(ctx, client, project, img, "", pod, replacedAt)
}

func (g *DependencyTrackTarget) deactivateSiblingVersionsForPlatform(ctx context.Context, client *dtrack.Client, project *dtrack.Project, img *libk8s.RegistryImage, platform string, pod *kubernetes.PodInfo, replacedAt time.Time) {
	if project.ParentRef == nil {
		return
	}

	siblings, err := client.Project.GetProjectsForName(ctx, project.Name, false, false)
	if err != nil {
		logrus.WithError(err).Errorf("Could not load sibling projects for name %s", project.Name)
		return
	}

	for _, sibling := range siblings {
		if sibling.UUID == project.UUID {
			continue
		}
		if sibling.ParentRef == nil || sibling.ParentRef.UUID != project.ParentRef.UUID {
			continue
		}
		if sibling.Version == project.Version {
			continue
		}
		if !sibling.Active {
			continue
		}
		_ = g.handleProjectDeactivation(ctx, client, &sibling, &target.TargetImage{RegistryImage: img, Platform: platform, Namespace: pod.PodNamespace, RemovedAt: replacedAt}, false)
	}
}

// isForbidden reports whether err is a Dependency-Track API error with HTTP status 403.
func isForbidden(err error) bool {
	var apiErr *dtrack.APIError
	if errors.As(err, &apiErr) {
		return apiErr.StatusCode == http.StatusForbidden
	}
	var apiErrVal dtrack.APIError
	return errors.As(err, &apiErrVal) && apiErrVal.StatusCode == http.StatusForbidden
}

func getNameAndVersionFromString(input string, delimiter string) (string, string) {
	parts := strings.SplitN(input, delimiter, 2)
	name := strings.TrimSpace(parts[0])
	version := ""
	if len(parts) == 2 {
		version = strings.TrimSpace(parts[1])
	}
	return name, version
}

func getContainerNameFromAnnotationKey(annotationKey string, delimiter string) string {
	parts := strings.Split(annotationKey, delimiter)
	containerName := ""
	if len(parts) == 2 {
		containerName = parts[1]
	}
	return containerName
}

func containsTag(tags []dtrack.Tag, tagString string) bool {
	for _, tag := range tags {
		if tag.Name == tagString {
			return true
		}
	}
	return false
}

func removeTag(tags []dtrack.Tag, tagString string) []dtrack.Tag {
	newTags := []dtrack.Tag{}
	for _, tag := range tags {
		if tag.Name != tagString {
			newTags = append(newTags, tag)
		}
	}
	return newTags
}

// getRawImageId returns the value of the first `raw-image-id=<id>` tag, or an
// empty string if none is present.
func getRawImageId(tags []dtrack.Tag) string {
	prefix := rawImageId + "="
	for _, tag := range tags {
		if strings.HasPrefix(tag.Name, prefix) {
			return strings.TrimPrefix(tag.Name, prefix)
		}
	}
	return ""
}

// rotateRawImageIdTag drops any existing `raw-image-id=*` tag(s) from the slice
// and appends a single `raw-image-id=<digest>` tag with the current digest. Used
// to keep the project's recorded digest in sync with the container that the
// operator just processed. See ProcessSbom for the rationale.
// changed reports whether the project was recorded with a different image before
// (the first existing raw-image-id tag differs); a project without such a tag is not "changed".
func rotateRawImageIdTag(tags []dtrack.Tag, currentImageID string) (rotated []dtrack.Tag, changed bool) {
	prefix := rawImageId + "="
	rotated = make([]dtrack.Tag, 0, len(tags)+1)
	previous := ""
	for _, tag := range tags {
		if strings.HasPrefix(tag.Name, prefix) {
			if previous == "" {
				previous = strings.TrimPrefix(tag.Name, prefix)
			}
			continue
		}
		rotated = append(rotated, tag)
	}
	changed = previous != "" && previous != currentImageID
	return append(rotated, dtrack.Tag{Name: prefix + currentImageID}), changed
}

func (g *DependencyTrackTarget) getRepoWithVersion(ctx *target.TargetContext, useShortName bool, k8sClusterId string) (string, string) {
	data := extractTemplateData(ctx, ctx.Containers, "", "")

	var projectName string
	//add Cluster prefix to projectName if prefix mode is set
	if g.isPrefixMode() {
		projectName = k8sClusterId + "-"
	}
	if useShortName {
		projectName += data.ShortName
	} else {
		projectName += data.Repository
	}
	if data.SbomScope != "" && data.SbomScope != oci.ScopeAll {
		projectName += "-" + data.SbomScope
	}

	// In default mode, keep tag-only images as-is and only append @<digest> when the
	// image reference explicitly specified both tag and digest. Template mode
	// (e.g. "{{.Repository}}:{{.Tag}}@{{.Digest}}") intentionally lets tag-only images opt in.
	version := data.Tag
	if data.ExplicitDigest && data.Tag != "" && data.Digest != "" {
		version = data.Tag + "@" + data.Digest
	}

	return projectName, version
}

// handleProjectDeactivation removes the current cluster tag in "tag" mode
// and persists the updated tags. If no other clusters are referencing the
// project anymore, it patches the project to be inactive (and not latest).
func (g *DependencyTrackTarget) handleProjectDeactivation(ctx context.Context, client *dtrack.Client, project *dtrack.Project, img *target.TargetImage, deleteProject bool) error {
	owned := g.ownsProjectInScope(project, img)
	if img.Platform == "" && !deleteProject {
		owned = containsTag(project.Tags, sbomOperator) && g.projectBelongsToCluster(project)
	}
	if !owned {
		logrus.Warnf("Skipping cleanup of Dependency-Track project '%s:%s' because ownership or platform identity could not be verified", project.Name, project.Version)
		return nil
	}

	podNsPrefix := podNamespaceTagKey + "="
	clusterPrefix := kubernetesCluster + "="

	expectedClusterId := g.k8sClusterId
	if g.isNamespaceMode() {
		expectedClusterId = g.k8sClusterId + "/" + img.Namespace
	}

	sameProjectInOtherNs := g.isStillUsedInOtherNamespace(project, img)

	// 1. Single-pass tag check & filtering
	isManaged := false
	tagsModified := false
	stillInUse := false
	filteredTags := make([]dtrack.Tag, 0, len(project.Tags))

	for _, tag := range project.Tags {
		if tag.Name == sbomOperator {
			isManaged = true
		}

		// Drop stale "namespace=<ns>" tag
		if img.Namespace != "" && tag.Name == podNsPrefix+img.Namespace {
			tagsModified = true
			logrus.Infof("Removing %s tag from project '%s:%s'", tag.Name, project.Name, project.Version)
			continue
		}

		// Drop or retain "kubernetes-cluster=" tags in tag mode
		if g.isTagMode() && strings.HasPrefix(tag.Name, clusterPrefix) {
			clusterId := strings.TrimPrefix(tag.Name, clusterPrefix)
			if !sameProjectInOtherNs && clusterId == expectedClusterId {
				tagsModified = true
				logrus.Infof("Removing %s tag from project '%s:%s'", tag.Name, project.Name, project.Version)
				continue
			}
			stillInUse = true
		}

		filteredTags = append(filteredTags, tag)
	}

	if !isManaged {
		return nil
	}

	// 2. Fast exit if the project is completely orphaned and should be deleted
	// (runs even if the project was already marked inactive in Dependency-Track)
	if !stillInUse && deleteProject {
		logrus.Infof("Deleting project '%s:%s' as it is not used by any other clusters", project.Name, project.Version)
		if err := client.Project.Delete(ctx, project.UUID); err != nil {
			logrus.WithError(err).Warnf("Project could not be deleted '%s:%s'", project.Name, project.Version)
			return err
		}
		g.projectDeleted(project, img)
		return nil
	}

	// 3. Close the stage deployment interval when this cluster/stage stops running the project,
	// even if other clusters still use the project (stillInUse == true). This happens before the
	// PATCH: if closing fails, the project stays active and tagged, so LoadImages reports it again
	// and the next cleanup retries. The other way round, an inactive project would be skipped by
	// LoadImages and its interval would stay open forever.
	if g.deploymentHistoryEnabled && (tagsModified || !stillInUse) && !sameProjectInOtherNs {
		if err := g.closeStageInterval(ctx, expectedClusterId, client, project, img.RemovedAt); err != nil {
			return err
		}
	}

	// 4. Persist tag and/or active status changes via a single minimal PATCH call.
	// Already-inactive projects without tag changes are skipped; already-inactive projects
	// with stale tags have their tags cleaned up while remaining inactive.
	shouldDeactivate := project.Active && !stillInUse
	if shouldDeactivate || tagsModified {
		patchReq := dtrack.Project{
			Active: project.Active && stillInUse,
		}
		if shouldDeactivate {
			logrus.Infof("Deactivating project '%s:%s' as it is not used by any other clusters", project.Name, project.Version)
			patchReq.IsLatest = dtrack.OptionalBoolOf(false)
		}
		if tagsModified {
			project.Tags = filteredTags
			patchReq.Tags = filteredTags
		}
		if _, err := client.Project.Patch(ctx, project.UUID, patchReq); err != nil {
			logrus.WithError(err).Warnf("Project '%s:%s' could not be patched", project.Name, project.Version)
			return err
		}
	}

	g.projectDeleted(project, img)
	return nil
}

func (g *DependencyTrackTarget) ownsProjectInScope(project *dtrack.Project, img *target.TargetImage) bool {
	if !containsTag(project.Tags, sbomOperator) || !projectIdentityMatches(project.Tags, img.ImageID, img.Platform) ||
		g.k8sClusterId == "" {
		return false
	}
	if g.isPrefixMode() {
		return strings.HasPrefix(project.Name, g.k8sClusterId+"-")
	}
	if !g.isTagMode() {
		return false
	}

	expectedClusterId := g.k8sClusterId
	if g.isNamespaceMode() {
		expectedClusterId += "/" + img.Namespace
	}
	if !containsTag(project.Tags, kubernetesCluster+"="+expectedClusterId) {
		return false
	}
	if !g.isNamespaceMode() && img.Namespace != "" &&
		!containsTag(project.Tags, podNamespaceTagKey+"="+img.Namespace) {
		return false
	}
	return true
}

// isSharedWithOtherScope reports whether the project is tagged for a cluster (or, in
// non-namespace tag mode, a namespace) other than the one img belongs to. Only tag modes
// can share a project between scopes; in prefix mode the cluster id is part of the name.
func (g *DependencyTrackTarget) isSharedWithOtherScope(project *dtrack.Project, img *target.TargetImage) bool {
	if !g.isTagMode() {
		return false
	}
	clusterPrefix := kubernetesCluster + "="
	podNsPrefix := podNamespaceTagKey + "="
	expectedClusterId := g.k8sClusterId
	if g.isNamespaceMode() {
		expectedClusterId = g.k8sClusterId + "/" + img.Namespace
	}
	for _, tag := range project.Tags {
		switch {
		case strings.HasPrefix(tag.Name, clusterPrefix):
			if strings.TrimPrefix(tag.Name, clusterPrefix) != expectedClusterId {
				return true
			}
		case !g.isNamespaceMode() && img.Namespace != "" && strings.HasPrefix(tag.Name, podNsPrefix):
			if strings.TrimPrefix(tag.Name, podNsPrefix) != img.Namespace {
				return true
			}
		}
	}
	return false
}

// isStillUsedInOtherNamespace checks if another namespace in the same cluster still uses this project.
func (g *DependencyTrackTarget) isStillUsedInOtherNamespace(project *dtrack.Project, img *target.TargetImage) bool {
	if !g.isTagMode() || g.isNamespaceMode() || img.Namespace == "" {
		return false
	}

	podNsPrefix := podNamespaceTagKey + "="
	for _, tag := range project.Tags {
		if strings.HasPrefix(tag.Name, podNsPrefix) && strings.TrimPrefix(tag.Name, podNsPrefix) != img.Namespace {
			return true
		}
	}

	for ns, nsImages := range g.imageProjectMap[dtrackImageKey(img.ImageID, img.Platform)] {
		if ns != img.Namespace {
			if _, exists := nsImages[project.UUID]; exists {
				return true
			}
		}
	}
	return false
}

// closeStageInterval closes the active ISO-8601 deployment timestamp interval for the current cluster.
// stoppedAt is when the project stopped running, if known; otherwise (or if it lies in the future)
// the current time is used.
func (g *DependencyTrackTarget) closeStageInterval(ctx context.Context, clusterId string, client *dtrack.Client, project *dtrack.Project, stoppedAt time.Time) error {
	if !g.deploymentHistoryEnabled {
		return nil
	}

	props, err := client.ProjectProperty.GetAll(ctx, project.UUID, dtrack.PageOptions{})
	if err != nil {
		logrus.WithError(err).Warnf("Project properties could not be fetched for project '%s:%s'", project.Name, project.Version)
		return err
	}

	if existingVal, ok := findProperty(props.Items, clusterId); ok {
		now := time.Now().UTC()
		if stoppedAt.IsZero() || stoppedAt.After(now) {
			stoppedAt = now
		}
		closedVal := CloseStageInterval(existingVal, stoppedAt)
		if err := g.upsertProjectProperty(
			ctx,
			client,
			project.UUID,
			props.Items,
			clusterId,
			closedVal,
			"ISO-8601 deployment intervals in stage "+clusterId,
		); err != nil {
			logrus.WithError(err).Warnf("Could not close deployment interval for project '%s:%s'", project.Name, project.Version)
			return err
		}
	}
	return nil
}

func (g *DependencyTrackTarget) IsNamespaceAware() bool {
	return !g.isPrefixMode()
}

// upsertProjectProperty creates a new ProjectProperty or updates its value if it already exists.
func (g *DependencyTrackTarget) upsertProjectProperty(
	ctx context.Context,
	client *dtrack.Client,
	projectUUID uuid.UUID,
	existingProps []dtrack.ProjectProperty,
	propName string,
	propValue string,
	description string,
) error {
	for _, p := range existingProps {
		if p.Group == deploymentTimestampGroup && p.Name == propName {
			if p.Value == propValue {
				return nil // Value is already up to date, no API call required
			}
			p.Value = propValue
			_, err := client.ProjectProperty.Update(ctx, projectUUID, p)
			return err
		}
	}

	_, err := client.ProjectProperty.Create(ctx, projectUUID, dtrack.ProjectProperty{
		Group:       deploymentTimestampGroup,
		Name:        propName,
		Value:       propValue,
		Type:        "STRING",
		Description: description,
	})
	return err
}

func findProperty(props []dtrack.ProjectProperty, propName string) (string, bool) {
	for _, p := range props {
		if p.Group == deploymentTimestampGroup && p.Name == propName && p.Value != "" {
			return p.Value, true
		}
	}
	return "", false
}

// syncStageIntervalProperty opens or updates the ISO-8601 deployment interval for the given stage.
// The decision (initial deployment, already active, rollback, restart within the gap tolerance)
// is made by OpenStageInterval purely from the stored intervals, so repeated calls from
// reconciliation, retries or a second namespace never change an already open interval.
func (g *DependencyTrackTarget) syncStageIntervalProperty(
	ctx context.Context,
	client *dtrack.Client,
	project dtrack.Project,
	clusterId string,
	releaseTimestamp time.Time,
	podTimestamp time.Time,
	imageChanged bool,
) error {
	if !g.deploymentHistoryEnabled {
		return nil
	}

	props, err := client.ProjectProperty.GetAll(ctx, project.UUID, dtrack.PageOptions{})
	if err != nil {
		logrus.WithError(err).Warnf("Failed to fetch properties for project '%s:%s'", project.Name, project.Version)
		return err
	}

	existingVal, _ := findProperty(props.Items, clusterId)
	newVal := OpenStageInterval(existingVal, OpenIntervalInput{ReleaseStart: releaseTimestamp, PodStart: podTimestamp, Now: time.Now().UTC(), GapTolerance: g.deploymentGapTolerance, ImageChanged: imageChanged})

	if err := g.upsertProjectProperty(
		ctx,
		client,
		project.UUID,
		props.Items,
		clusterId,
		newVal,
		"ISO-8601 deployment intervals in stage "+clusterId,
	); err != nil {
		logrus.WithError(err).Warnf("Could not sync deployment interval for project '%s:%s'", project.Name, project.Version)
		return err
	}
	return nil
}

// SupportedMediaTypes returns the SBOM media types accepted by Dependency-Track.
// The first element is used by the processor as the default conversion target.
func (g *DependencyTrackTarget) SupportedMediaTypes() []types.MediaType {
	return []types.MediaType{
		oci.CycloneDXJSONMediaType,
		oci.CycloneDXXMLMediaType,
	}
}
