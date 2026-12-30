package processor

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	dtrackclient "github.com/DependencyTrack/client-go"
	libk8s "github.com/ckotzbauer/libk8soci/pkg/kubernetes"
	"github.com/ckotzbauer/sbom-operator/internal"
	"github.com/ckotzbauer/sbom-operator/internal/syft"
	"github.com/ckotzbauer/sbom-operator/internal/target"
	"github.com/ckotzbauer/sbom-operator/internal/target/dtrack"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	_ "modernc.org/sqlite"
)

func TestPlatformPipelineScansAndUploadsSeparateSBOMs(t *testing.T) {
	original := internal.OperatorConfig
	t.Cleanup(func() { internal.OperatorConfig = original })
	internal.OperatorConfig = &internal.Config{InsecureHttpRegistry: true}

	registryServer := httptest.NewServer(registry.New(registry.Logger(log.New(io.Discard, "", 0))))
	defer registryServer.Close()
	makeImage := func(arch string) v1.Image {
		t.Helper()
		var data bytes.Buffer
		writer := tar.NewWriter(&data)
		files := map[string]string{
			"etc/os-release":       "NAME=Alpine Linux\nID=alpine\nVERSION_ID=3.19.0\n",
			"lib/apk/db/installed": fmt.Sprintf("P:fixture-%s\nV:1.0-r0\nA:%s\n\n", arch, arch),
		}
		for path, content := range files {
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
	fallback386, fallbackArm := makeImage("386"), makeImage("arm")
	amdConfig, err := amd.ConfigName()
	require.NoError(t, err)
	armConfig, err := arm.ConfigName()
	require.NoError(t, err)
	config386, err := fallback386.ConfigName()
	require.NoError(t, err)
	configArm32, err := fallbackArm.ConfigName()
	require.NoError(t, err)
	index := mutate.AppendManifests(empty.Index,
		mutate.IndexAddendum{Add: amd, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "amd64"}}},
		mutate.IndexAddendum{Add: arm, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "arm64"}}},
		mutate.IndexAddendum{Add: fallback386, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "386"}}},
		mutate.IndexAddendum{Add: fallbackArm, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "arm"}}},
	)
	ref, err := name.NewTag(strings.TrimPrefix(registryServer.URL, "http://")+"/sample:latest", name.Insecure)
	require.NoError(t, err)
	require.NoError(t, remote.WriteIndex(ref, index))
	indexDigest, err := index.Digest()
	require.NoError(t, err)
	imageID := ref.Context().Name() + "@" + indexDigest.String()

	t.Run("unique node platform without runtime evidence remains unprocessed", func(t *testing.T) {
		nativeIndex := mutate.AppendManifests(empty.Index,
			mutate.IndexAddendum{Add: amd, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "amd64"}}},
			mutate.IndexAddendum{Add: arm, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "arm64"}}},
		)
		nativeRef, err := name.NewTag(ref.Context().Name()+":native", name.Insecure)
		require.NoError(t, err)
		require.NoError(t, remote.WriteIndex(nativeRef, nativeIndex))
		nativeDigest, err := nativeIndex.Digest()
		require.NoError(t, err)
		pod := podWith("unverified", "app", ref.Context().Name()+"@"+nativeDigest.String())
		pod.Spec.Containers = []corev1.Container{{Name: "c1", Image: nativeRef.Name()}}
		kube, updated := fakeKubeClient(t, pod)
		tgt := &mockTarget{}
		p := &Processor{K8s: kube, sy: syft.New("cyclonedxjson", nil, "test", nil, false), Targets: []target.Target{tgt}, imageMap: make(map[string]*cachedImage)}
		info := kube.ExtractPodInfos(*pod)
		p.scanPod(info)
		require.Empty(t, tgt.processedImages)
		require.NotContains(t, updated[pod.Name].Annotations, annotationC1)
		_, err = kube.EnsurePodPlatform(context.Background(), &info)
		require.NoError(t, err)
		require.False(t, p.verifyInventoryPlatforms([]libk8s.PodInfo{info}))
	})

	projects := make(map[string]dtrackclient.Project)
	uploads := make(map[string]string)
	dt := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/api/v1/version" || r.URL.Path == "/api/version":
			_, _ = io.WriteString(w, `{"version":"5.2.3"}`)
		case r.URL.Path == "/api/v1/project/lookup":
			for _, project := range projects {
				if project.Name == r.URL.Query().Get("name") && project.Version == r.URL.Query().Get("version") {
					_ = json.NewEncoder(w).Encode(project)
					return
				}
			}
			w.WriteHeader(http.StatusNotFound)
		case r.URL.Path == "/api/v1/project" && (r.Method == http.MethodPut || r.Method == http.MethodPost):
			var project dtrackclient.Project
			require.NoError(t, json.NewDecoder(r.Body).Decode(&project))
			if r.Method == http.MethodPut {
				project.UUID = uuid.New()
			}
			projects[project.UUID.String()] = project
			_ = json.NewEncoder(w).Encode(project)
		case strings.HasPrefix(r.URL.Path, "/api/v1/project/") && r.Method == http.MethodGet:
			project, ok := projects[strings.TrimPrefix(r.URL.Path, "/api/v1/project/")]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(project)
		case r.URL.Path == "/api/v1/project" && r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode([]dtrackclient.Project{})
		case r.URL.Path == "/api/v1/bom":
			require.NoError(t, r.ParseMultipartForm(1<<20))
			uploads[r.FormValue("project")] = r.FormValue("bom")
			_, _ = io.WriteString(w, `{"token":"accepted"}`)
		case strings.HasPrefix(r.URL.Path, "/api/v1/event/token/"):
			_, _ = io.WriteString(w, `{"status":"COMPLETED"}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer dt.Close()
	targetDT := dtrack.NewDependencyTrackTarget(dt.URL, "fixture-key", "", "", "", "", "cluster", "tag", "", "", "", true, false, "", false)
	require.NoError(t, targetDT.ValidateConfig())
	require.NoError(t, targetDT.Initialize())

	amdPod := podWith("amd", "app", imageID)
	armPod := podWith("arm", "app", imageID)
	sharedPod := podWith("shared", "app", imageID)
	missingPod := podWith("missing", "app", imageID)
	missingPod.UID = types.UID("missing-pod-uid")
	missingPod.Status.ContainerStatuses[0].ContainerID = "containerd://" + strings.Repeat("a", 64)
	wrongPod := podWith("wrong", "app", imageID)
	mixedPod := podWith("mixed", "app", imageID, imageID)
	fallbackPod := podWith("fallback", "app", imageID, imageID)
	fallbackArmPod := podWith("fallback-arm", "app", imageID)
	armPod.Spec.NodeName = "worker-arm"
	fallbackArmPod.Spec.NodeName = "worker-arm"
	for _, pod := range []*corev1.Pod{amdPod, armPod, sharedPod, missingPod, wrongPod, fallbackArmPod} {
		pod.Spec.Containers = []corev1.Container{{Name: "c1", Image: ref.Name()}}
	}
	amdPod.Status.ContainerStatuses[0].Image = amdConfig.String()
	armPod.Status.ContainerStatuses[0].Image = armConfig.String()
	sharedPod.Status.ContainerStatuses[0].Image = amdConfig.String()
	missingPod.Status.ContainerStatuses[0].Image = ref.Name()
	wrongPod.Status.ContainerStatuses[0].Image = "sha256:" + strings.Repeat("d", 64)
	mixedPod.Spec.Containers = []corev1.Container{{Name: "c1", Image: ref.Name()}, {Name: "c2", Image: ref.Name()}}
	mixedPod.Status.ContainerStatuses[0].Image = amdConfig.String()
	mixedPod.Status.ContainerStatuses[1].Image = armConfig.String()
	fallbackPod.Spec.Containers = []corev1.Container{{Name: "c1", Image: ref.Name()}, {Name: "c2", Image: ref.Name()}}
	fallbackPod.Status.ContainerStatuses[0].Image = amdConfig.String()
	fallbackPod.Status.ContainerStatuses[1].Image = config386.String()
	fallbackArmPod.Status.ContainerStatuses[0].Image = configArm32.String()
	kube, updated := fakeKubeClient(t, amdPod, armPod, sharedPod, missingPod, wrongPod, mixedPod, fallbackPod, fallbackArmPod)
	p := &Processor{K8s: kube, sy: syft.New("cyclonedxjson", nil, "test", nil, false), Targets: []target.Target{targetDT}, imageMap: make(map[string]*cachedImage)}
	for _, entry := range []struct {
		pod      *corev1.Pod
		platform string
		config   string
	}{{amdPod, "linux/amd64", amdConfig.String()}, {armPod, "linux/arm64", armConfig.String()}, {sharedPod, "linux/amd64", amdConfig.String()}} {
		p.scanPod(kube.ExtractPodInfos(*entry.pod))
		require.Equal(t, imageID+"#"+entry.platform+"#config="+entry.config, updated[entry.pod.Name].Annotations[annotationC1])
	}
	p.scanPod(kube.ExtractPodInfos(*missingPod))
	p.scanPod(kube.ExtractPodInfos(*wrongPod))
	require.NotContains(t, updated[missingPod.Name].Annotations, annotationC1)
	require.NotContains(t, updated[wrongPod.Name].Annotations, annotationC1)

	denied := &fixtureNodeEvidence{err: fmt.Errorf("agent denied")}
	kube.SetNodeEvidenceResolver(denied)
	uploadsBeforeDenied := len(uploads)
	p.scanPod(kube.ExtractPodInfos(*missingPod))
	require.Equal(t, 1, denied.calls)
	require.Len(t, uploads, uploadsBeforeDenied)
	require.NotContains(t, updated[missingPod.Name].Annotations, annotationC1)
	missingInfo := kube.ExtractPodInfos(*missingPod)
	_, err = kube.EnsurePodPlatform(context.Background(), &missingInfo)
	require.NoError(t, err)
	require.False(t, p.verifyInventoryPlatforms([]libk8s.PodInfo{missingInfo}))
	require.Equal(t, 2, denied.calls)

	kube.SetNodeEvidenceResolver(&fixtureNodeEvidence{digest: amdConfig.String()})
	p.retryFailedPod(kube.ExtractPodInfos(*missingPod))
	require.Equal(t, imageID+"#linux/amd64#config="+amdConfig.String(), updated[missingPod.Name].Annotations[annotationC1])
	p.scanPod(kube.ExtractPodInfos(*mixedPod))
	require.Contains(t, updated[mixedPod.Name].Annotations, annotationC1)
	require.Equal(t, imageID+"#linux/arm64#config="+armConfig.String(), updated[mixedPod.Name].Annotations["ckotzbauer.sbom-operator.io/c2"])
	p.scanPod(kube.ExtractPodInfos(*fallbackPod))
	require.Equal(t, imageID+"#linux/amd64#config="+amdConfig.String(), updated[fallbackPod.Name].Annotations[annotationC1])
	require.Equal(t, imageID+"#linux/386#config="+config386.String(), updated[fallbackPod.Name].Annotations["ckotzbauer.sbom-operator.io/c2"])
	p.scanPod(kube.ExtractPodInfos(*fallbackArmPod))
	require.Equal(t, imageID+"#linux/arm#config="+configArm32.String(), updated[fallbackArmPod.Name].Annotations[annotationC1])
	internal.OperatorConfig.IgnoreAnnotations = true
	p.retryFailedPod(kube.ExtractPodInfos(*wrongPod))
	require.NotContains(t, updated[wrongPod.Name].Annotations, annotationC1)
	require.Len(t, projects, 4)
	require.Len(t, uploads, 4)
	for id, project := range projects {
		bom := uploads[id]
		require.NotEmpty(t, bom)
		switch {
		case strings.HasSuffix(project.Version, "linux-amd64"):
			require.Contains(t, bom, "fixture-amd64")
			require.NotContains(t, bom, "fixture-arm64")
		case strings.HasSuffix(project.Version, "linux-arm64"):
			require.Contains(t, bom, "fixture-arm64")
			require.NotContains(t, bom, "fixture-amd64")
		case strings.HasSuffix(project.Version, "linux-386"):
			require.Contains(t, bom, "fixture-386")
			require.NotContains(t, bom, "fixture-amd64")
		case strings.HasSuffix(project.Version, "linux-arm"):
			require.Contains(t, bom, "fixture-arm")
			require.NotContains(t, bom, "fixture-arm64")
		default:
			t.Fatalf("unexpected project version %q", project.Version)
		}

	}
}

type fixtureNodeEvidence struct {
	digest string
	err    error
	calls  int
}

func (f *fixtureNodeEvidence) Resolve(_ context.Context, _, _ string) (string, error) {
	f.calls++
	return f.digest, f.err
}
