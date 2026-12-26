package configmap

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	libk8s "github.com/ckotzbauer/libk8soci/pkg/kubernetes"
	liboci "github.com/ckotzbauer/libk8soci/pkg/oci"
	"github.com/ckotzbauer/sbom-operator/internal/kubernetes"
	"github.com/ckotzbauer/sbom-operator/internal/oci"
	"github.com/ckotzbauer/sbom-operator/internal/target"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8s "k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

func TestConfigMapsSeparatePlatformsAndUpdateExistingPod(t *testing.T) {
	maps := make(map[string]corev1.ConfigMap)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		parts := strings.Split(r.URL.Path, "/")
		name := parts[len(parts)-1]
		switch {
		case r.URL.Path == "/api/v1/configmaps" && r.Method == http.MethodGet:
			list := corev1.ConfigMapList{}
			for _, cm := range maps {
				list.Items = append(list.Items, cm)
			}
			_ = json.NewEncoder(w).Encode(list)
		case r.Method == http.MethodPost:
			var cm corev1.ConfigMap
			_ = json.NewDecoder(r.Body).Decode(&cm)
			if _, exists := maps[cm.Name]; exists {
				w.WriteHeader(http.StatusConflict)
				_ = json.NewEncoder(w).Encode(metav1.Status{Reason: metav1.StatusReasonAlreadyExists, Code: http.StatusConflict})
				return
			}
			maps[cm.Name] = cm
			_ = json.NewEncoder(w).Encode(cm)
		case r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode(maps[name])
		case r.Method == http.MethodPut:
			var cm corev1.ConfigMap
			_ = json.NewDecoder(r.Body).Decode(&cm)
			maps[name] = cm
			_ = json.NewEncoder(w).Encode(cm)
		case r.Method == http.MethodDelete:
			delete(maps, name)
			_ = json.NewEncoder(w).Encode(metav1.Status{Status: "Success"})
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer server.Close()

	client, err := k8s.NewForConfig(&rest.Config{Host: server.URL, ContentConfig: rest.ContentConfig{ContentType: "application/json"}})
	require.NoError(t, err)
	g := NewConfigMapTarget(&kubernetes.KubeClient{Client: &libk8s.KubeClient{Client: client}})
	img := &liboci.RegistryImage{ImageID: "repo@sha256:abc"}
	write := func(pod, platform, sbom string) {
		err := g.ProcessSbom(context.Background(), &target.TargetContext{
			Image: img, Platform: platform, Pod: &libk8s.PodInfo{PodName: pod, PodNamespace: "prod"},
			Containers: []*libk8s.ContainerInfo{{Name: "app"}}, Attestation: &oci.AttestationSbom{Sbom: sbom},
		})
		require.NoError(t, err)
	}
	write("pod-a", "linux/amd64", "amd64")
	write("pod-b", "linux/arm64", "arm64")
	write("pod-a", "linux/amd64", "new-amd64")
	images, err := g.LoadImages(context.Background())
	require.NoError(t, err)
	require.Len(t, images, 2)

	require.NoError(t, g.Remove(context.Background(), []*target.TargetImage{
		{RegistryImage: img, Platform: "linux/arm64", Namespace: "prod"},
	}))
	assert.Contains(t, maps, "pod-a-app")
	assert.NotContains(t, maps, "pod-b-app")
	assert.Equal(t, "linux/amd64", maps["pod-a-app"].Annotations["ckotzbauer.sbom-operator.io/platform"])
}
