package dtrack

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	dtrack "github.com/DependencyTrack/client-go"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestBOMStatusDoesNotFollowRedirect(t *testing.T) {
	redirected := false
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirected = true
	}))
	defer destination.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/version", "/api/version":
			_, _ = w.Write([]byte(`{"version":"5.2.3"}`))
		case "/api/v1/bom":
			_, _ = w.Write([]byte(`{"token":"test-token"}`))
		case "/api/v1/event/token/test-token":
			http.Redirect(w, r, destination.URL, http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	g := NewDependencyTrackTarget(server.URL, "key", "", "", "", "", "cluster", "tag", "", "", "", true, false, "", false)
	require.NoError(t, g.Initialize())
	client, httpClient, err := g.newClientWithHTTP(context.Background())
	require.NoError(t, err)
	project := uuid.New()
	err = g.confirmPlatformBOM(context.Background(), client, httpClient, project,
		dtrack.BOMUploadRequest{ProjectUUID: &project, BOM: `{}`})
	require.ErrorContains(t, err, "HTTP 302")
	require.False(t, redirected)
}
