package dtrack

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	dtrack "github.com/DependencyTrack/client-go"
	"github.com/google/uuid"
)

type pendingBOM struct {
	token       dtrack.BOMUploadToken
	since       time.Time
	failures    int
	nextAttempt time.Time
}

// Keep accepted uploads pending across retry ticks without sending the same BOM again.
func (g *DependencyTrackTarget) confirmPlatformBOM(ctx context.Context, client *dtrack.Client, httpClient *http.Client, project uuid.UUID, request dtrack.BOMUploadRequest) error {
	g.pendingMu.Lock()
	defer g.pendingMu.Unlock()

	if g.pendingBOMs == nil {
		g.pendingBOMs = make(map[uuid.UUID]pendingBOM)
	}
	now := time.Now()
	for id, pending := range g.pendingBOMs {
		if now.Sub(pending.since) > 24*time.Hour {
			delete(g.pendingBOMs, id)
		}
	}
	pending, exists := g.pendingBOMs[project]
	if exists && pending.token == "" && now.Before(pending.nextAttempt) {
		return fmt.Errorf("Dependency-Track processing failed for project %s; retry is delayed until %s", project, pending.nextAttempt.Format(time.RFC3339))
	}
	if !exists || pending.token == "" {
		token, err := client.BOM.PostBom(ctx, request)
		if err != nil {
			return fmt.Errorf("upload BOM for project %s: %w", project, err)
		}
		if token == "" {
			return fmt.Errorf("Dependency-Track returned no upload token for project %s", project)
		}
		pending.token, pending.since = token, now
		g.pendingBOMs[project] = pending
	}

	endpoint, err := client.BaseURL().Parse("api/v1/event/token/" + url.PathEscape(string(pending.token)))
	if err != nil {
		return fmt.Errorf("construct Dependency-Track event URL: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return fmt.Errorf("construct Dependency-Track event request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	// Authenticated transports must not forward their credentials to a redirect target.
	eventClient := *httpClient
	eventClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := eventClient.Do(req)
	if err != nil {
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			err = urlErr.Err
		}
		return fmt.Errorf("check Dependency-Track BOM processing for project %s: %w", project, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("check Dependency-Track BOM processing for project %s: HTTP %d", project, resp.StatusCode)
	}
	var result struct {
		Status *string `json:"status"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&result); err != nil {
		return fmt.Errorf("decode Dependency-Track BOM processing status for project %s: %w", project, err)
	}
	if result.Status == nil {
		return fmt.Errorf("Dependency-Track BOM processing status for project %s is unknown", project)
	}
	switch *result.Status {
	case "COMPLETED":
		return nil
	case "FAILED", "CANCELLED":
		pending.failures++
		delay := 5 * time.Minute
		for i := 1; i < pending.failures && delay < 6*time.Hour; i++ {
			delay *= 2
		}
		if delay > 6*time.Hour {
			delay = 6 * time.Hour
		}
		pending.token = ""
		pending.nextAttempt = now.Add(delay)
		g.pendingBOMs[project] = pending
		return fmt.Errorf("Dependency-Track processing failed for project %s; retry is delayed until %s", project, pending.nextAttempt.Format(time.RFC3339))
	case "PENDING", "RUNNING":
		return fmt.Errorf("Dependency-Track BOM processing for project %s is %s", project, *result.Status)
	default:
		return fmt.Errorf("Dependency-Track BOM processing status for project %s is unrecognized", project)
	}
}

func (g *DependencyTrackTarget) forgetPendingBOM(project uuid.UUID) {
	g.pendingMu.Lock()
	defer g.pendingMu.Unlock()
	delete(g.pendingBOMs, project)
}
