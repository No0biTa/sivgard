package guardrails

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

var ErrUnavailable = errors.New("guardrails security service unavailable")

type Segment struct {
	ID   string `json:"id"`
	Role string `json:"role"`
	Text string `json:"text"`
}

type ScannerOverride struct {
	ScannerID string  `json:"scanner_id"`
	Enabled   bool    `json:"enabled"`
	Required  bool    `json:"required"`
	Threshold float64 `json:"threshold"`
	TimeoutMS int     `json:"timeout_ms"`
}

type CustomRule struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Direction string `json:"direction"`
	MatchType string `json:"match_type"`
	Pattern   string `json:"pattern"`
	Category  string `json:"category"`
	Action    string `json:"action"`
	Severity  string `json:"severity"`
}

type InspectRequest struct {
	RequestID        string            `json:"request_id"`
	TenantID         string            `json:"tenant_id"`
	ApplicationID    string            `json:"application_id"`
	PolicyVersion    string            `json:"policy_version"`
	ModelAlias       string            `json:"model_alias"`
	Profile          string            `json:"profile"`
	Segments         []Segment         `json:"segments"`
	DeadlineMS       int               `json:"deadline_ms,omitempty"`
	ScannerOverrides []ScannerOverride `json:"scanner_overrides,omitempty"`
	CustomRules      []CustomRule      `json:"custom_rules,omitempty"`
}

type Finding struct {
	SegmentID  string  `json:"segment_id"`
	Start      int     `json:"start"`
	End        int     `json:"end"`
	Category   string  `json:"category"`
	Severity   string  `json:"severity"`
	Scanner    string  `json:"scanner"`
	Confidence float64 `json:"confidence"`
}

type InspectResponse struct {
	Decision          string    `json:"decision"`
	PolicyVersion     string    `json:"policy_version"`
	Findings          []Finding `json:"findings"`
	SanitizedSegments []Segment `json:"sanitized_segments"`
	MandatoryOK       bool      `json:"mandatory_ok"`
	DurationMS        int       `json:"duration_ms"`
}

// Client calls the internal Security Plane Guardrails service with fail-closed semantics.
type Client struct {
	baseURL       string
	internalToken string
	timeout       time.Duration
	httpClient    *http.Client
}

func NewClient(baseURL, internalToken string, timeout time.Duration) *Client {
	return &Client{
		baseURL:       strings.TrimRight(baseURL, "/"),
		internalToken: internalToken,
		timeout:       timeout,
		httpClient: &http.Client{
			Timeout: timeout,
		},
	}
}

func (c *Client) Health(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/readyz", nil)
	if err != nil {
		return fmt.Errorf("%w: build health request: %v", ErrUnavailable, err)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("%w: health request failed", ErrUnavailable)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: readyz status %d", ErrUnavailable, resp.StatusCode)
	}
	return nil
}

func (c *Client) InspectInput(ctx context.Context, reqBody InspectRequest) (*InspectResponse, error) {
	return c.inspect(ctx, "/internal/v1/inspect/input", reqBody)
}

func (c *Client) InspectOutput(ctx context.Context, reqBody InspectRequest) (*InspectResponse, error) {
	return c.inspect(ctx, "/internal/v1/inspect/output", reqBody)
}

func (c *Client) inspect(ctx context.Context, path string, reqBody InspectRequest) (*InspectResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	if reqBody.DeadlineMS <= 0 {
		ms := int(c.timeout.Milliseconds())
		if ms < 50 {
			ms = 50
		}
		if ms > 30000 {
			ms = 30000
		}
		reqBody.DeadlineMS = ms
	}

	payload, err := json.Marshal(reqBody)
	if err != nil {
		return nil, fmt.Errorf("%w: marshal request: %v", ErrUnavailable, err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("%w: build request: %v", ErrUnavailable, err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.internalToken)
	if reqBody.RequestID != "" {
		req.Header.Set("X-Request-ID", reqBody.RequestID)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: transport failure", ErrUnavailable)
	}
	defer resp.Body.Close()

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return nil, fmt.Errorf("%w: read body", ErrUnavailable)
	}

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: status %d", ErrUnavailable, resp.StatusCode)
	}

	var parsed InspectResponse
	if err := json.Unmarshal(bodyBytes, &parsed); err != nil {
		return nil, fmt.Errorf("%w: invalid json", ErrUnavailable)
	}
	if !parsed.MandatoryOK {
		return nil, fmt.Errorf("%w: mandatory_ok=false", ErrUnavailable)
	}
	switch parsed.Decision {
	case "ALLOW", "MASK", "BLOCK":
		return &parsed, nil
	default:
		return nil, fmt.Errorf("%w: unknown decision %q", ErrUnavailable, parsed.Decision)
	}
}
