package opa

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

type DecisionInput struct {
	RouteAllowed  bool `json:"route_allowed"`
	MandatoryOK   bool `json:"mandatory_ok"`
	BlockFindings int  `json:"block_findings"`
	MaskFindings  int  `json:"mask_findings"`
	MaskSupported bool `json:"mask_supported"`
}

type evaluateRequest struct {
	Input DecisionInput `json:"input"`
}

type evaluateResponse struct {
	Result string `json:"result"`
}

// Client calls OPA PDP over REST with fail-closed semantics.
type Client struct {
	baseURL    string
	timeout    time.Duration
	httpClient *http.Client
}

func NewClient(baseURL string, timeout time.Duration) *Client {
	return &Client{
		baseURL: strings.TrimRight(baseURL, "/"),
		timeout: timeout,
		httpClient: &http.Client{
			Timeout: timeout,
		},
	}
}

// Health verifies OPA readiness.
func (c *Client) Health(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/health", nil)
	if err != nil {
		return fmt.Errorf("build opa health request: %w", err)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("opa health request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("opa health returned status %d", resp.StatusCode)
	}
	return nil
}

// Evaluate queries package ai.guardrails decision and fails closed on any unexpected error or result.
func (c *Client) Evaluate(ctx context.Context, input DecisionInput) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	payload, err := json.Marshal(evaluateRequest{Input: input})
	if err != nil {
		return "", fmt.Errorf("marshal opa input: %w", err)
	}

	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		c.baseURL+"/v1/data/ai/guardrails/decision",
		bytes.NewReader(payload),
	)
	if err != nil {
		return "", fmt.Errorf("build opa request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("opa request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("opa returned HTTP %d", resp.StatusCode)
	}

	var parsed evaluateResponse
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return "", fmt.Errorf("decode opa response: %w", err)
	}

	switch parsed.Result {
	case "ALLOW", "MASK", "BLOCK":
		return parsed.Result, nil
	default:
		return "", fmt.Errorf("unexpected opa decision %q", parsed.Result)
	}
}
