package litellm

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

var (
	ErrProviderError    = errors.New("upstream provider error")
	ErrDeadlineExceeded = errors.New("request deadline exceeded")
)

type ChatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type ChatCompletionRequest struct {
	Model       string        `json:"model"`
	Messages    []ChatMessage `json:"messages"`
	Temperature *float64      `json:"temperature,omitempty"`
	MaxTokens   *int          `json:"max_tokens,omitempty"`
	Stream      bool          `json:"stream,omitempty"`
	User        string        `json:"user,omitempty"`
}

type ChatCompletionChoice struct {
	Index        int         `json:"index"`
	Message      ChatMessage `json:"message"`
	FinishReason string      `json:"finish_reason"`
}

type Usage struct {
	PromptTokens     int `json:"prompt_tokens"`
	CompletionTokens int `json:"completion_tokens"`
	TotalTokens      int `json:"total_tokens"`
}

type ChatCompletionResponse struct {
	ID      string                 `json:"id"`
	Object  string                 `json:"object"`
	Created int64                  `json:"created"`
	Model   string                 `json:"model"`
	Choices []ChatCompletionChoice `json:"choices"`
	Usage   Usage                  `json:"usage"`
}

// Client forwards sanitized inference requests to LiteLLM without logging message content.
type Client struct {
	baseURL    string
	masterKey  string
	httpClient *http.Client
}

func NewClient(baseURL, masterKey string, timeout time.Duration) *Client {
	return &Client{
		baseURL:   strings.TrimRight(baseURL, "/"),
		masterKey: masterKey,
		httpClient: &http.Client{
			Timeout: timeout,
		},
	}
}

func (c *Client) ChatCompletions(ctx context.Context, requestID string, reqBody ChatCompletionRequest) (*ChatCompletionResponse, int, error) {
	payload, err := json.Marshal(reqBody)
	if err != nil {
		return nil, http.StatusBadRequest, fmt.Errorf("marshal litellm request: %w", err)
	}

	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		c.baseURL+"/v1/chat/completions",
		bytes.NewReader(payload),
	)
	if err != nil {
		return nil, http.StatusBadGateway, fmt.Errorf("%w: build request: %v", ErrProviderError, err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.masterKey)
	if requestID != "" {
		req.Header.Set("X-Request-ID", requestID)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, http.StatusGatewayTimeout, ErrDeadlineExceeded
		}
		return nil, http.StatusBadGateway, fmt.Errorf("%w: transport failure", ErrProviderError)
	}
	defer resp.Body.Close()

	// Drain bounded body without leaking raw upstream details to callers
	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return nil, http.StatusBadGateway, fmt.Errorf("%w: read body", ErrProviderError)
	}

	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode == http.StatusGatewayTimeout {
			return nil, http.StatusGatewayTimeout, ErrDeadlineExceeded
		}
		return nil, http.StatusBadGateway, fmt.Errorf("%w: upstream status %d", ErrProviderError, resp.StatusCode)
	}

	var parsed ChatCompletionResponse
	if err := json.Unmarshal(bodyBytes, &parsed); err != nil {
		return nil, http.StatusBadGateway, fmt.Errorf("%w: invalid json", ErrProviderError)
	}
	if len(parsed.Choices) == 0 {
		return nil, http.StatusBadGateway, fmt.Errorf("%w: empty choices", ErrProviderError)
	}
	return &parsed, http.StatusOK, nil
}
