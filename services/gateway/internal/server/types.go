package server

import "github.com/ai-guardrails/platform/services/gateway/internal/litellm"

type ChatCompletionRequest struct {
	Model       string                `json:"model"`
	Messages    []litellm.ChatMessage `json:"messages"`
	Temperature *float64              `json:"temperature,omitempty"`
	MaxTokens   *int                  `json:"max_tokens,omitempty"`
	Stream      bool                  `json:"stream,omitempty"`
	User        string                `json:"user,omitempty"`
}

type ChatCompletionResponse struct {
	ID        string                         `json:"id"`
	Object    string                         `json:"object"`
	Created   int64                          `json:"created"`
	Model     string                         `json:"model"`
	Choices   []litellm.ChatCompletionChoice `json:"choices"`
	Usage     litellm.Usage                  `json:"usage"`
	RequestID string                         `json:"request_id"`
}

type ModelInfo struct {
	ID      string `json:"id"`
	Object  string `json:"object"`
	Created int64  `json:"created"`
	OwnedBy string `json:"owned_by"`
}

type ModelListResponse struct {
	Object string      `json:"object"`
	Data   []ModelInfo `json:"data"`
}

type HealthStatus struct {
	Status string            `json:"status"`
	Checks map[string]string `json:"checks,omitempty"`
}
