package providers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ai-guardrails/platform/services/gateway/internal/litellm"
)

// Target describes a dynamic LLM provider route stored in PostgreSQL.
type Target struct {
	ProviderSlug     string
	ProviderType     string
	BaseURL          string
	UpstreamModel    string
	AuthType         string
	AuthHeader       string
	APIVersion       string
	ExtraHeaders     map[string]string
	SecretCiphertext string
	SecretRef        string
}

// CallResult carries the normalized OpenAI-style response together with the sanitized wire request JSON sent.
type CallResult struct {
	Response        *litellm.ChatCompletionResponse
	HTTPStatus      int
	WireRequestJSON []byte
	ErrorDetail     string
}

// Router dispatches sanitized chat requests directly to any configured LLM provider protocol.
type Router struct {
	masterKey  string
	httpClient *http.Client
}

func NewRouter(masterKey string, timeout time.Duration) *Router {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	return &Router{
		masterKey:  masterKey,
		httpClient: &http.Client{Timeout: timeout},
	}
}

func normalizeProviderType(pt string) string {
	switch strings.ToLower(strings.TrimSpace(pt)) {
	case "", "openai", "openai-compatible", "openai_compatible":
		return "openai_compatible"
	case "anthropic":
		return "anthropic"
	case "gemini", "google_gemini":
		return "gemini"
	case "azure", "azure_openai", "azure-openai":
		return "azure_openai"
	case "ollama":
		return "ollama"
	case "litellm", "litellm_proxy":
		return "litellm_proxy"
	default:
		return strings.ToLower(strings.TrimSpace(pt))
	}
}

func (r *Router) ChatCompletions(ctx context.Context, requestID string, target Target, req litellm.ChatCompletionRequest) (*CallResult, error) {
	ptype := normalizeProviderType(target.ProviderType)
	result := &CallResult{}

	secret, err := ResolveSecret(target.AuthType, target.SecretCiphertext, target.SecretRef, r.masterKey)
	if err != nil {
		result.HTTPStatus = http.StatusBadGateway
		result.ErrorDetail = err.Error()
		return result, fmt.Errorf("%w: %s", litellm.ErrProviderError, err.Error())
	}

	endpoint, wirePayload, headers, err := buildProviderRequest(ptype, target, req, secret)
	if err != nil {
		result.HTTPStatus = http.StatusBadGateway
		result.ErrorDetail = err.Error()
		return result, fmt.Errorf("%w: %v", litellm.ErrProviderError, err)
	}
	result.WireRequestJSON = wirePayload

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(wirePayload))
	if err != nil {
		result.HTTPStatus = http.StatusBadGateway
		result.ErrorDetail = "invalid provider URL configuration"
		return result, fmt.Errorf("%w: build request", litellm.ErrProviderError)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		httpReq.Header.Set(k, v)
	}
	if requestID != "" {
		httpReq.Header.Set("X-Request-ID", requestID)
	}

	resp, err := r.httpClient.Do(httpReq)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			result.HTTPStatus = http.StatusGatewayTimeout
			result.ErrorDetail = "upstream provider request timed out"
			return result, litellm.ErrDeadlineExceeded
		}
		result.HTTPStatus = http.StatusBadGateway
		result.ErrorDetail = "upstream transport error"
		return result, fmt.Errorf("%w: transport failure", litellm.ErrProviderError)
	}
	defer resp.Body.Close()

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		result.HTTPStatus = http.StatusBadGateway
		result.ErrorDetail = "failed reading upstream response body"
		return result, fmt.Errorf("%w: read body", litellm.ErrProviderError)
	}
	result.HTTPStatus = resp.StatusCode

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		result.ErrorDetail = summarizeUpstreamError(resp.StatusCode, bodyBytes)
		if resp.StatusCode == http.StatusGatewayTimeout {
			return result, litellm.ErrDeadlineExceeded
		}
		return result, fmt.Errorf("%w: upstream status %d", litellm.ErrProviderError, resp.StatusCode)
	}

	parsed, err := parseProviderResponse(ptype, target, req.Model, bodyBytes)
	if err != nil {
		result.ErrorDetail = err.Error()
		return result, fmt.Errorf("%w: %v", litellm.ErrProviderError, err)
	}
	result.Response = parsed
	return result, nil
}

func buildProviderRequest(ptype string, target Target, req litellm.ChatCompletionRequest, secret string) (string, []byte, map[string]string, error) {
	headers := make(map[string]string)
	for k, v := range target.ExtraHeaders {
		if strings.TrimSpace(k) != "" {
			headers[k] = v
		}
	}

	model := strings.TrimSpace(target.UpstreamModel)
	if model == "" {
		model = req.Model
	}

	switch ptype {
	case "anthropic":
		endpoint := appendPathIfMissing(target.BaseURL, "/messages", "/v1/messages")
		applyAuthHeader(headers, target.AuthType, target.AuthHeader, secret, "x-api-key")
		ver := strings.TrimSpace(target.APIVersion)
		if ver == "" {
			ver = "2023-06-01"
		}
		headers["anthropic-version"] = ver

		model = strings.TrimPrefix(model, "anthropic/")
		var systemParts []string
		msgs := make([]map[string]string, 0, len(req.Messages))
		for _, m := range req.Messages {
			if m.Role == "system" {
				systemParts = append(systemParts, m.Content)
				continue
			}
			role := m.Role
			if role != "assistant" {
				role = "user"
			}
			msgs = append(msgs, map[string]string{"role": role, "content": m.Content})
		}
		maxTokens := 1024
		if req.MaxTokens != nil && *req.MaxTokens > 0 {
			maxTokens = *req.MaxTokens
		}
		body := map[string]any{
			"model":      model,
			"max_tokens": maxTokens,
			"messages":   msgs,
		}
		if len(systemParts) > 0 {
			body["system"] = strings.Join(systemParts, "\n")
		}
		if req.Temperature != nil {
			body["temperature"] = *req.Temperature
		}
		payload, err := json.Marshal(body)
		return endpoint, payload, headers, err

	case "gemini":
		model = strings.TrimPrefix(model, "gemini/")
		model = strings.TrimPrefix(model, "models/")
		endpoint := buildGeminiEndpoint(target.BaseURL, model)
		applyAuthHeader(headers, target.AuthType, target.AuthHeader, secret, "x-goog-api-key")

		var systemParts []map[string]string
		contents := make([]map[string]any, 0, len(req.Messages))
		for _, m := range req.Messages {
			if m.Role == "system" {
				systemParts = append(systemParts, map[string]string{"text": m.Content})
				continue
			}
			role := "user"
			if m.Role == "assistant" || m.Role == "model" {
				role = "model"
			}
			contents = append(contents, map[string]any{
				"role":  role,
				"parts": []map[string]string{{"text": m.Content}},
			})
		}
		body := map[string]any{"contents": contents}
		if len(systemParts) > 0 {
			body["systemInstruction"] = map[string]any{"parts": systemParts}
		}
		genCfg := map[string]any{}
		if req.Temperature != nil {
			genCfg["temperature"] = *req.Temperature
		}
		if req.MaxTokens != nil && *req.MaxTokens > 0 {
			genCfg["maxOutputTokens"] = *req.MaxTokens
		}
		if len(genCfg) > 0 {
			body["generationConfig"] = genCfg
		}
		payload, err := json.Marshal(body)
		return endpoint, payload, headers, err

	case "azure_openai":
		apiVer := strings.TrimSpace(target.APIVersion)
		if apiVer == "" {
			apiVer = "2024-06-01"
		}
		endpoint := buildAzureEndpoint(target.BaseURL, model, apiVer)
		authDefault := "api-key"
		if strings.EqualFold(target.AuthType, "bearer") {
			authDefault = "Authorization"
		}
		if target.AuthType == "" {
			applyAuthHeader(headers, "api_key_header", target.AuthHeader, secret, authDefault)
		} else {
			applyAuthHeader(headers, target.AuthType, target.AuthHeader, secret, authDefault)
		}
		outReq := req
		outReq.Model = model
		outReq.Stream = false
		payload, err := json.Marshal(outReq)
		return endpoint, payload, headers, err

	case "ollama":
		endpoint := appendPathIfMissing(target.BaseURL, "/api/chat", "/api/chat")
		applyAuthHeader(headers, target.AuthType, target.AuthHeader, secret, "Authorization")
		model = strings.TrimPrefix(model, "ollama/")
		body := map[string]any{
			"model":    model,
			"messages": req.Messages,
			"stream":   false,
		}
		opts := map[string]any{}
		if req.Temperature != nil {
			opts["temperature"] = *req.Temperature
		}
		if req.MaxTokens != nil && *req.MaxTokens > 0 {
			opts["num_predict"] = *req.MaxTokens
		}
		if len(opts) > 0 {
			body["options"] = opts
		}
		payload, err := json.Marshal(body)
		return endpoint, payload, headers, err

	default: // openai_compatible
		endpoint := appendPathIfMissing(target.BaseURL, "/chat/completions", "/v1/chat/completions")
		applyAuthHeader(headers, target.AuthType, target.AuthHeader, secret, "Authorization")
		outReq := req
		outReq.Model = strings.TrimPrefix(model, "openai/")
		outReq.Stream = false
		payload, err := json.Marshal(outReq)
		return endpoint, payload, headers, err
	}
}

func applyAuthHeader(headers map[string]string, authType, authHeader, secret, defaultHeader string) {
	if strings.EqualFold(strings.TrimSpace(authType), "none") || secret == "" {
		return
	}
	h := strings.TrimSpace(authHeader)
	switch strings.ToLower(strings.TrimSpace(authType)) {
	case "api_key_header", "custom_header":
		if h == "" {
			h = defaultHeader
		}
		headers[h] = secret
	default: // bearer or default
		if defaultHeader == "x-api-key" || defaultHeader == "x-goog-api-key" || defaultHeader == "api-key" {
			if h == "" {
				h = defaultHeader
			}
			headers[h] = secret
			return
		}
		if h == "" || strings.EqualFold(h, "Authorization") {
			headers["Authorization"] = "Bearer " + secret
		} else {
			headers[h] = secret
		}
	}
}

func appendPathIfMissing(baseURL, suffixWithExistingPath, suffixIfRoot string) string {
	trimmed := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if strings.HasSuffix(trimmed, suffixWithExistingPath) {
		return trimmed
	}
	u, err := url.Parse(trimmed)
	if err == nil && u.Path != "" && u.Path != "/" {
		return trimmed + suffixWithExistingPath
	}
	return trimmed + suffixIfRoot
}

func buildGeminiEndpoint(baseURL, model string) string {
	trimmed := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if strings.Contains(trimmed, ":generateContent") {
		return trimmed
	}
	u, err := url.Parse(trimmed)
	if err == nil && (u.Path == "" || u.Path == "/") {
		trimmed += "/v1beta"
	}
	return trimmed + "/models/" + url.PathEscape(model) + ":generateContent"
}

func buildAzureEndpoint(baseURL, deployment, apiVersion string) string {
	trimmed := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if strings.Contains(trimmed, "/chat/completions") {
		if apiVersion != "" && !strings.Contains(trimmed, "api-version=") {
			sep := "?"
			if strings.Contains(trimmed, "?") {
				sep = "&"
			}
			return trimmed + sep + "api-version=" + url.QueryEscape(apiVersion)
		}
		return trimmed
	}
	return trimmed + "/openai/deployments/" + url.PathEscape(deployment) + "/chat/completions?api-version=" + url.QueryEscape(apiVersion)
}

func parseProviderResponse(ptype string, target Target, alias string, bodyBytes []byte) (*litellm.ChatCompletionResponse, error) {
	switch ptype {
	case "anthropic":
		var raw struct {
			ID         string `json:"id"`
			Model      string `json:"model"`
			StopReason string `json:"stop_reason"`
			Content    []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
			Usage struct {
				InputTokens  int `json:"input_tokens"`
				OutputTokens int `json:"output_tokens"`
			} `json:"usage"`
		}
		if err := json.Unmarshal(bodyBytes, &raw); err != nil {
			return nil, errors.New("invalid anthropic json response")
		}
		var parts []string
		for _, c := range raw.Content {
			if c.Text != "" {
				parts = append(parts, c.Text)
			}
		}
		finish := raw.StopReason
		if finish == "" || finish == "end_turn" {
			finish = "stop"
		}
		modelName := raw.Model
		if modelName == "" {
			modelName = alias
		}
		return &litellm.ChatCompletionResponse{
			ID:      raw.ID,
			Object:  "chat.completion",
			Created: time.Now().Unix(),
			Model:   modelName,
			Choices: []litellm.ChatCompletionChoice{
				{
					Index:        0,
					Message:      litellm.ChatMessage{Role: "assistant", Content: strings.Join(parts, "\n")},
					FinishReason: finish,
				},
			},
			Usage: litellm.Usage{
				PromptTokens:     raw.Usage.InputTokens,
				CompletionTokens: raw.Usage.OutputTokens,
				TotalTokens:      raw.Usage.InputTokens + raw.Usage.OutputTokens,
			},
		}, nil

	case "gemini":
		var raw struct {
			Candidates []struct {
				Content struct {
					Parts []struct {
						Text string `json:"text"`
					} `json:"parts"`
				} `json:"content"`
				FinishReason string `json:"finishReason"`
			} `json:"candidates"`
			UsageMetadata struct {
				PromptTokenCount     int `json:"promptTokenCount"`
				CandidatesTokenCount int `json:"candidatesTokenCount"`
				TotalTokenCount      int `json:"totalTokenCount"`
			} `json:"usageMetadata"`
		}
		if err := json.Unmarshal(bodyBytes, &raw); err != nil {
			return nil, errors.New("invalid gemini json response")
		}
		if len(raw.Candidates) == 0 {
			return nil, errors.New("gemini returned empty candidates")
		}
		var parts []string
		for _, p := range raw.Candidates[0].Content.Parts {
			if p.Text != "" {
				parts = append(parts, p.Text)
			}
		}
		finish := strings.ToLower(raw.Candidates[0].FinishReason)
		if finish == "" {
			finish = "stop"
		}
		total := raw.UsageMetadata.TotalTokenCount
		if total == 0 {
			total = raw.UsageMetadata.PromptTokenCount + raw.UsageMetadata.CandidatesTokenCount
		}
		return &litellm.ChatCompletionResponse{
			ID:      "gemini-" + target.ProviderSlug,
			Object:  "chat.completion",
			Created: time.Now().Unix(),
			Model:   alias,
			Choices: []litellm.ChatCompletionChoice{
				{
					Index:        0,
					Message:      litellm.ChatMessage{Role: "assistant", Content: strings.Join(parts, "")},
					FinishReason: finish,
				},
			},
			Usage: litellm.Usage{
				PromptTokens:     raw.UsageMetadata.PromptTokenCount,
				CompletionTokens: raw.UsageMetadata.CandidatesTokenCount,
				TotalTokens:      total,
			},
		}, nil

	case "ollama":
		var raw struct {
			Model           string `json:"model"`
			DoneReason      string `json:"done_reason"`
			PromptEvalCount int    `json:"prompt_eval_count"`
			EvalCount       int    `json:"eval_count"`
			Message         struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"message"`
		}
		if err := json.Unmarshal(bodyBytes, &raw); err != nil {
			return nil, errors.New("invalid ollama json response")
		}
		finish := raw.DoneReason
		if finish == "" {
			finish = "stop"
		}
		role := raw.Message.Role
		if role == "" {
			role = "assistant"
		}
		return &litellm.ChatCompletionResponse{
			ID:      "ollama-" + target.ProviderSlug,
			Object:  "chat.completion",
			Created: time.Now().Unix(),
			Model:   alias,
			Choices: []litellm.ChatCompletionChoice{
				{
					Index:        0,
					Message:      litellm.ChatMessage{Role: role, Content: raw.Message.Content},
					FinishReason: finish,
				},
			},
			Usage: litellm.Usage{
				PromptTokens:     raw.PromptEvalCount,
				CompletionTokens: raw.EvalCount,
				TotalTokens:      raw.PromptEvalCount + raw.EvalCount,
			},
		}, nil

	default:
		var parsed litellm.ChatCompletionResponse
		if err := json.Unmarshal(bodyBytes, &parsed); err != nil {
			return nil, errors.New("invalid openai-compatible json response")
		}
		if len(parsed.Choices) == 0 {
			return nil, errors.New("provider returned empty choices")
		}
		return &parsed, nil
	}
}

func summarizeUpstreamError(status int, body []byte) string {
	clean := strings.Join(strings.Fields(string(body)), " ")
	if len(clean) > 240 {
		clean = clean[:240] + "..."
	}
	if clean == "" {
		return fmt.Sprintf("HTTP %d from upstream provider", status)
	}
	return fmt.Sprintf("HTTP %d: %s", status, clean)
}
