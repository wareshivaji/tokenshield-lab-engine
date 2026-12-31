// Command goprobe runs one call through the official Go SDK,
// github.com/openai/openai-go, for the lab's SDK compare.
//
// It makes the call the docs' "Go OpenAI" sample makes
// (cloudgov-ui model-samples.ts): client.Chat.Completions.New, never
// streaming, with the SDK's default retries. Every HTTP attempt, retries
// included, is recorded through option.WithMiddleware.
//
// One JSON job on stdin, never argv, because it carries the secret:
//
//	{"surface": "chat.completions", "baseUrl": "<gateway>/v1",
//	 "secret": "...", "body": {...}, "timeoutMs": 60000,
//	 "headers": {"x-portkey-api-key": "...", ...}}   // headers optional
//
// One JSON outcome on stdout, the shape engine/pysdk.py documents:
//
//	{"mode": "go-openai", "ok": bool, "result"?: ..., "failure"?: {...},
//	 "attempts": [...], "sdkHeaders": [...]}
//
// The credential header is masked before an attempt record exists. A job
// that cannot run at all (bad stdin, unknown surface) prints
// {"probeError": "..."} and exits 1, as the Node probe does.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/openai/openai-go"
	"github.com/openai/openai-go/option"
)

const mode = "go-openai"

type job struct {
	Surface   string          `json:"surface"`
	BaseURL   string          `json:"baseUrl"`
	Secret    string          `json:"secret"`
	Body      json.RawMessage `json:"body"`
	TimeoutMs int             `json:"timeoutMs"`
	// Extra request headers: another gateway's key header, a profile's
	// non-secret headers, a session id. Absent on TokenShield calls.
	Headers map[string]string `json:"headers,omitempty"`
}

type attempt struct {
	Surface          string            `json:"surface"`
	Mode             string            `json:"mode"`
	Method           string            `json:"method"`
	URL              string            `json:"url"`
	RequestHeaders   map[string]string `json:"requestHeaders"`
	BodyText         *string           `json:"bodyText,omitempty"`
	Body             json.RawMessage   `json:"body,omitempty"`
	Status           int               `json:"status,omitempty"`
	StatusText       string            `json:"statusText,omitempty"`
	ResponseHeaders  map[string]string `json:"responseHeaders,omitempty"`
	ResponseBodyText string            `json:"responseBodyText,omitempty"`
	TransportError   string            `json:"transportError,omitempty"`
	StartedAt        string            `json:"startedAt"`
	TtfbMs           float64           `json:"ttfbMs"`
	TotalMs          float64           `json:"totalMs"`
}

type failure struct {
	Name    string          `json:"name"`
	Message string          `json:"message"`
	Typed   bool            `json:"typed"`
	Status  int             `json:"status,omitempty"`
	Type    string          `json:"type,omitempty"`
	Code    string          `json:"code,omitempty"`
	Body    json.RawMessage `json:"body,omitempty"`
}

type outcome struct {
	Mode       string          `json:"mode"`
	OK         bool            `json:"ok"`
	Result     json.RawMessage `json:"result,omitempty"`
	Failure    *failure        `json:"failure,omitempty"`
	Attempts   []attempt       `json:"attempts"`
	SdkHeaders []string        `json:"sdkHeaders"`
}

// ourHeaders are headers any client sends; any other request header is the
// SDK's own. The same list as OUR_HEADERS in engine/pysdk.py.
var ourHeaders = map[string]bool{
	"accept": true, "authorization": true, "content-type": true, "user-agent": true,
	"x-api-key": true, "content-length": true, "accept-encoding": true, "host": true,
	"connection": true,
}

// secretHeaders mirror SECRET_HEADERS in engine/redact.py.
var secretHeaders = map[string]bool{
	"authorization": true, "x-api-key": true, "x-management-key": true, "x-admin-key": true,
	"x-goog-api-key": true, "api-key": true, "proxy-authorization": true, "cookie": true,
	"set-cookie": true, "x-portkey-api-key": true, "x-portkey-virtual-key": true,
	"x-portkey-config": true, "x-bf-vk": true,
}

var headerScheme = regexp.MustCompile(`(?i)^(Bearer|Basic|Token)\s+(.+)$`)

// maskSecret is engine/mask.py's mask_secret: first 10, an ellipsis, last 4;
// all asterisks up to 12 characters; a workload token keeps its kind prefix
// and a JWT keeps only "eyJ".
func maskSecret(raw string) string {
	s := strings.TrimSpace(raw)
	r := []rune(s)
	if len(r) == 0 {
		return ""
	}
	if len(r) <= 12 {
		return strings.Repeat("*", len(r))
	}
	tail := string(r[len(r)-4:])
	for _, prefix := range []string{"ts-aws-v1.", "ts-azure-v1."} {
		if strings.HasPrefix(s, prefix) {
			return prefix + "…" + tail
		}
	}
	if strings.HasPrefix(s, "eyJ") && strings.Count(s, ".") == 2 {
		return "eyJ…" + tail
	}
	return string(r[:10]) + "…" + tail
}

func isSecretHeader(name string) bool {
	return secretHeaders[name] || strings.HasPrefix(name, "x-mcp-")
}

// flatten turns Go's header map into lower-case names, values joined the way
// one header line would carry them.
func flatten(h http.Header) map[string]string {
	out := make(map[string]string, len(h))
	for name, values := range h {
		out[strings.ToLower(name)] = strings.Join(values, ", ")
	}
	return out
}

// maskedHeaders is flatten with every credential header masked, the way
// redact_headers masks it.
func maskedHeaders(h http.Header) map[string]string {
	out := flatten(h)
	for name, value := range out {
		if !isSecretHeader(name) {
			continue
		}
		if m := headerScheme.FindStringSubmatch(value); m != nil {
			out[name] = m[1] + " " + maskSecret(m[2])
		} else {
			out[name] = maskSecret(value)
		}
	}
	return out
}

func nowISO() string {
	return time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
}

// msSince rounds half up to two places, like round2 in engine/transport.py.
func msSince(t0 time.Time) float64 {
	return math.Floor(time.Since(t0).Seconds()*1000*100+0.5) / 100
}

func isTimeout(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func describe(err error, timeoutMs int) string {
	if isTimeout(err) {
		return fmt.Sprintf("Timed out after %dms", timeoutMs)
	}
	return err.Error()
}

func jsonOrNil(raw []byte) json.RawMessage {
	if len(raw) > 0 && json.Valid(raw) {
		return json.RawMessage(raw)
	}
	return nil
}

type recorder struct {
	mu         sync.Mutex
	surface    string
	timeoutMs  int
	attempts   []attempt
	sdkHeaders map[string]bool
}

// middleware records one attempt per call. The SDK runs its middleware
// inside its retry loop, so each retry passes through here. The response is
// read whole before the SDK gets a copy, so a reply is timed to its last byte.
func (rec *recorder) middleware(req *http.Request, next option.MiddlewareNext) (*http.Response, error) {
	a := attempt{
		Surface: rec.surface,
		Mode:    mode,
		Method:  req.Method,
		URL:     req.URL.String(),
		// Masked before the record exists, so no later path can leak it.
		RequestHeaders: maskedHeaders(req.Header),
	}
	rec.mu.Lock()
	for name := range a.RequestHeaders {
		if !ourHeaders[name] {
			rec.sdkHeaders[name] = true
		}
	}
	rec.mu.Unlock()

	if req.Body != nil {
		raw, err := io.ReadAll(req.Body)
		req.Body.Close()
		if err != nil {
			return nil, err
		}
		req.Body = io.NopCloser(bytes.NewReader(raw))
		text := string(raw)
		a.BodyText = &text
		a.Body = jsonOrNil(raw)
	}

	a.StartedAt = nowISO()
	t0 := time.Now()
	res, err := next(req)
	if err != nil {
		a.TotalMs = msSince(t0)
		a.TransportError = describe(err, rec.timeoutMs)
		rec.add(a)
		// Returned as is, so the SDK's own retry and error handling run.
		return res, err
	}
	a.TtfbMs = msSince(t0)
	content, readErr := io.ReadAll(res.Body)
	res.Body.Close()
	a.TotalMs = msSince(t0)
	a.Status = res.StatusCode
	a.StatusText = strings.TrimSpace(strings.TrimPrefix(res.Status, fmt.Sprint(res.StatusCode)))
	a.ResponseHeaders = flatten(res.Header)
	a.ResponseBodyText = string(content)
	if readErr != nil {
		a.TransportError = describe(readErr, rec.timeoutMs)
		rec.add(a)
		return nil, readErr
	}
	rec.add(a)
	res.Body = io.NopCloser(bytes.NewReader(content))
	return res, nil
}

func (rec *recorder) add(a attempt) {
	rec.mu.Lock()
	defer rec.mu.Unlock()
	rec.attempts = append(rec.attempts, a)
}

// failureOf is what the customer's `if err != nil` branch holds.
func failureOf(err error) *failure {
	var apiErr *openai.Error
	if errors.As(err, &apiErr) {
		return &failure{
			Name:    "*openai.Error",
			Message: err.Error(),
			Typed:   true,
			Status:  apiErr.StatusCode,
			Type:    apiErr.Type,
			Code:    apiErr.Code,
			Body:    jsonOrNil([]byte(apiErr.RawJSON())),
		}
	}
	return &failure{Name: fmt.Sprintf("%T", err), Message: err.Error()}
}

// params builds the sample's ChatCompletionNewParams from the body with the
// SDK's own JSON decoder. It keeps exactly the fields the v1.12.0 struct
// has, which is what a Go customer can write:
//
//	messages, model, frequency_penalty, logprobs, max_completion_tokens,
//	max_tokens, n, presence_penalty, seed, store, temperature, top_logprobs,
//	top_p, parallel_tool_calls, prompt_cache_key, safety_identifier, user,
//	audio, logit_bias, metadata, modalities, reasoning_effort, service_tier,
//	stop, stream_options, function_call, functions, prediction,
//	response_format, tool_choice, tools, web_search_options
//
// Any other field, `stream` included (Chat.Completions.New never streams),
// is dropped and never reaches the wire; the recorded request body shows
// what was sent.
func params(body json.RawMessage) (openai.ChatCompletionNewParams, error) {
	var p openai.ChatCompletionNewParams
	err := json.Unmarshal(body, &p)
	return p, err
}

func fail(message string) {
	out, _ := json.Marshal(map[string]string{"probeError": message})
	fmt.Println(string(out))
	os.Exit(1)
}

func main() {
	var j job
	if err := json.NewDecoder(os.Stdin).Decode(&j); err != nil {
		fail("goprobe: stdin is not a JSON job: " + err.Error())
	}
	if j.Surface != "chat.completions" {
		fail(fmt.Sprintf("goprobe: surface %q is not supported; the Go sample calls Chat.Completions.New", j.Surface))
	}
	if j.TimeoutMs <= 0 {
		j.TimeoutMs = 60000
	}
	p, err := params(j.Body)
	if err != nil {
		fail("goprobe: body does not fit ChatCompletionNewParams: " + err.Error())
	}

	rec := &recorder{surface: j.Surface, timeoutMs: j.TimeoutMs, sdkHeaders: map[string]bool{}}
	// The sample's two options, plus the recorder. The timeout is a context
	// deadline over the whole call rather than option.WithRequestTimeout,
	// which would add an X-Stainless-Timeout header the sample never sends.
	opts := []option.RequestOption{
		option.WithBaseURL(j.BaseURL),
		option.WithAPIKey(j.Secret),
		option.WithMiddleware(rec.middleware),
	}
	for name, value := range j.Headers {
		opts = append(opts, option.WithHeader(name, value))
	}
	client := openai.NewClient(opts...)
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(j.TimeoutMs)*time.Millisecond)
	defer cancel()

	out := outcome{Mode: mode}
	reply, err := client.Chat.Completions.New(ctx, p)
	if err != nil {
		out.Failure = failureOf(err)
	} else {
		out.OK = true
		out.Result = jsonOrNil([]byte(reply.RawJSON()))
		if out.Result == nil {
			out.Result, _ = json.Marshal(reply)
		}
	}

	out.Attempts = rec.attempts
	if out.Attempts == nil {
		out.Attempts = []attempt{}
	}
	out.SdkHeaders = []string{}
	for name := range rec.sdkHeaders {
		out.SdkHeaders = append(out.SdkHeaders, name)
	}
	sort.Strings(out.SdkHeaders)

	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(out); err != nil {
		fail("goprobe: cannot encode the outcome: " + err.Error())
	}
}
