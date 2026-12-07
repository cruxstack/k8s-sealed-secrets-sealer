package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/aws/aws-lambda-go/events"
)

// restEventJSON is a REST API proxy request as API Gateway sends it, through
// a custom domain with no base path.
const restEventJSON = `{
  "resource": "/{proxy+}",
  "path": "/api/v1/auth/login",
  "httpMethod": "GET",
  "headers": {"Host": "sealer.example.com", "Cookie": "a=1; b=2", "User-Agent": "test"},
  "multiValueHeaders": {"Host": ["sealer.example.com"], "Cookie": ["a=1; b=2"], "User-Agent": ["test"]},
  "queryStringParameters": {"return_to": "/fleet"},
  "multiValueQueryStringParameters": {"return_to": ["/fleet"]},
  "pathParameters": {"proxy": "api/v1/auth/login"},
  "stageVariables": null,
  "requestContext": {
    "resourcePath": "/{proxy+}",
    "httpMethod": "GET",
    "path": "/api/v1/auth/login",
    "accountId": "123456789012",
    "apiId": "abc123",
    "stage": "default",
    "domainName": "sealer.example.com",
    "domainPrefix": "sealer",
    "requestId": "c6af9ac6-7b61-11e6-9a41-93e8deadbeef",
    "protocol": "HTTP/1.1",
    "requestTime": "04/Dec/2026:12:00:00 +0000",
    "requestTimeEpoch": 1796385600000,
    "identity": {"sourceIp": "203.0.113.7", "userAgent": "test"}
  },
  "body": null,
  "isBase64Encoded": false
}`

func restEvent(method, path string) events.APIGatewayProxyRequest {
	e := events.APIGatewayProxyRequest{
		Resource:          "/{proxy+}",
		Path:              path,
		HTTPMethod:        method,
		PathParameters:    map[string]string{"proxy": strings.TrimPrefix(path, "/")},
		MultiValueHeaders: map[string][]string{"Host": {"sealer.example.com"}},
	}
	e.RequestContext.DomainName = "sealer.example.com"
	e.RequestContext.Stage = "default"
	e.RequestContext.Protocol = "HTTP/1.1"
	e.RequestContext.Identity.SourceIP = "203.0.113.7"
	return e
}

func TestIsRESTEvent(t *testing.T) {
	v2, _ := json.Marshal(event(http.MethodGet, "/healthz"))
	for _, tc := range []struct {
		name string
		raw  string
		want bool
	}{
		{"rest api", restEventJSON, true},
		{"http api or function url", string(v2), false},
		{"a method and a raw path", `{"httpMethod":"GET","rawPath":"/"}`, false},
		{"no method", `{"path":"/"}`, false},
		{"not json", `{`, false},
	} {
		if got := isRESTEvent(json.RawMessage(tc.raw)); got != tc.want {
			t.Errorf("%s: isRESTEvent = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestFromREST_MapsEveryField(t *testing.T) {
	var e events.APIGatewayProxyRequest
	if err := json.Unmarshal([]byte(restEventJSON), &e); err != nil {
		t.Fatal(err)
	}
	e.StageVariables = map[string]string{"mode": "x"}
	e.Body, e.IsBase64Encoded = "e30=", true

	want := events.APIGatewayV2HTTPRequest{
		Version:               "2.0",
		RouteKey:              "GET /{proxy+}",
		RawPath:               "/api/v1/auth/login",
		RawQueryString:        "return_to=%2Ffleet",
		Cookies:               []string{"a=1", "b=2"},
		Headers:               map[string]string{"host": "sealer.example.com", "user-agent": "test"},
		QueryStringParameters: map[string]string{"return_to": "/fleet"},
		PathParameters:        map[string]string{"proxy": "api/v1/auth/login"},
		StageVariables:        map[string]string{"mode": "x"},
		Body:                  "e30=",
		IsBase64Encoded:       true,
		RequestContext: events.APIGatewayV2HTTPRequestContext{
			RouteKey:     "GET /{proxy+}",
			AccountID:    "123456789012",
			APIID:        "abc123",
			DomainName:   "sealer.example.com",
			DomainPrefix: "sealer",
			RequestID:    "c6af9ac6-7b61-11e6-9a41-93e8deadbeef",
			Stage:        "default",
			Time:         "04/Dec/2026:12:00:00 +0000",
			TimeEpoch:    1796385600000,
			HTTP: events.APIGatewayV2HTTPRequestContextHTTPDescription{
				Method:    http.MethodGet,
				Path:      "/api/v1/auth/login",
				Protocol:  "HTTP/1.1",
				SourceIP:  "203.0.113.7",
				UserAgent: "test",
			},
		},
	}
	if got := fromREST(e); !reflect.DeepEqual(got, want) {
		t.Fatalf("fromREST =\n%+v\nwant\n%+v", got, want)
	}
}

// TestHandle_RESTRequests serves REST API events through the handler and
// checks the request the control plane sees.
func TestHandle_RESTRequests(t *testing.T) {
	type request struct {
		Method, Path, Query, Host, Remote, Cookie, Accept, Body string
		X                                                       []string
	}
	base := request{Method: http.MethodGet, Path: "/healthz", Host: "sealer.example.com", Remote: "203.0.113.7:0"}

	for _, tc := range []struct {
		name   string
		change func(*events.APIGatewayProxyRequest)
		want   func(*request)
	}{
		{
			name: "cookies",
			change: func(e *events.APIGatewayProxyRequest) {
				e.MultiValueHeaders["Cookie"] = []string{"sealer_session=s; other=o", "third=t"}
			},
			want: func(r *request) { r.Cookie = "sealer_session=s; other=o; third=t" },
		},
		{
			name: "multi-value query",
			change: func(e *events.APIGatewayProxyRequest) {
				e.MultiValueQueryStringParameters = map[string][]string{"x": {"1", "2"}, "return_to": {"/fleet"}}
			},
			want: func(r *request) { r.Query, r.X = "return_to=%2Ffleet&x=1&x=2", []string{"1", "2"} },
		},
		{
			name: "base64 body",
			change: func(e *events.APIGatewayProxyRequest) {
				e.HTTPMethod = http.MethodPost
				e.Body, e.IsBase64Encoded = base64.StdEncoding.EncodeToString([]byte(`{"value":"é"}`)), true
			},
			want: func(r *request) { r.Method, r.Body = http.MethodPost, `{"value":"é"}` },
		},
		{
			name: "plain body",
			change: func(e *events.APIGatewayProxyRequest) {
				e.HTTPMethod, e.Body = http.MethodPost, `{"value":"x"}`
			},
			want: func(r *request) { r.Method, r.Body = http.MethodPost, `{"value":"x"}` },
		},
		{
			name: "source ip",
			change: func(e *events.APIGatewayProxyRequest) {
				e.RequestContext.Identity.SourceIP = "2001:db8::7"
			},
			want: func(r *request) { r.Remote = "[2001:db8::7]:0" },
		},
		{
			name: "path parameters",
			change: func(e *events.APIGatewayProxyRequest) {
				e.Path = "/api/v1/envs/prod/fleet"
				e.PathParameters = map[string]string{"proxy": "api/v1/envs/prod/fleet"}
			},
			want: func(r *request) { r.Path = "/api/v1/envs/prod/fleet" },
		},
		{
			name: "root",
			change: func(e *events.APIGatewayProxyRequest) {
				e.Resource, e.Path, e.PathParameters = "/", "/", nil
			},
			want: func(r *request) { r.Path = "/" },
		},
		{
			name: "repeated headers",
			change: func(e *events.APIGatewayProxyRequest) {
				e.MultiValueHeaders["Accept"] = []string{"text/html", "application/json"}
			},
			want: func(r *request) { r.Accept = "text/html,application/json" },
		},
		{
			name: "single-value headers only",
			change: func(e *events.APIGatewayProxyRequest) {
				e.MultiValueHeaders = nil
				e.Headers = map[string]string{"Host": "other.example.com", "Accept": "text/html", "Cookie": "a=1"}
			},
			want: func(r *request) { r.Host, r.Accept, r.Cookie = "other.example.com", "text/html", "a=1" },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var seen request
			h := &handler{logger: slog.New(slog.DiscardHandler), next: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				b, _ := io.ReadAll(r.Body)
				seen = request{
					Method: r.Method, Path: r.URL.Path, Query: r.URL.RawQuery, Host: r.Host, Remote: r.RemoteAddr,
					Cookie: r.Header.Get("Cookie"), Accept: r.Header.Get("Accept"), Body: string(b), X: r.URL.Query()["x"],
				}
				w.WriteHeader(http.StatusNoContent)
			})}
			e := restEvent(http.MethodGet, "/healthz")
			tc.change(&e)
			raw, _ := json.Marshal(e)
			out, err := h.handle(context.Background(), raw)
			if err != nil {
				t.Fatal(err)
			}
			if resp, ok := out.(events.APIGatewayProxyResponse); !ok || resp.StatusCode != http.StatusNoContent {
				t.Fatalf("response = %#v", out)
			}
			want := base
			tc.want(&want)
			if !reflect.DeepEqual(seen, want) {
				t.Fatalf("request seen:\n%+v\nwant:\n%+v", seen, want)
			}
		})
	}
}

func TestToREST(t *testing.T) {
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	png := "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"

	for _, tc := range []struct {
		name        string
		contentType string
		body        string
		base64      bool
		wantBody    string
		wantBase64  bool
	}{
		{"json that was base64", "application/json", b64(`{"ok":true}`), true, `{"ok":true}`, false},
		{"html with a charset", "text/html; charset=utf-8", b64("<p>é</p>"), true, "<p>é</p>", false},
		{"javascript", "text/javascript; charset=utf-8", b64("let x;"), true, "let x;", false},
		{"svg", "image/svg+xml", b64("<svg/>"), true, "<svg/>", false},
		{"yaml", "application/yaml", b64("a: 1"), true, "a: 1", false},
		{"form", "application/x-www-form-urlencoded", b64("a=1"), true, "a=1", false},
		{"empty body, no type", "", b64(""), true, "", false},
		{"png stays base64", "image/png", b64(png), true, b64(png), true},
		{"bytes stay base64", "application/octet-stream", b64("\x00\x01"), true, b64("\x00\x01"), true},
		{"text that is not utf-8 stays base64", "text/plain", b64("\xff\xfe"), true, b64("\xff\xfe"), true},
		{"plain stays plain", "application/json", `{"error":"invalid request"}`, false, `{"error":"invalid request"}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := events.APIGatewayV2HTTPResponse{StatusCode: http.StatusOK, Headers: map[string]string{}, Body: tc.body, IsBase64Encoded: tc.base64}
			if tc.contentType != "" {
				in.Headers["Content-Type"] = tc.contentType
			}
			out := toREST(in)
			if out.Body != tc.wantBody || out.IsBase64Encoded != tc.wantBase64 {
				t.Fatalf("toREST = %q (base64 %v), want %q (base64 %v)", out.Body, out.IsBase64Encoded, tc.wantBody, tc.wantBase64)
			}
			if tc.contentType != "" && !slices.Equal(out.MultiValueHeaders["Content-Type"], []string{tc.contentType}) {
				t.Fatalf("headers = %v", out.MultiValueHeaders)
			}
		})
	}
}

// TestHandle_RESTResponses checks what a REST API gets back: one value per
// header, every cookie as a Set-Cookie value, text as plain text and images
// as base64.
func TestHandle_RESTResponses(t *testing.T) {
	png := []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")
	h := &handler{logger: slog.New(slog.DiscardHandler), next: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/logo.png" {
			_, _ = w.Write(png)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "a", Value: "1"})
		http.SetCookie(w, &http.Cookie{Name: "b", Value: "2"})
		w.Header().Add("Vary", "Cookie")
		w.Header().Add("Vary", "Accept")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})}
	serve := func(path string) events.APIGatewayProxyResponse {
		t.Helper()
		raw, _ := json.Marshal(restEvent(http.MethodGet, path))
		out, err := h.handle(context.Background(), raw)
		if err != nil {
			t.Fatal(err)
		}
		resp, ok := out.(events.APIGatewayProxyResponse)
		if !ok {
			t.Fatalf("response = %#v", out)
		}
		return resp
	}

	resp := serve("/api/v1/x")
	if resp.StatusCode != http.StatusCreated || resp.IsBase64Encoded || resp.Body != `{"ok":true}` {
		t.Fatalf("response = %+v", resp)
	}
	if !slices.Equal(resp.MultiValueHeaders["Set-Cookie"], []string{"a=1", "b=2"}) ||
		!slices.Equal(resp.MultiValueHeaders["Vary"], []string{"Cookie, Accept"}) ||
		!slices.Equal(resp.MultiValueHeaders["Content-Type"], []string{"application/json"}) {
		t.Fatalf("headers = %v", resp.MultiValueHeaders)
	}

	resp = serve("/logo.png")
	if !resp.IsBase64Encoded || resp.Body != base64.StdEncoding.EncodeToString(png) ||
		!slices.Equal(resp.MultiValueHeaders["Content-Type"], []string{"image/png"}) {
		t.Fatalf("png response = %+v", resp)
	}
}

// An HTTP API or function URL event still gets a payload format 2.0
// response, its body base64 as before.
func TestHandle_HTTPAPIEventsUnchanged(t *testing.T) {
	h := &handler{logger: slog.New(slog.DiscardHandler), next: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "a", Value: "1"})
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})}
	raw, _ := json.Marshal(event(http.MethodGet, "/healthz"))
	out, err := h.handle(context.Background(), raw)
	if err != nil {
		t.Fatal(err)
	}
	resp, ok := out.(events.APIGatewayV2HTTPResponse)
	if !ok {
		t.Fatalf("response = %#v", out)
	}
	if !resp.IsBase64Encoded || string(body(t, resp)) != `{"ok":true}` || !slices.Equal(resp.Cookies, []string{"a=1"}) {
		t.Fatalf("response = %+v", resp)
	}
}
