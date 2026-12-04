package main

import (
	"encoding/base64"
	"encoding/json"
	"maps"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/aws/aws-lambda-go/events"
)

// textMediaTypes are the substrings that mark a response's media type as
// text, which a REST API response carries as plain text.
var textMediaTypes = []string{"json", "xml", "javascript", "yaml", "x-www-form-urlencoded", "x-sh", "graphql"}

// isRESTEvent reports whether raw is an API Gateway REST API request
// (payload format 1.0): it has an HTTP method, and no raw path, which every
// payload format 2.0 request has.
func isRESTEvent(raw json.RawMessage) bool {
	var probe struct {
		HTTPMethod string `json:"httpMethod"`
		RawPath    string `json:"rawPath"`
	}
	return json.Unmarshal(raw, &probe) == nil && probe.HTTPMethod != "" && probe.RawPath == ""
}

// fromREST converts a REST API request to the payload format 2.0 request an
// HTTP API would have sent for it.
func fromREST(e events.APIGatewayProxyRequest) events.APIGatewayV2HTTPRequest {
	routeKey := e.HTTPMethod + " " + e.Resource
	out := events.APIGatewayV2HTTPRequest{
		Version:         "2.0",
		RouteKey:        routeKey,
		RawPath:         e.Path, // the stage is not in it, and the domain maps no base path
		RawQueryString:  url.Values(e.MultiValueQueryStringParameters).Encode(),
		Headers:         map[string]string{},
		PathParameters:  e.PathParameters,
		StageVariables:  e.StageVariables,
		Body:            e.Body,
		IsBase64Encoded: e.IsBase64Encoded,
		RequestContext: events.APIGatewayV2HTTPRequestContext{
			RouteKey:     routeKey,
			AccountID:    e.RequestContext.AccountID,
			APIID:        e.RequestContext.APIID,
			DomainName:   e.RequestContext.DomainName,
			DomainPrefix: e.RequestContext.DomainPrefix,
			RequestID:    e.RequestContext.RequestID,
			Stage:        e.RequestContext.Stage,
			Time:         e.RequestContext.RequestTime,
			TimeEpoch:    e.RequestContext.RequestTimeEpoch,
			HTTP: events.APIGatewayV2HTTPRequestContextHTTPDescription{
				Method:    e.HTTPMethod,
				Path:      e.Path,
				Protocol:  e.RequestContext.Protocol,
				SourceIP:  e.RequestContext.Identity.SourceIP,
				UserAgent: e.RequestContext.Identity.UserAgent,
			},
		},
	}
	if len(e.MultiValueQueryStringParameters) > 0 {
		out.QueryStringParameters = make(map[string]string, len(e.MultiValueQueryStringParameters))
		for name, values := range e.MultiValueQueryStringParameters {
			out.QueryStringParameters[name] = strings.Join(values, ",")
		}
	}

	headers := e.MultiValueHeaders
	if len(headers) == 0 {
		headers = make(map[string][]string, len(e.Headers))
		for name, value := range e.Headers {
			headers[name] = []string{value}
		}
	}
	// as an HTTP API does: names lowercased, repeated headers joined with
	// commas, and cookies apart from the headers; sorted, so names that
	// differ only in case join in a stable order
	joined := map[string][]string{}
	for _, name := range slices.Sorted(maps.Keys(headers)) {
		lower := strings.ToLower(name)
		if lower != "cookie" {
			joined[lower] = append(joined[lower], headers[name]...)
			continue
		}
		for _, value := range headers[name] {
			for cookie := range strings.SplitSeq(value, ";") {
				if cookie = strings.TrimSpace(cookie); cookie != "" {
					out.Cookies = append(out.Cookies, cookie)
				}
			}
		}
	}
	for name, values := range joined {
		out.Headers[name] = strings.Join(values, ",")
	}
	return out
}

// toREST converts a payload format 2.0 response to a REST API response. A
// text body goes back as plain text: a REST API turns a base64 body back into
// bytes only when the request's Accept header matches its binary media
// types, and Go clients, the agents among them, send no Accept header.
func toREST(r events.APIGatewayV2HTTPResponse) events.APIGatewayProxyResponse {
	out := events.APIGatewayProxyResponse{
		StatusCode:        r.StatusCode,
		MultiValueHeaders: make(map[string][]string, len(r.Headers)+1),
		Body:              r.Body,
		IsBase64Encoded:   r.IsBase64Encoded,
	}
	var contentType string
	for name, value := range r.Headers {
		out.MultiValueHeaders[name] = []string{value}
		if strings.EqualFold(name, "Content-Type") {
			contentType = value
		}
	}
	if len(r.Cookies) > 0 {
		out.MultiValueHeaders["Set-Cookie"] = append(out.MultiValueHeaders["Set-Cookie"], r.Cookies...)
	}
	if r.IsBase64Encoded && isText(contentType) {
		// text that is not UTF-8 would not survive the JSON string
		if b, err := base64.StdEncoding.DecodeString(r.Body); err == nil && utf8.Valid(b) {
			out.Body, out.IsBase64Encoded = string(b), false
		}
	}
	return out
}

// isText reports whether a Content-Type names text: none, text/*, or a
// media type containing one of textMediaTypes.
func isText(contentType string) bool {
	mediaType, _, _ := strings.Cut(contentType, ";")
	mediaType = strings.ToLower(strings.TrimSpace(mediaType))
	if mediaType == "" || strings.HasPrefix(mediaType, "text/") {
		return true
	}
	for _, s := range textMediaTypes {
		if strings.Contains(mediaType, s) {
			return true
		}
	}
	return false
}
