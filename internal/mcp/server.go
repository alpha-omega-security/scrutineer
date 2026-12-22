// Package mcp is a read-only Model Context Protocol (MCP) server for a local
// operator. It speaks the stdio transport, newline-delimited JSON-RPC 2.0, and
// implements only initialize, ping, tools/list and tools/call. Every tool
// reads the operator API of a loopback Scrutineer and returns a fixed set of
// fields for the repositories chosen at startup.
package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
)

// maxMessageBytes caps one incoming message. Tool arguments are a few small
// integers, so anything near this size is not a real request.
const maxMessageBytes = 1 << 20

const readBufferBytes = 64 << 10

// latestProtocolVersion is offered when the client asks for a version this
// server does not know. The tools use nothing that differs between these.
// 2025-03-26 is left out on purpose: it requires accepting JSON-RPC batches,
// which this server refuses.
const latestProtocolVersion = "2025-11-25"

var protocolVersions = []string{latestProtocolVersion, "2025-06-18", "2024-11-05"}

// JSON-RPC error codes.
const (
	codeParseError     = -32700
	codeInvalidRequest = -32600
	codeMethodNotFound = -32601
	codeInvalidParams  = -32602
)

// Config is what the bridge needs from the command line.
type Config struct {
	Addr     string // the Scrutineer listen address, which must be loopback
	Token    string // the operator token
	RepoIDs  []uint
	RepoURLs []string
	Version  string // reported to the client in serverInfo
}

type bridge struct {
	client  *client
	scope   *scope
	tools   []tool
	version string
}

// Server answers MCP requests on one connection.
type Server struct {
	b *bridge
}

// New checks cfg and returns a server. It does not contact Scrutineer, so a
// client can start the bridge before the server is up.
func New(cfg Config) (*Server, error) {
	if cfg.Token == "" {
		return nil, errors.New("operator token is empty")
	}
	n := len(cfg.RepoIDs) + len(cfg.RepoURLs)
	if n == 0 {
		return nil, errors.New("at least one -repo is required")
	}
	if n > MaxRepositories {
		return nil, fmt.Errorf("at most %d repositories, got %d", MaxRepositories, n)
	}
	c, err := newClient(cfg.Addr, cfg.Token)
	if err != nil {
		return nil, err
	}
	return &Server{b: &bridge{
		client:  c,
		scope:   newScope(cfg.RepoIDs, cfg.RepoURLs),
		tools:   tools(),
		version: cfg.Version,
	}}, nil
}

type request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

var nullID = json.RawMessage("null")

var errMessageTooLarge = errors.New("message too large")

// Serve reads requests from in and writes responses to out until in is closed.
// Requests are handled one at a time.
func (s *Server) Serve(ctx context.Context, in io.Reader, out io.Writer) error {
	r := bufio.NewReaderSize(in, readBufferBytes)
	w := bufio.NewWriter(out)
	for {
		line, readErr := readMessage(r)
		var resp *response
		switch {
		case errors.Is(readErr, errMessageTooLarge):
			resp = errorResponse(nullID, codeInvalidRequest, "message too large")
		case readErr != nil && !errors.Is(readErr, io.EOF):
			return readErr
		default:
			resp = s.handle(ctx, bytes.TrimSpace(line))
		}
		if resp != nil {
			if err := writeResponse(w, resp); err != nil {
				return err
			}
		}
		if errors.Is(readErr, io.EOF) {
			return nil
		}
	}
}

// readMessage returns one line without reading more than maxMessageBytes of
// it into memory. A longer line is skipped and reported as too large.
func readMessage(r *bufio.Reader) ([]byte, error) {
	var buf []byte
	for {
		chunk, err := r.ReadSlice('\n')
		if len(buf)+len(chunk) > maxMessageBytes {
			for errors.Is(err, bufio.ErrBufferFull) {
				_, err = r.ReadSlice('\n')
			}
			if err != nil && !errors.Is(err, io.EOF) {
				return nil, err
			}
			return nil, errMessageTooLarge
		}
		buf = append(buf, chunk...)
		if !errors.Is(err, bufio.ErrBufferFull) {
			return buf, err
		}
	}
}

func writeResponse(w *bufio.Writer, resp *response) error {
	b, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	if _, err := w.Write(append(b, '\n')); err != nil {
		return err
	}
	return w.Flush()
}

func errorResponse(id json.RawMessage, code int, msg string) *response {
	return &response{JSONRPC: "2.0", ID: id, Error: &rpcError{Code: code, Message: msg}}
}

// handle returns nil for a notification, which gets no reply.
func (s *Server) handle(ctx context.Context, msg []byte) *response {
	if len(msg) == 0 {
		return nil
	}
	if msg[0] == '[' {
		return errorResponse(nullID, codeInvalidRequest, "batch requests are not supported")
	}
	var req request
	if err := json.Unmarshal(msg, &req); err != nil {
		return errorResponse(nullID, codeParseError, "parse error")
	}
	// Only a message without an id member is a notification. An explicit
	// null id still gets a reply.
	if len(req.ID) == 0 {
		return nil
	}
	if req.JSONRPC != "2.0" || req.Method == "" {
		return errorResponse(req.ID, codeInvalidRequest, "invalid request")
	}
	result, rpcErr := s.call(ctx, req)
	if rpcErr != nil {
		return &response{JSONRPC: "2.0", ID: req.ID, Error: rpcErr}
	}
	return &response{JSONRPC: "2.0", ID: req.ID, Result: result}
}

func (s *Server) call(ctx context.Context, req request) (any, *rpcError) {
	switch req.Method {
	case "initialize":
		return s.initialize(req.Params), nil
	case "ping":
		return map[string]any{}, nil
	case "tools/list":
		return map[string]any{"tools": s.b.tools}, nil
	case "tools/call":
		return s.callTool(ctx, req.Params)
	default:
		return nil, &rpcError{Code: codeMethodNotFound, Message: "method not found"}
	}
}

func (s *Server) initialize(params json.RawMessage) any {
	var p struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	_ = json.Unmarshal(params, &p)
	version := latestProtocolVersion
	if slices.Contains(protocolVersions, p.ProtocolVersion) {
		version = p.ProtocolVersion
	}
	return map[string]any{
		"protocolVersion": version,
		"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
		"serverInfo":      map[string]any{"name": "scrutineer", "version": s.b.version},
		"instructions":    "Read-only scan status, scan usage and finding counts for the repositories this server was started with. Finding details stay on the local dashboard.",
	}
}

func (s *Server) callTool(ctx context.Context, params json.RawMessage) (any, *rpcError) {
	var p struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(params, &p); err != nil {
		return nil, &rpcError{Code: codeInvalidParams, Message: "invalid params"}
	}
	i := slices.IndexFunc(s.b.tools, func(t tool) bool { return t.Name == p.Name })
	if i < 0 {
		return nil, &rpcError{Code: codeInvalidParams, Message: "unknown tool"}
	}
	out, err := s.b.tools[i].call(ctx, s.b, p.Arguments)
	if err != nil {
		return toolResult(toolMessage(err), true), nil
	}
	text, err := json.Marshal(out)
	if err != nil {
		return toolResult("internal error", true), nil
	}
	// The token is a valid-looking commit or model name, so something posing
	// as Scrutineer on its port could echo the bearer back in a field the
	// tools pass on. Refuse the whole result rather than forward it.
	if strings.Contains(string(text), s.b.client.token) {
		return toolResult("internal error", true), nil
	}
	return toolResult(string(text), false), nil
}

func toolResult(text string, isError bool) map[string]any {
	return map[string]any{
		"content": []map[string]any{{"type": "text", "text": text}},
		"isError": isError,
	}
}
