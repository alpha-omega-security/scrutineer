package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"
)

// requestTimeout bounds one operator API call. The findings export reads every
// finding of a repository, so this is generous rather than tight.
const requestTimeout = 2 * time.Minute

const (
	dialTimeout = 10 * time.Second
	// drainBytes is how much of an unread body is discarded so the connection
	// can be reused.
	drainBytes = 64 << 10
)

// errUnreachable, errBadResponse and apiStatusError are the only API failures
// a tool reports. None carries the response body, which could quote finding
// text.
var (
	errUnreachable = errors.New("scrutineer is not reachable")
	errBadResponse = errors.New("unexpected response from scrutineer")
)

type apiStatusError int

func (e apiStatusError) Error() string {
	return fmt.Sprintf("scrutineer API returned status %d", int(e))
}

// client calls the operator API of one loopback Scrutineer. It holds the
// operator token and never hands it to a caller.
type client struct {
	base  string // http://127.0.0.1:8080
	host  string // 127.0.0.1:8080
	token string
	http  *http.Client
}

// newClient pins every request to addr, which must name a loopback address.
// Wildcard and empty hosts become 127.0.0.1, the address the server always
// answers on when it binds them, and localhost becomes 127.0.0.1 so no name
// is ever resolved.
func newClient(addr, token string) (*client, error) {
	host, err := loopbackHostPort(addr)
	if err != nil {
		return nil, err
	}
	c := &client{base: "http://" + host, host: host, token: token}
	dialer := &net.Dialer{Timeout: dialTimeout}
	c.http = &http.Client{
		// A redirect could send the bearer token elsewhere, so the first
		// response is final and anything but 200 is an error.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			Proxy: nil, // never route through HTTP_PROXY
			DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				if address != c.host {
					return nil, fmt.Errorf("refusing to dial %s", address)
				}
				return dialer.DialContext(ctx, network, address)
			},
		},
	}
	return c, nil
}

func loopbackHostPort(addr string) (string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("address %q: %w", addr, err)
	}
	switch host {
	case "", "0.0.0.0", "::", "localhost":
		host = "127.0.0.1"
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return "", fmt.Errorf("address %q is not loopback; scrutineer mcp only talks to a local server", addr)
	}
	return net.JoinHostPort(ip.String(), port), nil
}

// eachLine streams a JSONL export, decoding each line into a fresh T and
// passing it to fn until fn returns false or the stream ends.
func eachLine[T any](ctx context.Context, c *client, path string, q url.Values, fn func(T) bool) error {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	u := c.base + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return errUnreachable
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	resp, err := c.http.Do(req)
	if err != nil {
		return errUnreachable
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, drainBytes))
		_ = resp.Body.Close()
	}()
	if resp.StatusCode != http.StatusOK {
		return apiStatusError(resp.StatusCode)
	}
	dec := json.NewDecoder(resp.Body)
	for {
		var row T
		if err := dec.Decode(&row); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return errBadResponse
		}
		if !fn(row) {
			return nil
		}
	}
}
