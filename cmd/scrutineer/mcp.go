package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"scrutineer/internal/config"
	"scrutineer/internal/mcp"
	"scrutineer/internal/web"
)

// repoFlags collects repeated -repo values: a repository ID or its URL.
type repoFlags struct {
	ids  []uint
	urls []string
}

func (r *repoFlags) String() string { return "" }

func (r *repoFlags) Set(v string) error {
	v = strings.TrimSpace(v)
	if id, err := strconv.ParseUint(v, 10, 64); err == nil {
		if id == 0 {
			return errors.New("repository ID must be positive")
		}
		r.ids = append(r.ids, uint(id))
		return nil
	}
	if !strings.HasPrefix(v, "https://") {
		return fmt.Errorf("%q is neither a repository ID nor an https URL", v)
	}
	// Normalised the way a repository is when it is added, so the bridge can
	// match the stored URL exactly: path case is kept except on forges that
	// ignore it.
	in, err := web.ParseRepoInput(v)
	if err != nil {
		return fmt.Errorf("-repo %q: %w", v, err)
	}
	if u, err := url.Parse(in.CloneURL); err != nil || u.Host == "" {
		return fmt.Errorf("-repo %q has no host", v)
	}
	if in.SubPath != "" || in.Branch != "" {
		return fmt.Errorf("-repo %q names a branch or folder; give the repository URL itself", v)
	}
	r.urls = append(r.urls, in.CloneURL)
	return nil
}

// runMCP serves the read-only MCP tools on stdin and stdout until the client
// closes stdin. stdout carries protocol messages only, so nothing else may be
// printed there.
func runMCP(args []string, in io.Reader, out io.Writer) error {
	fset := flag.NewFlagSet("mcp", flag.ContinueOnError)
	var configPath, dataDir, addr string
	var repos repoFlags
	fset.StringVar(&configPath, "config", "", "YAML config file to read data and addr from (default: none; ./scrutineer.yaml is not read)")
	fset.StringVar(&dataDir, "data", "", "data directory holding operator-token (default: config value or ./data)")
	fset.StringVar(&addr, "addr", "", "address of the running server, which must be loopback (default: config value or 127.0.0.1:8080)")
	fset.Var(&repos, "repo", "repository ID or URL the tools may read; repeat for more than one (required)")
	if err := fset.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	// The client picks the working directory, so ./scrutineer.yaml could come
	// from any checkout and point addr anywhere. Only read a config that
	// -config names.
	var cfg *config.Config
	if configPath != "" {
		var err error
		if cfg, err = config.Load(configPath); err != nil {
			return err
		}
	}
	token, err := readOperatorToken(resolveDataDir(cfg, dataDir))
	if err != nil {
		return err
	}
	srv, err := mcp.New(mcp.Config{
		Addr:     resolveAddr(cfg, addr),
		Token:    token,
		RepoIDs:  repos.ids,
		RepoURLs: repos.urls,
		Version:  version,
	})
	if err != nil {
		return fmt.Errorf("mcp: %w", err)
	}
	// No signal handling: an interrupt or SIGTERM should end the process,
	// and the client ends a normal session by closing stdin.
	return srv.Serve(context.Background(), in, out)
}

// readOperatorToken reads the token the server wrote. Unlike
// loadOperatorToken it never creates one: a token made here would not match
// the server's.
func readOperatorToken(dataDir string) (string, error) {
	path := filepath.Join(dataDir, operatorTokenFile)
	raw, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return "", fmt.Errorf("no operator token at %s; start scrutineer once with this data directory to create it", path)
	}
	if err != nil {
		return "", err
	}
	token := strings.TrimSpace(string(raw))
	if token == "" {
		return "", fmt.Errorf("operator token file %s is empty", path)
	}
	return token, nil
}
