package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"time"
)

const mitmwebHTTPTimeout = 15 * time.Second

// mitmwebClient talks to the local mitmweb HTTP interface controlled by this app.
type mitmwebClient struct {
	baseURL  string
	password string
	timeout  time.Duration
}

func defaultMitmwebClient() *mitmwebClient {
	cfg, _, _ := getActiveWebConfig()
	return &mitmwebClient{
		baseURL:  cfg.baseURL(),
		password: cfg.Password,
		timeout:  mitmwebHTTPTimeout,
	}
}

func (c *mitmwebClient) authenticatedSession(ctx context.Context) (*http.Client, string, error) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, "", fmt.Errorf("create cookie jar: %w", err)
	}

	timeout := c.timeout
	if timeout <= 0 {
		timeout = mitmwebHTTPTimeout
	}
	httpClient := &http.Client{
		Jar:     jar,
		Timeout: timeout,
	}

	baseParsed, err := url.Parse(c.baseURL)
	if err != nil {
		return nil, "", fmt.Errorf("parse mitmweb base URL: %w", err)
	}

	authURL := strings.TrimRight(c.baseURL, "/") + "/"
	if c.password != "" {
		authURL += "?token=" + url.QueryEscape(c.password)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, authURL, nil)
	if err != nil {
		return nil, "", fmt.Errorf("build mitmweb auth request: %w", err)
	}
	if c.password != "" {
		req.Header.Set("Authorization", "Bearer "+c.password)
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		// Avoid leaking the ?token=<webPassword> query parameter from *url.Error into diagnostics.log.
		var urlErr *url.Error
		if errors.As(err, &urlErr) && urlErr.Err != nil {
			return nil, "", fmt.Errorf("connect to mitmweb at %s: %w", c.baseURL, urlErr.Err)
		}
		return nil, "", fmt.Errorf("connect to mitmweb at %s: %w", c.baseURL, err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, "", fmt.Errorf("mitmweb auth returned HTTP %d", resp.StatusCode)
	}

	var xsrf string
	for _, ck := range jar.Cookies(baseParsed) {
		if ck.Name == "_xsrf" && ck.Value != "" {
			xsrf = ck.Value
			break
		}
	}
	if xsrf == "" {
		for _, ck := range resp.Cookies() {
			if ck.Name == "_xsrf" && ck.Value != "" {
				xsrf = ck.Value
				break
			}
		}
	}
	if xsrf == "" {
		// mitmweb 12.x validates Tornado's double-submit XSRF check on POST requests
		// even when GET /?token=... only sets the mitmproxy-auth-<port> cookie.
		var raw [16]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return nil, "", fmt.Errorf("generate xsrf token: %w", err)
		}
		xsrf = hex.EncodeToString(raw[:])
		jar.SetCookies(baseParsed, []*http.Cookie{{
			Name:  "_xsrf",
			Value: xsrf,
			Path:  "/",
		}})
	}

	return httpClient, xsrf, nil
}

// ClearFlows calls mitmweb's POST /clear endpoint to clear the live in-memory view.
func (c *mitmwebClient) ClearFlows(ctx context.Context) error {
	httpClient, xsrf, err := c.authenticatedSession(ctx)
	if err != nil {
		return err
	}

	origin := strings.TrimRight(c.baseURL, "/")
	endpoint := origin + "/clear"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, nil)
	if err != nil {
		return fmt.Errorf("build clear request: %w", err)
	}
	if c.password != "" {
		req.Header.Set("Authorization", "Bearer "+c.password)
	}
	if xsrf != "" {
		req.Header.Set("X-XSRFToken", xsrf)
	}
	req.Header.Set("Origin", origin)
	req.Header.Set("Referer", origin+"/")
	req.Header.Set("Sec-Fetch-Site", "same-origin")

	resp, err := httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("POST /clear failed: %w", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		detail := strings.TrimSpace(string(body))
		if detail != "" {
			return fmt.Errorf("mitmweb POST /clear returned HTTP %d: %s", resp.StatusCode, detail)
		}
		return fmt.Errorf("mitmweb POST /clear returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func clearLiveFlowsWithClient(ctx context.Context, client *mitmwebClient) error {
	start := time.Now()
	logDiagInfo("webui", "clearing live mitmweb flows via %s/clear", client.baseURL)
	if err := client.ClearFlows(ctx); err != nil {
		logDiagError("webui", "clear live flows failed after %s: %v", time.Since(start).Round(time.Millisecond), err)
		return err
	}
	logDiagInfo("webui", "cleared live mitmweb flows in %s (raw .mitm log preserved)", time.Since(start).Round(time.Millisecond))
	return nil
}
