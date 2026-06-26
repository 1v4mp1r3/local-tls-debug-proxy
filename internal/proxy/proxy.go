package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/1v4mp1r3/local-tls-debug-proxy/internal/capture"
	"github.com/1v4mp1r3/local-tls-debug-proxy/internal/certmanager"
	"github.com/1v4mp1r3/local-tls-debug-proxy/internal/redact"
)

type Config struct {
	Listen           string
	Upstream         string
	EnableTLS        bool
	CADir            string
	CapturePath      string
	HARPath          string
	RedactConfigPath string
	MaxBodyBytes     int64
	AllowNonLoopback bool
}

type Proxy struct {
	upstream     *url.URL
	client       *http.Client
	redactor     *redact.Redactor
	store        *capture.Store
	maxBodyBytes int64
	counter      atomic.Uint64
}

func New(config Config) (*Proxy, error) {
	if config.Upstream == "" {
		return nil, errors.New("upstream is required")
	}
	upstream, err := url.Parse(config.Upstream)
	if err != nil {
		return nil, err
	}
	if upstream.Scheme != "http" && upstream.Scheme != "https" {
		return nil, fmt.Errorf("upstream must use http or https, got %q", upstream.Scheme)
	}
	if config.MaxBodyBytes <= 0 {
		config.MaxBodyBytes = 1 << 20
	}
	redactor, err := redact.Load(config.RedactConfigPath)
	if err != nil {
		return nil, err
	}
	store, err := capture.NewStore(config.CapturePath)
	if err != nil {
		return nil, err
	}
	return &Proxy{
		upstream: upstream,
		client: &http.Client{
			Timeout: 30 * time.Second,
		},
		redactor:     redactor,
		store:        store,
		maxBodyBytes: config.MaxBodyBytes,
	}, nil
}

func (p *Proxy) Close() error {
	return p.store.Close()
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	started := time.Now().UTC()
	id := fmt.Sprintf("%s-%06d", started.Format("20060102T150405.000000000Z"), p.counter.Add(1))

	reqBody, reqBytes, err := readLimited(r.Body, p.maxBodyBytes)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	defer r.Body.Close()

	upstreamURL := p.upstreamURL(r.URL)
	record := capture.Record{
		ID:          id,
		StartedAt:   started,
		Method:      r.Method,
		URL:         r.URL.String(),
		RemoteAddr:  r.RemoteAddr,
		UpstreamURL: upstreamURL.String(),
		Request: capture.Message{
			Headers: p.redactor.Headers(r.Header),
			Body:    p.redactor.Body(r.Header.Get("Content-Type"), reqBody),
			Bytes:   reqBytes,
		},
	}

	upstreamReq, err := http.NewRequestWithContext(r.Context(), r.Method, upstreamURL.String(), bytes.NewReader(reqBody))
	if err != nil {
		p.writeError(w, &record, started, err)
		return
	}
	copyHeaders(upstreamReq.Header, r.Header)
	upstreamReq.Host = p.upstream.Host

	resp, err := p.client.Do(upstreamReq)
	if err != nil {
		p.writeError(w, &record, started, err)
		return
	}
	defer resp.Body.Close()

	respBody, respBytes, err := readLimited(resp.Body, p.maxBodyBytes)
	if err != nil {
		p.writeError(w, &record, started, err)
		return
	}

	copyHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(respBody)

	record.DurationMS = time.Since(started).Milliseconds()
	record.StatusCode = resp.StatusCode
	record.Response = capture.Message{
		Headers: p.redactor.Headers(resp.Header),
		Body:    p.redactor.Body(resp.Header.Get("Content-Type"), respBody),
		Bytes:   respBytes,
	}
	_ = p.store.Write(record)
}

func (p *Proxy) writeError(w http.ResponseWriter, record *capture.Record, started time.Time, err error) {
	record.DurationMS = time.Since(started).Milliseconds()
	record.StatusCode = http.StatusBadGateway
	record.Error = err.Error()
	record.Response = capture.Message{
		Headers: map[string][]string{"Content-Type": {"text/plain; charset=utf-8"}},
		Body:    "bad gateway",
		Bytes:   int64(len("bad gateway")),
	}
	_ = p.store.Write(*record)
	http.Error(w, "bad gateway", http.StatusBadGateway)
}

func (p *Proxy) upstreamURL(in *url.URL) *url.URL {
	out := *p.upstream
	out.Path = joinPaths(p.upstream.Path, in.Path)
	out.RawQuery = in.RawQuery
	return &out
}

func Run(ctx context.Context, config Config) error {
	if config.Listen == "" {
		config.Listen = "127.0.0.1:8443"
	}
	if err := validateListen(config.Listen, config.AllowNonLoopback); err != nil {
		return err
	}

	handler, err := New(config)
	if err != nil {
		return err
	}
	defer handler.Close()

	server := &http.Server{
		Addr:              config.Listen,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		if config.EnableTLS {
			ca, err := certmanager.InitCA(config.CADir)
			if err != nil {
				errCh <- err
				return
			}
			cert, _, _, err := certmanager.LeafCertificate(ca, []string{"localhost", "127.0.0.1", "::1"})
			if err != nil {
				errCh <- err
				return
			}
			server.TLSConfig = &tls.Config{
				MinVersion:   tls.VersionTLS12,
				Certificates: []tls.Certificate{cert},
			}
			errCh <- server.ListenAndServeTLS("", "")
			return
		}
		errCh <- server.ListenAndServe()
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return server.Shutdown(shutdownCtx)
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

func ExportHAR(capturePath, harPath string) error {
	records, err := capture.Load(capturePath)
	if err != nil {
		return err
	}
	return capture.WriteHAR(harPath, records)
}

func readLimited(r io.Reader, limit int64) ([]byte, int64, error) {
	if limit <= 0 {
		limit = 1 << 20
	}
	var buf bytes.Buffer
	n, err := io.Copy(&buf, io.LimitReader(r, limit+1))
	if err != nil {
		return nil, n, err
	}
	if n > limit {
		return nil, n, fmt.Errorf("body exceeds max capture size of %d bytes", limit)
	}
	return buf.Bytes(), n, nil
}

func copyHeaders(dst, src http.Header) {
	for key, values := range src {
		if isHopByHop(key) {
			continue
		}
		for _, value := range values {
			dst.Add(key, value)
		}
	}
}

func isHopByHop(header string) bool {
	switch strings.ToLower(header) {
	case "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade":
		return true
	default:
		return false
	}
}

func joinPaths(base, path string) string {
	if base == "" || base == "/" {
		return path
	}
	if path == "" || path == "/" {
		return base
	}
	return strings.TrimRight(base, "/") + "/" + strings.TrimLeft(path, "/")
}

func validateListen(addr string, allowNonLoopback bool) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if host == "localhost" {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("listen host %q is not an IP; use localhost or 127.0.0.1", host)
	}
	if !allowNonLoopback && !ip.IsLoopback() {
		return fmt.Errorf("refusing to listen on non-loopback address %s without --allow-non-loopback", addr)
	}
	return nil
}
