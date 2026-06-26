package proxy

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/1v4mp1r3/local-tls-debug-proxy/internal/capture"
	"github.com/1v4mp1r3/local-tls-debug-proxy/internal/demo"
)

func TestProxyCapturesAndRedactsTraffic(t *testing.T) {
	upstream := httptest.NewServer(demo.Handler())
	defer upstream.Close()

	capturePath := t.TempDir() + "/capture.ndjson"
	handler, err := New(Config{
		Upstream:     upstream.URL,
		CapturePath:  capturePath,
		MaxBodyBytes: 1 << 20,
	})
	if err != nil {
		t.Fatalf("New returned error: %v", err)
	}
	defer handler.Close()

	server := httptest.NewServer(handler)
	defer server.Close()

	req, err := http.NewRequest(http.MethodPost, server.URL+"/api/login", bytes.NewBufferString(`{"username":"alice","password":"secret"}`))
	if err != nil {
		t.Fatalf("NewRequest returned error: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer abc.def")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("proxy request returned error: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}

	records, err := capture.Load(capturePath)
	if err != nil {
		t.Fatalf("capture.Load returned error: %v", err)
	}
	if len(records) != 1 {
		t.Fatalf("records = %d, want 1", len(records))
	}
	record := records[0]
	if record.Request.Headers["Authorization"][0] != "[REDACTED]" {
		t.Fatalf("authorization not redacted: %#v", record.Request.Headers)
	}
	if strings.Contains(record.Request.Body, "secret") {
		t.Fatalf("request body contains secret: %s", record.Request.Body)
	}
	if strings.Contains(record.Response.Body, "demo-access-token") {
		t.Fatalf("response body contains token: %s", record.Response.Body)
	}

	harPath := t.TempDir() + "/capture.har"
	if err := ExportHAR(capturePath, harPath); err != nil {
		t.Fatalf("ExportHAR returned error: %v", err)
	}
	raw, err := os.ReadFile(harPath)
	if err != nil {
		t.Fatalf("ReadFile returned error: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("HAR is not JSON: %v", err)
	}
	if !strings.Contains(string(raw), "[REDACTED]") {
		t.Fatalf("HAR missing redacted values: %s", string(raw))
	}
}

func TestValidateListenRejectsNonLoopback(t *testing.T) {
	if err := validateListen("0.0.0.0:8443", false); err == nil {
		t.Fatal("expected non-loopback bind to be rejected")
	}
	if err := validateListen("127.0.0.1:8443", false); err != nil {
		t.Fatalf("loopback bind should be accepted: %v", err)
	}
}
