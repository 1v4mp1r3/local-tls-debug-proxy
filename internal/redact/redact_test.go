package redact

import (
	"net/http"
	"strings"
	"testing"
)

func TestRedactorHeadersAndJSONBody(t *testing.T) {
	redactor, err := New(DefaultConfig())
	if err != nil {
		t.Fatalf("New returned error: %v", err)
	}
	headers := http.Header{
		"Authorization": {"Bearer secret-token"},
		"Content-Type":  {"application/json"},
	}
	gotHeaders := redactor.Headers(headers)
	if gotHeaders["Authorization"][0] != DefaultReplacement {
		t.Fatalf("authorization was not redacted: %#v", gotHeaders)
	}

	body := redactor.Body("application/json", []byte(`{"user":"alice","password":"secret","nested":{"access_token":"abc"}}`))
	if strings.Contains(body, "secret") || strings.Contains(body, "abc") {
		t.Fatalf("body contains unredacted secret: %s", body)
	}
	if !strings.Contains(body, DefaultReplacement) {
		t.Fatalf("body missing replacement: %s", body)
	}
}

func TestRedactorPatterns(t *testing.T) {
	redactor, err := New(DefaultConfig())
	if err != nil {
		t.Fatalf("New returned error: %v", err)
	}
	body := redactor.Body("text/plain", []byte("Authorization: Bearer abc.def-123"))
	if strings.Contains(body, "abc.def-123") {
		t.Fatalf("pattern secret was not redacted: %s", body)
	}
}
