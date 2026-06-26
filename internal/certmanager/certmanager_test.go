package certmanager

import (
	"crypto/tls"
	"os"
	"path/filepath"
	"testing"
)

func TestInitCAAndLeafCertificate(t *testing.T) {
	dir := t.TempDir()
	ca, err := InitCA(dir)
	if err != nil {
		t.Fatalf("InitCA returned error: %v", err)
	}
	if ca.Cert == nil || ca.Key == nil {
		t.Fatal("expected CA cert and key")
	}
	if _, err := os.Stat(filepath.Join(dir, CACertFile)); err != nil {
		t.Fatalf("expected CA cert file: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, CAKeyFile)); err != nil {
		t.Fatalf("expected CA key file: %v", err)
	}

	loaded, err := LoadCA(dir)
	if err != nil {
		t.Fatalf("LoadCA returned error: %v", err)
	}
	if loaded.Cert.Subject.CommonName != ca.Cert.Subject.CommonName {
		t.Fatalf("loaded CN = %q, want %q", loaded.Cert.Subject.CommonName, ca.Cert.Subject.CommonName)
	}

	cert, _, _, err := LeafCertificate(loaded, []string{"localhost", "127.0.0.1"})
	if err != nil {
		t.Fatalf("LeafCertificate returned error: %v", err)
	}
	if len(cert.Certificate) == 0 {
		t.Fatal("expected leaf certificate chain")
	}
	if _, err := tls.X509KeyPair(loaded.CertPEM, loaded.KeyPEM); err != nil {
		t.Fatalf("CA PEM pair should parse: %v", err)
	}
}
