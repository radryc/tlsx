package tlsx

import (
	"crypto/tls"
	"crypto/x509"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNewCertReloaderErrors(t *testing.T) {
	pki := newTestPKI(t)

	if _, err := newCertReloader("", pki.serverKey); err == nil {
		t.Fatal("newCertReloader accepted an empty certificate path")
	}
	if _, err := newCertReloader(pki.serverCert, ""); err == nil {
		t.Fatal("newCertReloader accepted an empty key path")
	}

	dir := t.TempDir()
	missing := filepath.Join(dir, "missing")
	if _, err := newCertReloader(missing, missing); err == nil || !strings.Contains(err.Error(), "stat cert file") {
		t.Fatalf("error = %v, want stat cert file failure", err)
	}
	if _, err := newCertReloader(pki.serverCert, missing); err == nil || !strings.Contains(err.Error(), "stat key file") {
		t.Fatalf("error = %v, want stat key file failure", err)
	}

	garbage := filepath.Join(dir, "garbage.pem")
	if err := os.WriteFile(garbage, []byte("not a keypair"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := newCertReloader(garbage, garbage); err == nil || !strings.Contains(err.Error(), "load keypair") {
		t.Fatalf("error = %v, want load keypair failure", err)
	}
}

func TestGetCertificateStatErrors(t *testing.T) {
	pki := newTestPKI(t)

	t.Run("missing certificate", func(t *testing.T) {
		certFile := filepath.Join(t.TempDir(), "server.crt")
		keyFile := filepath.Join(t.TempDir(), "server.key")
		copyFile(t, pki.serverCert, certFile)
		copyFile(t, pki.serverKey, keyFile)

		reloader, err := newCertReloader(certFile, keyFile)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(certFile); err != nil {
			t.Fatal(err)
		}
		if _, err := reloader.GetCertificate(&tls.ClientHelloInfo{}); err == nil || !strings.Contains(err.Error(), "stat cert file") {
			t.Fatalf("error = %v, want stat cert file failure", err)
		}
	})

	t.Run("missing key", func(t *testing.T) {
		certFile := filepath.Join(t.TempDir(), "server.crt")
		keyFile := filepath.Join(t.TempDir(), "server.key")
		copyFile(t, pki.serverCert, certFile)
		copyFile(t, pki.serverKey, keyFile)

		reloader, err := newCertReloader(certFile, keyFile)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(keyFile); err != nil {
			t.Fatal(err)
		}
		if _, err := reloader.GetClientCertificate(&tls.CertificateRequestInfo{}); err == nil || !strings.Contains(err.Error(), "stat key file") {
			t.Fatalf("error = %v, want stat key file failure", err)
		}
	})
}

func copyFile(t *testing.T, src, dst string) {
	t.Helper()
	data, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestMinTLSVersion(t *testing.T) {
	tests := []struct {
		in      uint16
		want    uint16
		wantErr bool
	}{
		{in: 0, want: tls.VersionTLS12},
		{in: tls.VersionTLS12, want: tls.VersionTLS12},
		{in: tls.VersionTLS13, want: tls.VersionTLS13},
		{in: tls.VersionTLS11, wantErr: true},
		{in: 0xffff, wantErr: true},
	}
	for _, tc := range tests {
		got, err := minTLSVersion(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("minTLSVersion(%#x) succeeded, want error", tc.in)
			}
			continue
		}
		if err != nil {
			t.Fatalf("minTLSVersion(%#x): %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("minTLSVersion(%#x) = %#x, want %#x", tc.in, got, tc.want)
		}
	}
}

func TestLoadCAPoolErrors(t *testing.T) {
	if _, err := loadCAPool(filepath.Join(t.TempDir(), "missing.crt")); err == nil || !strings.Contains(err.Error(), "read CA file") {
		t.Fatalf("error = %v, want read CA file failure", err)
	}

	garbage := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(garbage, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadCAPool(garbage); err == nil || !strings.Contains(err.Error(), "no valid certificates") {
		t.Fatalf("error = %v, want no valid certificates failure", err)
	}
}

func TestVerifyPeerSPIFFEMismatch(t *testing.T) {
	mustURL := func(raw string) *url.URL {
		t.Helper()
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	leaf := &x509.Certificate{URIs: []*url.URL{mustURL(authorizedClientID)}}
	chains := [][]*x509.Certificate{{leaf}}

	if err := VerifyPeerSPIFFE([]string{authorizedClientID})(nil, chains); err != nil {
		t.Fatalf("matching SPIFFE ID rejected: %v", err)
	}

	err := VerifyPeerSPIFFE([]string{unauthorizedClientID})(nil, chains)
	if err == nil || !strings.Contains(err.Error(), authorizedClientID) {
		t.Fatalf("error = %v, want mismatch listing the peer SPIFFE ID", err)
	}

	// Empty allowlist entries are dropped, non-matching peers still fail.
	err = VerifyPeerSPIFFE([]string{"", ""})(nil, chains)
	if err == nil || !strings.Contains(err.Error(), "not in allowlist") {
		t.Fatalf("error = %v, want allowlist mismatch", err)
	}

	if err := VerifyPeerSPIFFE([]string{authorizedClientID})(nil, nil); err == nil || !strings.Contains(err.Error(), "no verified peer") {
		t.Fatalf("error = %v, want missing chain failure", err)
	}
	if err := VerifyPeerSPIFFE([]string{authorizedClientID})(nil, [][]*x509.Certificate{{}}); err == nil || !strings.Contains(err.Error(), "no verified peer") {
		t.Fatalf("error = %v, want empty chain failure", err)
	}
}

func TestNewServerTLSConfigErrors(t *testing.T) {
	pki := newTestPKI(t)

	if _, err := NewServerTLSConfig(ServerConfig{CertFile: pki.serverCert, KeyFile: pki.serverKey, MinVersion: tls.VersionTLS11}); err == nil || !strings.Contains(err.Error(), "unsupported MinVersion") {
		t.Fatalf("error = %v, want unsupported MinVersion", err)
	}

	missing := filepath.Join(t.TempDir(), "missing")
	if _, err := NewServerTLSConfig(ServerConfig{CertFile: missing, KeyFile: missing}); err == nil {
		t.Fatal("NewServerTLSConfig accepted missing certificate files")
	}

	if _, err := NewServerTLSConfig(ServerConfig{CertFile: pki.serverCert, KeyFile: pki.serverKey, CAFile: missing}); err == nil || !strings.Contains(err.Error(), "read CA file") {
		t.Fatalf("error = %v, want CA read failure", err)
	}

	if _, err := NewServerTLSConfig(ServerConfig{CertFile: pki.serverCert, KeyFile: pki.serverKey, RequireClientCert: true}); err == nil || !strings.Contains(err.Error(), "CAFile is required") {
		t.Fatalf("error = %v, want CAFile requirement", err)
	}
}

func TestNewServerTLSConfigModes(t *testing.T) {
	pki := newTestPKI(t)

	// CA without RequireClientCert verifies a client certificate when offered.
	cfg, err := NewServerTLSConfig(ServerConfig{CertFile: pki.serverCert, KeyFile: pki.serverKey, CAFile: pki.caFile})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ClientAuth != tls.VerifyClientCertIfGiven {
		t.Fatalf("ClientAuth = %v, want VerifyClientCertIfGiven", cfg.ClientAuth)
	}
	if cfg.MinVersion != tls.VersionTLS12 {
		t.Fatalf("MinVersion = %#x, want TLS 1.2", cfg.MinVersion)
	}
	if cfg.GetCertificate == nil {
		t.Fatal("GetCertificate was not installed")
	}

	// An allowlist installs the SPIFFE verifier.
	cfg, err = NewServerTLSConfig(ServerConfig{
		CertFile:         pki.serverCert,
		KeyFile:          pki.serverKey,
		AllowedSPIFFEIDs: []string{authorizedClientID},
	})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.VerifyPeerCertificate == nil {
		t.Fatal("VerifyPeerCertificate was not installed for an allowlist")
	}
}

func TestNewClientTLSConfigErrors(t *testing.T) {
	pki := newTestPKI(t)

	if _, err := NewClientTLSConfig(ClientConfig{MinVersion: tls.VersionTLS11}); err == nil || !strings.Contains(err.Error(), "unsupported MinVersion") {
		t.Fatalf("error = %v, want unsupported MinVersion", err)
	}

	// A certificate without a key is rejected by the reloader.
	if _, err := NewClientTLSConfig(ClientConfig{CertFile: pki.clientCert}); err == nil || !strings.Contains(err.Error(), "both CertFile and KeyFile") {
		t.Fatalf("error = %v, want missing key failure", err)
	}

	missing := filepath.Join(t.TempDir(), "missing.crt")
	if _, err := NewClientTLSConfig(ClientConfig{CAFile: missing}); err == nil || !strings.Contains(err.Error(), "read CA file") {
		t.Fatalf("error = %v, want CA read failure", err)
	}
}

func TestNewClientTLSConfigModes(t *testing.T) {
	pki := newTestPKI(t)

	cfg, err := NewClientTLSConfig(ClientConfig{
		CertFile:          pki.clientCert,
		KeyFile:           pki.clientKey,
		CAFile:            pki.caFile,
		ServerName:        "localhost",
		MinVersion:        tls.VersionTLS13,
		ExpectedSPIFFEIDs: []string{serverSPIFFEID},
	})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MinVersion != tls.VersionTLS13 {
		t.Fatalf("MinVersion = %#x, want TLS 1.3", cfg.MinVersion)
	}
	if cfg.ServerName != "localhost" {
		t.Fatalf("ServerName = %q, want localhost", cfg.ServerName)
	}
	if cfg.GetClientCertificate == nil {
		t.Fatal("GetClientCertificate was not installed")
	}
	if cfg.RootCAs == nil {
		t.Fatal("RootCAs was not populated")
	}
	if cfg.VerifyPeerCertificate == nil {
		t.Fatal("VerifyPeerCertificate was not installed for an allowlist")
	}

	// One-way TLS needs no client keypair.
	cfg, err = NewClientTLSConfig(ClientConfig{CAFile: pki.caFile})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.GetClientCertificate != nil {
		t.Fatal("GetClientCertificate was installed without a client keypair")
	}
}

func TestCredentialsErrors(t *testing.T) {
	if _, err := ServerCredentials(ServerConfig{MinVersion: tls.VersionTLS11}); err == nil {
		t.Fatal("ServerCredentials accepted an unsupported MinVersion")
	}
	if _, err := ClientCredentials(ClientConfig{MinVersion: tls.VersionTLS11}); err == nil {
		t.Fatal("ClientCredentials accepted an unsupported MinVersion")
	}
}

func TestCertReloaderReturnsCachedCertificate(t *testing.T) {
	pki := newTestPKI(t)
	reloader, err := newCertReloader(pki.serverCert, pki.serverKey)
	if err != nil {
		t.Fatal(err)
	}

	first, err := reloader.getCertificate()
	if err != nil {
		t.Fatal(err)
	}
	// Touch the files so the mtime comparison fails and the reload path runs.
	future := time.Now().Add(time.Second)
	for _, path := range []string{pki.serverCert, pki.serverKey} {
		if err := os.Chtimes(path, future, future); err != nil {
			t.Fatal(err)
		}
	}
	second, err := reloader.getCertificate()
	if err != nil {
		t.Fatal(err)
	}
	if second == nil || len(second.Certificate) == 0 {
		t.Fatal("reloaded certificate is empty")
	}
	if first == second {
		t.Fatal("expected a fresh certificate value after touching the files")
	}
}
