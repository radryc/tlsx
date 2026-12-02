package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testCA(t *testing.T, notBefore, notAfter time.Time) (*x509.Certificate, *ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatalf("generate CA serial: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	return cert, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func ecKeyPEM(t *testing.T, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal EC key: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func writeTestFiles(t *testing.T, dir string, caPEM, keyPEM []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "ca.crt"), caPEM, 0o600); err != nil {
		t.Fatalf("write ca.crt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ca.key"), keyPEM, 0o600); err != nil {
		t.Fatalf("write ca.key: %v", err)
	}
}

func TestGenerateValidationErrors(t *testing.T) {
	tests := []struct {
		name string
		opts func(dir string) Options
		want string
	}{
		{
			name: "missing directory",
			opts: func(string) Options {
				return Options{Services: []Service{{Name: "api"}}}
			},
			want: "output directory is required",
		},
		{
			name: "no services",
			opts: func(dir string) Options { return Options{Dir: dir} },
			want: "at least one service is required",
		},
		{
			name: "blank service name",
			opts: func(dir string) Options {
				return Options{Dir: dir, Services: []Service{{Name: "   "}}}
			},
			want: "service name is required",
		},
		{
			name: "service name with slash",
			opts: func(dir string) Options {
				return Options{Dir: dir, Services: []Service{{Name: "a/b"}}}
			},
			want: "invalid service name",
		},
		{
			name: "service name with parent dir",
			opts: func(dir string) Options {
				return Options{Dir: dir, Services: []Service{{Name: ".."}}}
			},
			want: "invalid service name",
		},
		{
			name: "namespace with slash",
			opts: func(dir string) Options {
				return Options{Dir: dir, Services: []Service{{Name: "api", Namespace: "a/b"}}}
			},
			want: "invalid namespace",
		},
		{
			name: "namespace with parent dir",
			opts: func(dir string) Options {
				return Options{Dir: dir, Services: []Service{{Name: "api", Namespace: "../x"}}}
			},
			want: "invalid namespace",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			_, err := Generate(tc.opts(dir))
			if err == nil {
				t.Fatalf("Generate succeeded, want error containing %q", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %q, want it to contain %q", err, tc.want)
			}
		})
	}
}

func TestGenerateDefaults(t *testing.T) {
	dir := t.TempDir()
	before := time.Now()
	bundle, err := Generate(Options{Dir: dir, Services: []Service{{Name: "api", Namespace: "ns"}}})
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if bundle.TrustDomain != DefaultTrustDomain {
		t.Fatalf("trust domain = %q, want %q", bundle.TrustDomain, DefaultTrustDomain)
	}
	svc := bundle.Services["api"]
	if got, want := svc.SPIFFEID, "spiffe://"+DefaultTrustDomain+"/ns/ns/sa/api"; got != want {
		t.Fatalf("SPIFFE ID = %q, want %q", got, want)
	}

	leaf := loadLeafFromBundle(t, svc)
	if d := leaf.NotAfter.Sub(before); d < 29*24*time.Hour || d > 31*24*time.Hour {
		t.Fatalf("default leaf validity = %s, want about 30 days", d)
	}

	caPEM, err := os.ReadFile(bundle.CAFile)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(caPEM)
	if block == nil {
		t.Fatal("CA file is not PEM")
	}
	caCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if d := caCert.NotAfter.Sub(before); d < 364*24*time.Hour || d > 366*24*time.Hour {
		t.Fatalf("default CA validity = %s, want about 365 days", d)
	}

	// Explicit zero durations take the same defaults.
	second, err := Generate(Options{Dir: t.TempDir(), Validity: -time.Hour, CAValidity: -time.Hour, Services: []Service{{Name: "api"}}})
	if err != nil {
		t.Fatalf("Generate with negative durations: %v", err)
	}
	if leaf := loadLeafFromBundle(t, second.Services["api"]); time.Until(leaf.NotAfter) < 29*24*time.Hour {
		t.Fatalf("negative validity was not defaulted: %s", time.Until(leaf.NotAfter))
	}
}

func TestGenerateCAValidityRaisedToLeafValidity(t *testing.T) {
	dir := t.TempDir()
	before := time.Now()
	bundle, err := Generate(Options{
		Dir:        dir,
		Validity:   48 * time.Hour,
		CAValidity: time.Hour,
		Services:   []Service{{Name: "api"}},
	})
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	caPEM, err := os.ReadFile(bundle.CAFile)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(caPEM)
	caCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if d := caCert.NotAfter.Sub(before); d < 47*time.Hour {
		t.Fatalf("CA validity = %s, want at least the 48h leaf validity", d)
	}
}

func TestGenerateOutputDirIsFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "out")
	if err := os.WriteFile(path, []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Generate(Options{Dir: path, Services: []Service{{Name: "api"}}})
	if err == nil || !strings.Contains(err.Error(), "create output directory") {
		t.Fatalf("error = %v, want create output directory failure", err)
	}
}

func TestGenerateServicePathIsFile(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "api"), []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Generate(Options{Dir: dir, Services: []Service{{Name: "api"}}})
	if err == nil || !strings.Contains(err.Error(), "pki: create") {
		t.Fatalf("error = %v, want service directory creation failure", err)
	}
}

func TestGenerateInvalidSPIFFEID(t *testing.T) {
	_, err := Generate(Options{
		Dir:      t.TempDir(),
		Services: []Service{{Name: "api", SPIFFEID: "://missing-scheme"}},
	})
	if err == nil || !strings.Contains(err.Error(), "invalid SPIFFE ID") {
		t.Fatalf("error = %v, want invalid SPIFFE ID", err)
	}
}

func TestGenerateManifestWriteFailure(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, ManifestFile), 0o700); err != nil {
		t.Fatal(err)
	}
	_, err := Generate(Options{Dir: dir, Services: []Service{{Name: "api"}}})
	if err == nil || !strings.Contains(err.Error(), "pki: write") {
		t.Fatalf("error = %v, want manifest write failure", err)
	}
}

func TestGenerateCAWriteFailure(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("file permissions are not enforced for root")
	}
	base := t.TempDir()
	dir := filepath.Join(base, "out")
	if err := os.Mkdir(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

	_, err := Generate(Options{Dir: dir, Services: []Service{{Name: "api"}}})
	if err == nil || !strings.Contains(err.Error(), "pki: write") {
		t.Fatalf("error = %v, want CA write failure", err)
	}
}

func TestGenerateCAKeyPathIsDirectory(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "ca.key"), 0o700); err != nil {
		t.Fatal(err)
	}
	_, err := Generate(Options{Dir: dir, Services: []Service{{Name: "api"}}})
	if err == nil || !strings.Contains(err.Error(), "ca.key") {
		t.Fatalf("error = %v, want CA key write failure", err)
	}
}

func TestGenerateKeyPathIsDirectory(t *testing.T) {
	dir := t.TempDir()
	svcDir := filepath.Join(dir, "api")
	if err := os.MkdirAll(filepath.Join(svcDir, "tls.key"), 0o700); err != nil {
		t.Fatal(err)
	}
	_, err := Generate(Options{Dir: dir, Force: true, Services: []Service{{Name: "api"}}})
	if err == nil || !strings.Contains(err.Error(), "tls.key") {
		t.Fatalf("error = %v, want leaf key write failure", err)
	}
}

func TestGenerateServiceCAPathIsDirectory(t *testing.T) {
	dir := t.TempDir()
	svcDir := filepath.Join(dir, "api")
	if err := os.MkdirAll(filepath.Join(svcDir, "ca.crt"), 0o700); err != nil {
		t.Fatal(err)
	}
	_, err := Generate(Options{Dir: dir, Force: true, Services: []Service{{Name: "api"}}})
	if err == nil || !strings.Contains(err.Error(), "ca.crt") {
		t.Fatalf("error = %v, want service CA write failure", err)
	}
}

func TestGenerateLeafWriteFailure(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("file permissions are not enforced for root")
	}
	dir := t.TempDir()
	svcDir := filepath.Join(dir, "api")
	if err := os.Mkdir(svcDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(svcDir, 0o700) })

	_, err := Generate(Options{Dir: dir, Force: true, Services: []Service{{Name: "api"}}})
	if err == nil || !strings.Contains(err.Error(), "pki: write") {
		t.Fatalf("error = %v, want leaf write failure", err)
	}
}

func TestReuseCAMissingMaterial(t *testing.T) {
	t.Run("missing certificate", func(t *testing.T) {
		_, err := Generate(Options{Dir: t.TempDir(), ReuseCA: true, Services: []Service{{Name: "api"}}})
		if err == nil || !strings.Contains(err.Error(), "reuse CA") {
			t.Fatalf("error = %v, want missing CA certificate", err)
		}
	})

	t.Run("missing key", func(t *testing.T) {
		dir := t.TempDir()
		_, _, caPEM := testCA(t, time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
		if err := os.WriteFile(filepath.Join(dir, "ca.crt"), caPEM, 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := Generate(Options{Dir: dir, ReuseCA: true, Services: []Service{{Name: "api"}}})
		if err == nil || !strings.Contains(err.Error(), "reuse CA key") {
			t.Fatalf("error = %v, want missing CA key", err)
		}
	})
}

func TestReuseCAInvalidMaterial(t *testing.T) {
	_, caKey, caPEM := testCA(t, time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaPKCS8, err := x509.MarshalPKCS8PrivateKey(rsaKey)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name    string
		certPEM []byte
		keyPEM  []byte
		want    string
	}{
		{
			name:    "certificate is not PEM",
			certPEM: []byte("not a certificate"),
			keyPEM:  ecKeyPEM(t, caKey),
			want:    "CA certificate is not PEM",
		},
		{
			name:    "certificate DER is invalid",
			certPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("junk")}),
			keyPEM:  ecKeyPEM(t, caKey),
			want:    "parse CA certificate",
		},
		{
			name:    "key is not PEM",
			certPEM: caPEM,
			keyPEM:  []byte("not a key"),
			want:    "CA key is not PEM",
		},
		{
			name:    "key is RSA",
			certPEM: caPEM,
			keyPEM:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: rsaPKCS8}),
			want:    "CA key is not ECDSA",
		},
		{
			name:    "key DER is unsupported",
			certPEM: caPEM,
			keyPEM:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("junk")}),
			want:    "unsupported CA key format",
		},
		{
			name:    "key does not match certificate",
			certPEM: caPEM,
			keyPEM:  ecKeyPEM(t, otherKey),
			want:    "does not match",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeTestFiles(t, dir, tc.certPEM, tc.keyPEM)
			_, err := Generate(Options{Dir: dir, ReuseCA: true, Services: []Service{{Name: "api"}}})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

func TestReuseCAExpired(t *testing.T) {
	dir := t.TempDir()
	_, key, caPEM := testCA(t, time.Now().Add(-48*time.Hour), time.Now().Add(-time.Hour))
	writeTestFiles(t, dir, caPEM, ecKeyPEM(t, key))

	_, err := Generate(Options{Dir: dir, ReuseCA: true, Services: []Service{{Name: "api"}}})
	if err == nil || !strings.Contains(err.Error(), "CA expired") {
		t.Fatalf("error = %v, want expired CA", err)
	}
}

func TestReuseCASEC1Key(t *testing.T) {
	dir := t.TempDir()
	_, key, caPEM := testCA(t, time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	writeTestFiles(t, dir, caPEM, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))

	bundle, err := Generate(Options{Dir: dir, ReuseCA: true, Services: []Service{{Name: "api"}}})
	if err != nil {
		t.Fatalf("Generate with SEC1 CA key: %v", err)
	}
	if _, ok := bundle.Services["api"]; !ok {
		t.Fatal("service certificate was not generated")
	}
}

func TestParseECPrivateKeyFormats(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	sec1, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaPKCS8, err := x509.MarshalPKCS8PrivateKey(rsaKey)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name    string
		raw     []byte
		wantErr string
	}{
		{name: "pkcs8", raw: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})},
		{name: "sec1", raw: pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: sec1})},
		{name: "not pem", raw: []byte("garbage"), wantErr: "CA key is not PEM"},
		{name: "rsa", raw: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: rsaPKCS8}), wantErr: "CA key is not ECDSA"},
		{name: "unknown der", raw: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("junk")}), wantErr: "unsupported CA key format"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseECPrivateKey(tc.raw)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("error = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseECPrivateKey: %v", err)
			}
			if !got.Equal(key) {
				t.Fatal("parsed key does not match the generated key")
			}
		})
	}
}

func TestDefaultDNSNamesDeduplicates(t *testing.T) {
	got := defaultDNSNames(Service{
		Name:     "localhost",
		DNSNames: []string{"", "   ", "localhost", " extra.example "},
	})
	want := []string{"localhost", "extra.example"}
	if len(got) != len(want) {
		t.Fatalf("DNS names = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("DNS names = %v, want %v", got, want)
		}
	}
}

func TestLoadManifestErrors(t *testing.T) {
	if _, err := LoadManifest(t.TempDir()); err == nil || !strings.Contains(err.Error(), "read manifest") {
		t.Fatalf("error = %v, want read manifest failure", err)
	}

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ManifestFile), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadManifest(dir); err == nil || !strings.Contains(err.Error(), "decode manifest") {
		t.Fatalf("error = %v, want decode manifest failure", err)
	}
}

func TestVerifyManifestErrors(t *testing.T) {
	if _, err := Verify(t.TempDir()); err == nil {
		t.Fatal("Verify accepted a directory without a manifest")
	}

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ManifestFile), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(dir); err == nil || !strings.Contains(err.Error(), "decode manifest") {
		t.Fatalf("error = %v, want decode manifest failure", err)
	}
}

func TestVerifyMissingCAFile(t *testing.T) {
	dir := t.TempDir()
	bundle, err := Generate(Options{Dir: dir, Services: []Service{{Name: "api"}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(bundle.CAFile); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(dir); err == nil || !strings.Contains(err.Error(), "read CA") {
		t.Fatalf("error = %v, want read CA failure", err)
	}
}

func TestVerifyCAHasNoCertificates(t *testing.T) {
	dir := t.TempDir()
	bundle, err := Generate(Options{Dir: dir, Services: []Service{{Name: "api"}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bundle.CAFile, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(dir); err == nil || !strings.Contains(err.Error(), "no certificates") {
		t.Fatalf("error = %v, want empty CA pool failure", err)
	}
}

func TestVerifyRejectsForeignCertificate(t *testing.T) {
	dir := t.TempDir()
	bundle, err := Generate(Options{Dir: dir, Services: []Service{{Name: "api", Namespace: "ns"}}})
	if err != nil {
		t.Fatal(err)
	}
	otherDir := t.TempDir()
	other, err := Generate(Options{Dir: otherDir, Services: []Service{{Name: "api", Namespace: "ns"}}})
	if err != nil {
		t.Fatal(err)
	}

	svc := bundle.Services["api"]
	otherSvc := other.Services["api"]
	certPEM, err := os.ReadFile(otherSvc.CertFile)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := os.ReadFile(otherSvc.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(svc.CertFile, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(svc.KeyFile, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	errs, err := Verify(dir)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if len(errs) == 0 {
		t.Fatal("Verify accepted a certificate signed by a foreign CA")
	}
	if !strings.Contains(errs[0].Error(), "chain verification") {
		t.Fatalf("error = %v, want a chain verification failure", errs[0])
	}
}

func TestVerifyDetectsExpiredLeaf(t *testing.T) {
	dir := t.TempDir()
	bundle, err := Generate(Options{Dir: dir, Services: []Service{{Name: "api", Namespace: "ns"}}})
	if err != nil {
		t.Fatal(err)
	}
	caCert, caKey := loadCA(t, bundle)
	svc := bundle.Services["api"]
	writeLeaf(t, caCert, caKey, svc.CertFile, svc.KeyFile, svc.SPIFFEID, time.Now().Add(-48*time.Hour), time.Now().Add(-24*time.Hour))

	errs, err := Verify(dir)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !containsError(errs, "expired") {
		t.Fatalf("errors = %v, want an expired certificate error", errs)
	}
}

func TestVerifyDetectsMissingSPIFFEID(t *testing.T) {
	dir := t.TempDir()
	bundle, err := Generate(Options{Dir: dir, Services: []Service{{Name: "api", Namespace: "ns"}}})
	if err != nil {
		t.Fatal(err)
	}
	svc := bundle.Services["api"]
	svc.SPIFFEID = "spiffe://strata.local/ns/ns/sa/someone-else"
	bundle.Services["api"] = svc
	raw, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ManifestFile), raw, 0o600); err != nil {
		t.Fatal(err)
	}

	errs, err := Verify(dir)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !containsError(errs, "missing SPIFFE ID") {
		t.Fatalf("errors = %v, want a missing SPIFFE ID error", errs)
	}
}

func writeFileError(t *testing.T) {
	t.Helper()
	if err := writeFile(filepath.Join(t.TempDir(), "missing", "file"), []byte("x"), 0o600); err == nil {
		t.Fatal("writeFile accepted a path with a missing parent directory")
	}
}

func TestWriteFileErrors(t *testing.T) {
	writeFileError(t)
}

func loadCA(t *testing.T, bundle *Bundle) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	certPEM, err := os.ReadFile(bundle.CAFile)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		t.Fatal("CA file is not PEM")
	}
	caCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := os.ReadFile(bundle.CAKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	caKey, err := parseECPrivateKey(keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return caCert, caKey
}

func writeLeaf(t *testing.T, caCert *x509.Certificate, caKey *ecdsa.PrivateKey, certFile, keyFile, spiffeID string, notBefore, notAfter time.Time) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	uri, err := url.Parse(spiffeID)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatal(err)
	}
	pkixName := svcNameFromSPIFFE(spiffeID)
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: pkixName},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		URIs:         []*url.URL{uri},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
}

func svcNameFromSPIFFE(id string) string {
	parts := strings.Split(id, "/")
	return parts[len(parts)-1]
}

func loadLeafFromBundle(t *testing.T, svc ServiceBundle) *x509.Certificate {
	t.Helper()
	certPEM, err := os.ReadFile(svc.CertFile)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		t.Fatal("leaf file is not PEM")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return leaf
}

func containsError(errs []error, substr string) bool {
	for _, err := range errs {
		if err != nil && strings.Contains(err.Error(), substr) {
			return true
		}
	}
	return false
}
