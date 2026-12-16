package main

import (
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/radryc/tlsx/pki"
)

func captureStdout(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	runErr := fn()
	_ = w.Close()
	os.Stdout = old
	data, _ := io.ReadAll(r)
	_ = r.Close()
	return string(data), runErr
}

func generateBundle(t *testing.T) *pki.Bundle {
	t.Helper()
	bundle, err := pki.Generate(pki.Options{
		Dir:         t.TempDir(),
		TrustDomain: pki.DefaultTrustDomain,
		Validity:    24 * time.Hour,
		CAValidity:  48 * time.Hour,
		Services: []pki.Service{
			{Name: "monofs-server", Namespace: "monofs", DNSNames: []string{"node-a"}},
			{Name: "doctor-query", Namespace: "doctor"},
		},
	})
	if err != nil {
		t.Fatalf("pki.Generate: %v", err)
	}
	return bundle
}

func TestDefaultServices(t *testing.T) {
	t.Parallel()

	services := defaultServices()
	if len(services) == 0 {
		t.Fatal("defaultServices is empty")
	}
	seen := make(map[string]bool, len(services))
	for _, svc := range services {
		if svc.Name == "" || svc.Namespace == "" {
			t.Fatalf("incomplete service: %+v", svc)
		}
		if seen[svc.Name] {
			t.Fatalf("duplicate service %q", svc.Name)
		}
		seen[svc.Name] = true
	}
	for _, want := range []string{"monofs-server", "guardiand", "doctor-query", "lb-edge", "agent", "atlasd", "atlas-agent", "atlas-gateway", "kestrel"} {
		if !seen[want] {
			t.Fatalf("defaultServices missing %q", want)
		}
	}
}

func TestAllowedIDs(t *testing.T) {
	t.Parallel()

	bundle := &pki.Bundle{Services: map[string]pki.ServiceBundle{
		"b": {SPIFFEID: "spiffe://strata.local/b"},
		"a": {SPIFFEID: "spiffe://strata.local/a"},
		"c": {},
	}}
	ids := allowedIDs(bundle)
	if len(ids) != 2 {
		t.Fatalf("allowedIDs = %v", ids)
	}
	if !sort.StringsAreSorted(ids) {
		t.Fatalf("allowedIDs not sorted: %v", ids)
	}
	if ids[0] != "spiffe://strata.local/a" {
		t.Fatalf("allowedIDs = %v", ids)
	}
}

func TestEnvKey(t *testing.T) {
	t.Parallel()

	tests := map[string]string{
		"monofs-server": "STRATA_TLS_MONOFS_SERVER",
		"a.b-c":         "STRATA_TLS_A_B_C",
		"UPPER":         "STRATA_TLS_UPPER",
	}
	for in, want := range tests {
		if got := envKey(in); got != want {
			t.Fatalf("envKey(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestAbsHelpers(t *testing.T) {
	t.Parallel()

	abs := t.TempDir()
	path := filepath.Join(abs, "cert.pem")
	if got := absKey(path); got != path {
		t.Fatalf("absKey = %q, want %q", got, path)
	}
	if got := absCA(path); got != path {
		t.Fatalf("absCA = %q, want %q", got, path)
	}
	// Relative paths are resolved against the working directory.
	if got := absKey("relative.pem"); !filepath.IsAbs(got) {
		t.Fatalf("absKey(relative) = %q", got)
	}
}

func TestWriteEnvFiles(t *testing.T) {
	t.Parallel()

	bundle := generateBundle(t)
	if err := writeEnvFiles(bundle); err != nil {
		t.Fatalf("writeEnvFiles: %v", err)
	}
	path := filepath.Join(bundle.Dir, "mtls.env")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read env file: %v", err)
	}
	body := string(data)
	if !strings.Contains(body, "STRATA_TLS_MONOFS_SERVER_MODE=required") {
		t.Fatalf("env file missing monofs-server mode:\n%s", body)
	}
	if !strings.Contains(body, "STRATA_TLS_MONOFS_SERVER_PQC=preferred") {
		t.Fatalf("env file missing monofs-server PQC:\n%s", body)
	}
	if !strings.Contains(body, "STRATA_TLS_DOCTOR_QUERY_CERT_FILE=") {
		t.Fatalf("env file missing doctor-query cert:\n%s", body)
	}
	// The order must be deterministic (sorted by service name).
	if strings.Index(body, "doctor-query") > strings.Index(body, "monofs-server") {
		t.Fatalf("env file is not sorted:\n%s", body)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("env file mode = %o, want 600", info.Mode().Perm())
	}
}

func TestRunGenVerifyEnvList(t *testing.T) {
	dir := t.TempDir()

	out, err := captureStdout(t, func() error {
		return runGen([]string{"--dir", dir, "--trust-domain", "test.local"})
	})
	if err != nil {
		t.Fatalf("runGen: %v", err)
	}
	if !strings.Contains(out, "generated") {
		t.Fatalf("runGen output = %q", out)
	}
	bundle, err := pki.LoadManifest(dir)
	if err != nil {
		t.Fatalf("LoadManifest: %v", err)
	}
	if bundle.TrustDomain != "test.local" {
		t.Fatalf("trust domain = %q", bundle.TrustDomain)
	}
	if _, err := os.Stat(filepath.Join(dir, "mtls.env")); err != nil {
		t.Fatalf("mtls.env missing: %v", err)
	}

	if out, err := captureStdout(t, func() error { return runVerify([]string{"--dir", dir}) }); err != nil {
		t.Fatalf("runVerify: %v\n%s", err, out)
	}

	out, err = captureStdout(t, func() error {
		return runEnv([]string{"--dir", dir, "--service", "monofs-server", "--mode", "optional", "--pqc", "required"})
	})
	if err != nil {
		t.Fatalf("runEnv: %v", err)
	}
	if !strings.Contains(out, "STRATA_TLS_MODE=optional") || !strings.Contains(out, "STRATA_TLS_PQC=required") || !strings.Contains(out, "STRATA_TLS_ALLOWED_SPIFFE_IDS=") {
		t.Fatalf("runEnv output = %q", out)
	}

	if _, err := captureStdout(t, func() error { return runList(nil) }); err != nil {
		t.Fatalf("runList: %v", err)
	}
}

func TestRunErrors(t *testing.T) {
	dir := t.TempDir()

	if _, err := captureStdout(t, func() error { return runEnv([]string{"--dir", dir}) }); err == nil {
		t.Fatal("runEnv accepted a missing --service")
	}
	if _, err := captureStdout(t, func() error { return runVerify([]string{"--dir", dir}) }); err == nil {
		t.Fatal("runVerify accepted an empty directory")
	}

	generateDir := t.TempDir()
	if _, err := captureStdout(t, func() error { return runGen([]string{"--dir", generateDir}) }); err != nil {
		t.Fatalf("runGen: %v", err)
	}
	if _, err := captureStdout(t, func() error {
		return runEnv([]string{"--dir", generateDir, "--service", "nope"})
	}); err == nil {
		t.Fatal("runEnv accepted an unknown service")
	}
	if _, err := captureStdout(t, func() error {
		return runEnv([]string{"--dir", generateDir, "--service", "monofs-server", "--pqc", "invalid"})
	}); err == nil {
		t.Fatal("runEnv accepted an invalid --pqc")
	}
}
