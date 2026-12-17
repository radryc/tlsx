package pki

import (
	"crypto/tls"
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"
)

func TestCrossCloudSPIFFESAN(t *testing.T) {
	if got := CrossCloudSPIFFEID("", "prod-aws-eu-1", "aws-eu-west-1-reserved"); got != "spiffe://strata/cluster/prod-aws-eu-1/pool/aws-eu-west-1-reserved" {
		t.Fatalf("SPIFFE ID = %q", got)
	}
	dir := t.TempDir()
	bundle, err := GenerateCrossCloud(Options{Dir: dir, Force: true}, []CrossCloudPool{
		{Cluster: "prod-aws-eu-1", Pool: "aws-eu-west-1-reserved", Namespace: "commerce", DNSNames: []string{"spill.aws-eu.strata.internal"}},
		{Cluster: "prod-gcp-eu-1", Pool: "gcp-europe-west1-spot", Namespace: "commerce", DNSNames: []string{"spill.gcp-eu.strata.internal"}},
	})
	if err != nil {
		t.Fatalf("GenerateCrossCloud: %v", err)
	}
	svc, ok := bundle.Services["prod-aws-eu-1-aws-eu-west-1-reserved"]
	if !ok {
		t.Fatalf("missing cross-cloud service bundle: %+v", bundle.Services)
	}
	if svc.SPIFFEID != "spiffe://strata/cluster/prod-aws-eu-1/pool/aws-eu-west-1-reserved" {
		t.Fatalf("bundle SPIFFE ID = %q", svc.SPIFFEID)
	}
	pair, err := tls.LoadX509KeyPair(svc.CertFile, svc.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, uri := range leaf.URIs {
		if uri.String() == svc.SPIFFEID {
			found = true
		}
	}
	if !found {
		t.Fatalf("certificate URIs %v missing %q", leaf.URIs, svc.SPIFFEID)
	}
	if _, err := os.Stat(filepath.Join(dir, "bundle.json")); err != nil {
		t.Fatalf("bundle.json missing: %v", err)
	}
	if errs, err := Verify(dir); err != nil || len(errs) != 0 {
		t.Fatalf("Verify = %v, %v", errs, err)
	}
}
