package tlsx

import (
	"crypto/tls"
	"testing"
)

func TestNewTLSConfigsApplyPQC(t *testing.T) {
	pki := newTestPKI(t)
	server, err := NewServerTLSConfig(ServerConfig{
		CertFile: pki.serverCert,
		KeyFile:  pki.serverKey,
		PQC:      "preferred",
	})
	if err != nil {
		t.Fatal(err)
	}
	if server.MinVersion != tls.VersionTLS13 {
		t.Fatalf("server MinVersion = %x, want TLS 1.3", server.MinVersion)
	}
	if len(server.CurvePreferences) == 0 || server.CurvePreferences[0] != tls.X25519MLKEM768 {
		t.Fatalf("server curves = %v, want X25519MLKEM768 first", server.CurvePreferences)
	}

	client, err := NewClientTLSConfig(ClientConfig{
		CAFile:     pki.caFile,
		ServerName: "server",
		PQC:        "required",
	})
	if err != nil {
		t.Fatal(err)
	}
	if client.MinVersion != tls.VersionTLS13 {
		t.Fatalf("client MinVersion = %x, want TLS 1.3", client.MinVersion)
	}
	for _, curve := range client.CurvePreferences {
		if curve == tls.X25519 || curve == tls.CurveP256 {
			t.Fatalf("required PQC kept classical curve %v", curve)
		}
	}
}

func TestNewTLSConfigsWithoutPQCPreserveLegacy(t *testing.T) {
	pki := newTestPKI(t)
	server, err := NewServerTLSConfig(ServerConfig{
		CertFile: pki.serverCert,
		KeyFile:  pki.serverKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	if server.MinVersion != tls.VersionTLS12 {
		t.Fatalf("legacy server MinVersion = %x, want TLS 1.2", server.MinVersion)
	}
	if len(server.CurvePreferences) != 0 {
		t.Fatalf("legacy server curves = %v, want none", server.CurvePreferences)
	}
}

func TestEnforcePQPolicyRejectsUnknown(t *testing.T) {
	pki := newTestPKI(t)
	if _, err := NewServerTLSConfig(ServerConfig{
		CertFile: pki.serverCert,
		KeyFile:  pki.serverKey,
		PQC:      "sometimes",
	}); err == nil {
		t.Fatal("expected unknown PQC policy to fail")
	}
}
