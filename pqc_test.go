package tlsx

import (
	"crypto/tls"
	"net"
	"slices"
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
	wantPreferred := []tls.CurveID{
		tls.X25519MLKEM768,
		tls.SecP256r1MLKEM768,
		tls.SecP384r1MLKEM1024,
		tls.X25519,
		tls.CurveP256,
	}
	if !slices.Equal(server.CurvePreferences, wantPreferred) {
		t.Fatalf("server curves = %v, want %v", server.CurvePreferences, wantPreferred)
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
	wantRequired := []tls.CurveID{
		tls.X25519MLKEM768,
		tls.SecP256r1MLKEM768,
		tls.SecP384r1MLKEM1024,
	}
	if !slices.Equal(client.CurvePreferences, wantRequired) {
		t.Fatalf("client required curves = %v, want %v", client.CurvePreferences, wantRequired)
	}
	for _, curve := range client.CurvePreferences {
		if curve == tls.X25519 || curve == tls.CurveP256 {
			t.Fatalf("required PQC kept classical curve %v", curve)
		}
	}
}

func TestApplyPQCAndHelpers(t *testing.T) {
	if !IsPQCurve(tls.X25519MLKEM768) || !IsPQCurve(tls.SecP256r1MLKEM768) || !IsPQCurve(tls.SecP384r1MLKEM1024) {
		t.Fatal("IsPQCurve did not recognize all hybrid ML-KEM groups")
	}
	if IsPQCurve(tls.X25519) {
		t.Fatal("IsPQCurve reported classical X25519 as PQ")
	}
	cfg, err := ApplyPQC(nil, "required")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MinVersion != tls.VersionTLS13 || len(cfg.CurvePreferences) != 3 {
		t.Fatalf("ApplyPQC unexpected config: %+v", cfg)
	}
}

func TestPQHandshakeNegotiation(t *testing.T) {
	pki := newTestPKI(t)
	serverCfg, err := NewServerTLSConfig(ServerConfig{
		CertFile: pki.serverCert,
		KeyFile:  pki.serverKey,
		PQC:      "required",
	})
	if err != nil {
		t.Fatal(err)
	}
	clientCfg, err := NewClientTLSConfig(ClientConfig{
		CAFile:     pki.caFile,
		ServerName: "localhost",
		PQC:        "required",
	})
	if err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	srvErrCh := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			srvErrCh <- err
			return
		}
		defer conn.Close()
		srv := tls.Server(conn, serverCfg)
		if err := srv.Handshake(); err != nil {
			srvErrCh <- err
			return
		}
		_, _ = srv.Write([]byte("ok"))
		srvErrCh <- nil
	}()

	cli, err := tls.Dial("tcp", ln.Addr().String(), clientCfg)
	if err != nil {
		t.Fatalf("client dial/handshake failed: %v", err)
	}
	defer cli.Close()
	if err := <-srvErrCh; err != nil {
		t.Fatalf("server handshake failed: %v", err)
	}

	state := cli.ConnectionState()
	if !IsPQNegotiated(state) {
		t.Fatalf("expected PQ handshake, got version=%x curve=%v", state.Version, state.CurveID)
	}
	if state.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("negotiated CurveID = %v, want X25519MLKEM768", state.CurveID)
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
