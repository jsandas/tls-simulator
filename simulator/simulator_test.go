package simulator

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/jsandas/tls-simulator/ftls"
)

// netErrorMock implements net.Error interface for testing isTimeoutError.
type netErrorMock struct {
	timeout bool
}

func (e *netErrorMock) Error() string   { return "mock net error" }
func (e *netErrorMock) Timeout() bool   { return e.timeout }
func (e *netErrorMock) Temporary() bool { return false }

func TestSendClientHelloReturnsPartialResponse(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen: %v", err)
	}
	defer l.Close()

	alertRecord := []byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x2f}
	serverDone := make(chan struct{})

	go func() {
		defer close(serverDone)
		conn, acceptErr := l.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()

		buf := make([]byte, 4096)
		_, _ = conn.Read(buf)
		_, _ = conn.Write(alertRecord)
	}()

	resp, err := sendClientHello(l.Addr().String(), []byte{0x16, 0x03, 0x03, 0x00, 0x04, 0x01, 0x00, 0x00, 0x00})
	if err != nil {
		t.Fatalf("expected partial response to be returned: %v", err)
	}
	if string(resp) != string(alertRecord) {
		t.Fatalf("unexpected partial response: got %x, want %x", resp, alertRecord)
	}
	<-serverDone
}

func TestSendClientHelloRejectsPartialResponseOnConnectionReset(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen: %v", err)
	}
	defer l.Close()

	partialRecord := []byte{0x16, 0x03, 0x03, 0x00, 0x10, 0x02, 0x00}
	serverDone := make(chan struct{})

	go func() {
		defer close(serverDone)
		conn, acceptErr := l.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()

		buf := make([]byte, 4096)
		_, _ = conn.Read(buf)
		_, _ = conn.Write(partialRecord)
		if tcpConn, ok := conn.(*net.TCPConn); ok {
			_ = tcpConn.SetLinger(0)
		}
	}()

	_, err = sendClientHello(l.Addr().String(), []byte{0x16, 0x03, 0x03, 0x00, 0x04, 0x01, 0x00, 0x00, 0x00})
	if err == nil {
		t.Fatal("expected read error when peer resets connection after partial response")
	}
	<-serverDone
}

func TestPerformTLSHandshake(t *testing.T) {
	t.Run("invalid server address format", func(t *testing.T) {
		_, err := PerformTLSHandshake(tls.VersionTLS12, nil, nil, "invalid-address-no-port")
		if err == nil {
			t.Fatal("expected error for invalid server address, got nil")
		}
	})

	t.Run("build ClientHello error", func(t *testing.T) {
		_, err := PerformTLSHandshake(tls.VersionTLS13, nil, []ftls.CurveID{ftls.DH2048}, "example.com:443")
		if err == nil {
			t.Fatal("expected error when ClientHello key shares cannot be built")
		}
	})

	t.Run("connection refused", func(t *testing.T) {
		// Listen and immediately close to get a free port that is guaranteed not accepting connections
		l, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("failed to listen: %v", err)
		}

		addr := l.Addr().String()
		_ = l.Close()

		_, err = PerformTLSHandshake(tls.VersionTLS12, nil, nil, addr)
		if err == nil {
			t.Fatal("expected error for refused connection, got nil")
		}
	})

	t.Run("valid TLS 1.2 handshake", func(t *testing.T) {
		l, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("failed to listen: %v", err)
		}

		serverDone := make(chan struct{})
		defer func() {
			_ = l.Close()
			<-serverDone
		}()

		go func() {
			defer close(serverDone)
			conn, err := l.Accept()
			if err != nil {
				return
			}
			defer conn.Close()

			buf := make([]byte, 4096)
			_, _ = conn.Read(buf)

			sh := &ftls.ServerHelloMsg{
				Vers:        ftls.VersionTLS12,
				Random:      make([]byte, 32),
				CipherSuite: 0xc02f, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
			}

			shBytes, err := sh.Marshal()
			if err != nil {
				return
			}

			shdBytes := []byte{ftls.TypeServerHelloDone, 0x00, 0x00, 0x00}
			payload := append(shBytes, shdBytes...)

			record, err := createTLSRecord(payload)
			if err != nil {
				return
			}

			_, _ = conn.Write(record)

			_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			_, _ = conn.Read(buf)
		}()

		res, err := PerformTLSHandshake(tls.VersionTLS12, nil, nil, l.Addr().String())
		if err != nil {
			t.Fatalf("PerformTLSHandshake failed: %v", err)
		}

		if res.Protocol != tls.VersionTLS12 {
			t.Errorf("expected protocol %d, got %d", tls.VersionTLS12, res.Protocol)
		}

		if res.Cipher != 0xc02f {
			t.Errorf("expected cipher 0xc02f, got 0x%x", res.Cipher)
		}
	})

	t.Run("valid TLS 1.3 handshake", func(t *testing.T) {
		l, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("failed to listen: %v", err)
		}

		serverDone := make(chan struct{})
		defer func() {
			_ = l.Close()
			<-serverDone
		}()

		go func() {
			defer close(serverDone)
			conn, err := l.Accept()
			if err != nil {
				return
			}
			defer conn.Close()

			buf := make([]byte, 4096)
			_, _ = conn.Read(buf)

			sh := &ftls.ServerHelloMsg{
				Vers:             ftls.VersionTLS12, // Legacy version in header for TLS 1.3
				SupportedVersion: ftls.VersionTLS13,
				Random:           make([]byte, 32),
				CipherSuite:      0x1301, // TLS_AES_128_GCM_SHA256
				ServerShare: ftls.KeyShare{
					Group: ftls.X25519,
					Data:  make([]byte, 32),
				},
			}

			shBytes, err := sh.Marshal()
			if err != nil {
				return
			}

			record, err := createTLSRecord(shBytes)
			if err != nil {
				return
			}

			_, _ = conn.Write(record)

			_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			_, _ = conn.Read(buf)
		}()

		res, err := PerformTLSHandshake(tls.VersionTLS13, nil, nil, l.Addr().String())
		if err != nil {
			t.Fatalf("PerformTLSHandshake failed: %v", err)
		}

		if res.Protocol != tls.VersionTLS13 {
			t.Errorf("expected protocol %d, got %d", tls.VersionTLS13, res.Protocol)
		}

		if res.Cipher != 0x1301 {
			t.Errorf("expected cipher 0x1301, got 0x%x", res.Cipher)
		}

		if res.CurveID != ftls.X25519 {
			t.Errorf("expected curve ID X25519, got %d", res.CurveID)
		}
	})

	t.Run("handshake with server key exchange", func(t *testing.T) {
		l, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("failed to listen: %v", err)
		}

		serverDone := make(chan struct{})
		defer func() {
			_ = l.Close()
			<-serverDone
		}()

		go func() {
			defer close(serverDone)
			var combinedPayload []byte

			conn, err := l.Accept()
			if err != nil {
				return
			}
			defer conn.Close()

			buf := make([]byte, 4096)
			_, _ = conn.Read(buf)

			sh := &ftls.ServerHelloMsg{
				Vers:        ftls.VersionTLS12,
				Random:      make([]byte, 32),
				CipherSuite: 0xc02f,
			}

			shBytes, err := sh.Marshal()
			if err != nil {
				return
			}

			combinedPayload = append(combinedPayload, shBytes...)

			ske := &ftls.ServerKeyExchangeMsg{
				Key: []byte{
					0x03,       // named curve
					0x00, 0x1d, // X25519 curve ID
					0x20, // 32 bytes key length
					1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
					17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32,
				},
			}

			skeBytes, err := ske.Marshal()
			if err != nil {
				return
			}

			// Combine ServerHello, ServerKeyExchange, and ServerHelloDone into a single record payload.
			combinedPayload = append(combinedPayload, skeBytes...)
			combinedPayload = append(combinedPayload, ftls.TypeServerHelloDone, 0x00, 0x00, 0x00)

			record, err := createTLSRecord(combinedPayload)
			if err != nil {
				return
			}

			_, _ = conn.Write(record)

			_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			_, _ = conn.Read(buf)
		}()

		res, err := PerformTLSHandshake(tls.VersionTLS12, nil, nil, l.Addr().String())
		if err != nil {
			t.Fatalf("PerformTLSHandshake failed: %v", err)
		}

		if res.CurveID != ftls.X25519 {
			t.Errorf("expected curve ID %v, got %v", ftls.X25519, res.CurveID)
		}
	})

	t.Run("server sends invalid response", func(t *testing.T) {
		l, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("failed to listen: %v", err)
		}

		serverDone := make(chan struct{})
		defer func() {
			_ = l.Close()
			<-serverDone
		}()

		go func() {
			defer close(serverDone)
			conn, err := l.Accept()
			if err != nil {
				return
			}
			defer conn.Close()

			buf := make([]byte, 4096)
			_, _ = conn.Read(buf)
			_, _ = conn.Write([]byte("not a valid tls response"))

			_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			_, _ = conn.Read(buf)
		}()

		_, err = PerformTLSHandshake(tls.VersionTLS12, nil, nil, l.Addr().String())
		if err == nil {
			t.Fatal("expected error for invalid server response, got nil")
		}
	})

	t.Run("server sends no data timeout", func(t *testing.T) {
		l, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("failed to listen: %v", err)
		}

		serverDone := make(chan struct{})
		defer func() {
			_ = l.Close()
			<-serverDone
		}()

		go func() {
			defer close(serverDone)
			conn, err := l.Accept()
			if err != nil {
				return
			}
			defer conn.Close()

			buf := make([]byte, 4096)
			_, _ = conn.Read(buf)

			_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			_, _ = conn.Read(buf)
		}()

		_, err = PerformTLSHandshake(tls.VersionTLS12, nil, nil, l.Addr().String())
		if err == nil {
			t.Fatal("expected error for server timeout with no data, got nil")
		}
	})

	t.Run("fatal alert stops early", func(t *testing.T) {
		l, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("failed to listen: %v", err)
		}

		serverDone := make(chan struct{})
		defer func() {
			_ = l.Close()
			<-serverDone
		}()

		go func() {
			defer close(serverDone)
			conn, err := l.Accept()
			if err != nil {
				return
			}
			defer conn.Close()

			buf := make([]byte, 4096)
			_, _ = conn.Read(buf)
			// Fatal handshake_failure (0x28) while keeping socket open.
			_, _ = conn.Write([]byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28})

			_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			_, _ = conn.Read(buf)
		}()

		_, err = PerformTLSHandshake(tls.VersionTLS12, nil, nil, l.Addr().String())
		if err == nil || !strings.Contains(err.Error(), "TLS alert: handshake_failure (0x28)") {
			t.Fatalf("PerformTLSHandshake() error = %v, want TLS alert handshake_failure", err)
		}
	})

	t.Run("fragmented handshake messages across multiple records", func(t *testing.T) {
		l, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("failed to listen: %v", err)
		}

		serverDone := make(chan struct{})
		defer func() {
			_ = l.Close()
			<-serverDone
		}()

		go func() {
			defer close(serverDone)
			conn, err := l.Accept()
			if err != nil {
				return
			}
			defer conn.Close()

			buf := make([]byte, 4096)
			_, _ = conn.Read(buf)

			sh := &ftls.ServerHelloMsg{
				Vers:        ftls.VersionTLS12,
				Random:      make([]byte, 32),
				CipherSuite: ftls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			}
			shBytes, err := sh.Marshal()
			if err != nil {
				return
			}

			// Empty Certificate message split across two TLS records.
			certMsg := []byte{ftls.TypeCertificate, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00}

			ske := &ftls.ServerKeyExchangeMsg{
				Key: []byte{
					0x03,       // named curve
					0x00, 0x1d, // X25519 curve ID
					0x20, // 32 bytes key length
					1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
					17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32,
				},
			}
			skeBytes, err := ske.Marshal()
			if err != nil {
				return
			}

			stream := append([]byte{}, shBytes...)
			stream = append(stream, certMsg...)
			stream = append(stream, skeBytes...)
			stream = append(stream, ftls.TypeServerHelloDone, 0x00, 0x00, 0x00)

			splitAt := len(shBytes) + 6
			rec1, err := createTLSRecord(stream[:splitAt])
			if err != nil {
				return
			}
			rec2, err := createTLSRecord(stream[splitAt:])
			if err != nil {
				return
			}

			_, _ = conn.Write(rec1)
			_, _ = conn.Write(rec2)

			_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			_, _ = conn.Read(buf)
		}()

		res, err := PerformTLSHandshake(tls.VersionTLS12, nil, nil, l.Addr().String())
		if err != nil {
			t.Fatalf("PerformTLSHandshake failed: %v", err)
		}
		if res.Cipher != ftls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 {
			t.Errorf("Cipher = 0x%04x, want 0x%04x", res.Cipher, ftls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)
		}
		if res.CurveID != ftls.X25519 {
			t.Errorf("CurveID = %v, want %v", res.CurveID, ftls.X25519)
		}
		if res.Error != nil {
			t.Errorf("expected nil res.Error, got %v", res.Error)
		}
	})

	t.Run("TLS 1.2 partial flight without ServerHelloDone succeeds on EOF", func(t *testing.T) {
		l, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("failed to listen: %v", err)
		}

		serverDone := make(chan struct{})
		defer func() {
			_ = l.Close()
			<-serverDone
		}()

		go func() {
			defer close(serverDone)
			conn, err := l.Accept()
			if err != nil {
				return
			}
			defer conn.Close()

			buf := make([]byte, 4096)
			_, _ = conn.Read(buf)

			sh := &ftls.ServerHelloMsg{
				Vers:        ftls.VersionTLS12,
				Random:      make([]byte, 32),
				CipherSuite: ftls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			}
			shBytes, err := sh.Marshal()
			if err != nil {
				return
			}
			record, err := createTLSRecord(shBytes)
			if err != nil {
				return
			}
			_, _ = conn.Write(record)
		}()

		res, err := PerformTLSHandshake(tls.VersionTLS12, nil, nil, l.Addr().String())
		if err != nil {
			t.Fatalf("PerformTLSHandshake failed: %v", err)
		}
		if res.Protocol != tls.VersionTLS12 || res.Cipher != ftls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 {
			t.Fatalf("unexpected result: protocol=%#x cipher=%#x", res.Protocol, res.Cipher)
		}
	})

	t.Run("warning alert after ServerHello is ignored until ServerHelloDone", func(t *testing.T) {
		l, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("failed to listen: %v", err)
		}

		serverDone := make(chan struct{})
		defer func() {
			_ = l.Close()
			<-serverDone
		}()

		go func() {
			defer close(serverDone)
			conn, err := l.Accept()
			if err != nil {
				return
			}
			defer conn.Close()

			buf := make([]byte, 4096)
			_, _ = conn.Read(buf)

			sh := &ftls.ServerHelloMsg{
				Vers:        ftls.VersionTLS12,
				Random:      make([]byte, 32),
				CipherSuite: ftls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			}
			shBytes, err := sh.Marshal()
			if err != nil {
				return
			}
			shRec, err := createTLSRecord(shBytes)
			if err != nil {
				return
			}

			warningAlert := []byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x70} // unrecognized_name warning

			ske := &ftls.ServerKeyExchangeMsg{
				Key: []byte{
					0x03,       // named curve
					0x00, 0x1d, // X25519 curve ID
					0x20, // 32 bytes key length
					1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
					17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32,
				},
			}
			skeBytes, err := ske.Marshal()
			if err != nil {
				return
			}
			tail := append(skeBytes, ftls.TypeServerHelloDone, 0x00, 0x00, 0x00)
			tailRec, err := createTLSRecord(tail)
			if err != nil {
				return
			}

			_, _ = conn.Write(shRec)
			_, _ = conn.Write(warningAlert)
			_, _ = conn.Write(tailRec)

			_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			_, _ = conn.Read(buf)
		}()

		res, err := PerformTLSHandshake(tls.VersionTLS12, nil, nil, l.Addr().String())
		if err != nil {
			t.Fatalf("PerformTLSHandshake failed: %v", err)
		}
		if res.CurveID != ftls.X25519 {
			t.Errorf("CurveID = %v, want %v", res.CurveID, ftls.X25519)
		}
		if res.Error != nil {
			t.Errorf("expected nil res.Error, got %v", res.Error)
		}
	})
}

func TestBuildClientHello(t *testing.T) {
	t.Run("TLS 1.2 defaults", func(t *testing.T) {
		ch, err := buildClientHello(tls.VersionTLS12, nil, nil, "example.com")
		if err != nil {
			t.Fatalf("unexpected error building ClientHello: %v", err)
		}

		if ch.Vers != tls.VersionTLS12 {
			t.Errorf("expected version %d, got %d", tls.VersionTLS12, ch.Vers)
		}

		if ch.ServerName != "example.com" {
			t.Errorf("expected SNI example.com, got %s", ch.ServerName)
		}

		if len(ch.CipherSuites) != len(ftls.DefaultCipherSuitesForSimulator) {
			t.Errorf("expected default cipher suites length %d, got %d", len(ftls.DefaultCipherSuitesForSimulator), len(ch.CipherSuites))
		}

		if len(ch.SupportedCurves) != len(ftls.DefaultCurves) {
			t.Errorf("expected default curves length %d, got %d", len(ftls.DefaultCurves), len(ch.SupportedCurves))
		}
	})

	t.Run("TLS 1.3 defaults", func(t *testing.T) {
		ch, err := buildClientHello(tls.VersionTLS13, nil, nil, "example.com")
		if err != nil {
			t.Fatalf("unexpected error building ClientHello: %v", err)
		}

		if len(ch.SupportedVersions) != 1 || ch.SupportedVersions[0] != tls.VersionTLS13 {
			t.Errorf("expected supported versions [1304], got %v", ch.SupportedVersions)
		}

		if len(ch.CipherSuites) != len(ftls.DefaultCipherSuitesTLS13) {
			t.Errorf("expected TLS 1.3 default ciphers length %d, got %d",
				len(ftls.DefaultCipherSuitesTLS13), len(ch.CipherSuites))
		}

		if len(ch.KeyShares) != 2 {
			t.Fatalf("expected 2 default TLS 1.3 key shares, got %d", len(ch.KeyShares))
		}
		if ch.KeyShares[0].Group != ftls.X25519MLKEM768 || ch.KeyShares[1].Group != ftls.X25519 {
			t.Fatalf("unexpected default TLS 1.3 key share groups: %+v", ch.KeyShares)
		}
	})

	t.Run("custom ciphers and curves", func(t *testing.T) {
		ciphers := []uint16{0xc02f, 0xc030}
		curves := []ftls.CurveID{ftls.X25519}
		ch, err := buildClientHello(tls.VersionTLS12, ciphers, curves, "custom.test")
		if err != nil {
			t.Fatalf("unexpected error building ClientHello: %v", err)
		}

		if len(ch.CipherSuites) != 2 || ch.CipherSuites[0] != 0xc02f {
			t.Errorf("unexpected cipher suites: %v", ch.CipherSuites)
		}

		if len(ch.SupportedCurves) != 1 || ch.SupportedCurves[0] != ftls.X25519 {
			t.Errorf("unexpected curves: %v", ch.SupportedCurves)
		}
	})

	t.Run("PQC-only curves use ML-KEM key share", func(t *testing.T) {
		ch, err := buildClientHello(tls.VersionTLS13, nil, []ftls.CurveID{ftls.X25519MLKEM768}, "pqc.test")
		if err != nil {
			t.Fatalf("unexpected error building ClientHello: %v", err)
		}

		if len(ch.KeyShares) != 1 {
			t.Fatalf("expected exactly one key share, got %d", len(ch.KeyShares))
		}

		if ch.KeyShares[0].Group != ftls.X25519MLKEM768 {
			t.Fatalf("expected key share group %v, got %v", ftls.X25519MLKEM768, ch.KeyShares[0].Group)
		}

		if got, want := len(ch.KeyShares[0].Data), 32+mlkem.EncapsulationKeySize768; got != want {
			t.Fatalf("unexpected key share length: got %d, want %d", got, want)
		}
	})

	t.Run("SecP384r1MLKEM1024 uses matching hybrid key share", func(t *testing.T) {
		ch, err := buildClientHello(tls.VersionTLS13, nil, []ftls.CurveID{ftls.SecP384r1MLKEM1024}, "pqc.test")
		if err != nil {
			t.Fatalf("unexpected error building ClientHello: %v", err)
		}

		if len(ch.KeyShares) != 1 {
			t.Fatalf("expected exactly one key share, got %d", len(ch.KeyShares))
		}
		if ch.KeyShares[0].Group != ftls.SecP384r1MLKEM1024 {
			t.Fatalf("expected key share group %v, got %v", ftls.SecP384r1MLKEM1024, ch.KeyShares[0].Group)
		}
		if got, want := len(ch.KeyShares[0].Data), 97+mlkem.EncapsulationKeySize1024; got != want {
			t.Fatalf("unexpected key share length: got %d, want %d", got, want)
		}
	})

	t.Run("ClientHello includes ML-DSA signature schemes", func(t *testing.T) {
		ch, err := buildClientHello(tls.VersionTLS13, nil, nil, "sig.test")
		if err != nil {
			t.Fatalf("unexpected error building ClientHello: %v", err)
		}

		hasMLDSA44 := false
		hasMLDSA65 := false
		hasMLDSA87 := false
		for _, sig := range ch.SupportedSignatureAlgorithms {
			switch sig {
			case ftls.MLDSA44:
				hasMLDSA44 = true
			case ftls.MLDSA65:
				hasMLDSA65 = true
			case ftls.MLDSA87:
				hasMLDSA87 = true
			}
		}

		if !hasMLDSA44 || !hasMLDSA65 || !hasMLDSA87 {
			t.Fatalf("expected ML-DSA signature schemes in ClientHello, got %v", ch.SupportedSignatureAlgorithms)
		}
	})

	t.Run("TLS 1.3 key shares use first PQC group plus X25519", func(t *testing.T) {
		curves := []ftls.CurveID{
			ftls.SecP384r1MLKEM1024,
			ftls.MLKEM1024,
			ftls.X25519,
			ftls.CurveP256,
		}

		ch, err := buildClientHello(tls.VersionTLS13, nil, curves, "share.test")
		if err != nil {
			t.Fatalf("unexpected error building ClientHello: %v", err)
		}

		if len(ch.KeyShares) != 2 {
			t.Fatalf("expected 2 key shares, got %d", len(ch.KeyShares))
		}
		if ch.KeyShares[0].Group != ftls.SecP384r1MLKEM1024 || ch.KeyShares[1].Group != ftls.X25519 {
			t.Fatalf("unexpected key share groups: %+v", ch.KeyShares)
		}
	})

	t.Run("TLS 1.3 key shares preserve offered-group order", func(t *testing.T) {
		curves := []ftls.CurveID{
			ftls.CurveP256,
			ftls.X25519MLKEM768,
			ftls.CurveP384,
		}

		ch, err := buildClientHello(tls.VersionTLS13, nil, curves, "share.test")
		if err != nil {
			t.Fatalf("unexpected error building ClientHello: %v", err)
		}
		if len(ch.KeyShares) != 2 {
			t.Fatalf("expected 2 key shares, got %d", len(ch.KeyShares))
		}
		if ch.KeyShares[0].Group != ftls.CurveP256 || ch.KeyShares[1].Group != ftls.X25519MLKEM768 {
			t.Fatalf("unexpected key share groups: %+v", ch.KeyShares)
		}
	})

	t.Run("TLS 1.3 classical-only curves use first supported classical share", func(t *testing.T) {
		curves := []ftls.CurveID{ftls.CurveP384, ftls.CurveP256}
		ch, err := buildClientHello(tls.VersionTLS13, nil, curves, "share.test")
		if err != nil {
			t.Fatalf("unexpected error building ClientHello: %v", err)
		}
		if len(ch.KeyShares) != 1 {
			t.Fatalf("expected 1 key share, got %d", len(ch.KeyShares))
		}
		if ch.KeyShares[0].Group != ftls.CurveP384 {
			t.Fatalf("expected CurveP384 key share, got %v", ch.KeyShares[0].Group)
		}
	})

	t.Run("TLS 1.3 errors when no shareable group is offered", func(t *testing.T) {
		_, err := buildClientHello(tls.VersionTLS13, nil, []ftls.CurveID{ftls.DH2048}, "share.test")
		if err == nil {
			t.Fatal("expected error when no TLS 1.3 key shares can be built")
		}
	})

	t.Run("pre-TLS 1.3 omits key shares", func(t *testing.T) {
		versions := []struct {
			name string
			vers uint16
		}{
			{name: "SSL 3.0", vers: ftls.VersionSSL30},
			{name: "TLS 1.0", vers: ftls.VersionTLS10},
			{name: "TLS 1.1", vers: ftls.VersionTLS11},
			{name: "TLS 1.2", vers: ftls.VersionTLS12},
		}

		for _, tt := range versions {
			t.Run(tt.name, func(t *testing.T) {
				ch, err := buildClientHello(tt.vers, nil, nil, "legacy.test")
				if err != nil {
					t.Fatalf("unexpected error building ClientHello: %v", err)
				}
				if len(ch.KeyShares) != 0 {
					t.Fatalf("expected 0 key shares for %s, got %d", tt.name, len(ch.KeyShares))
				}
			})
		}
	})
}

func TestBuildKeyShares(t *testing.T) {
	tests := []struct {
		name  string
		curve ftls.CurveID
	}{
		{name: "X25519", curve: ftls.X25519},
		{name: "P256", curve: ftls.CurveP256},
		{name: "P384", curve: ftls.CurveP384},
		{name: "P521", curve: ftls.CurveP521},
		{name: "X25519MLKEM768", curve: ftls.X25519MLKEM768},
		{name: "SecP256r1MLKEM768", curve: ftls.SecP256r1MLKEM768},
		{name: "SecP384r1MLKEM1024", curve: ftls.SecP384r1MLKEM1024},
		{name: "MLKEM768", curve: ftls.MLKEM768},
		{name: "MLKEM1024", curve: ftls.MLKEM1024},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			keyShares, err := buildKeyShares([]ftls.CurveID{tt.curve})
			if err != nil {
				t.Fatalf("unexpected error for %s: %v", tt.name, err)
			}
			if len(keyShares) != 1 {
				t.Fatalf("expected one key share, got %d", len(keyShares))
			}
			if keyShares[0].Group != tt.curve {
				t.Fatalf("expected group %v, got %v", tt.curve, keyShares[0].Group)
			}
			if len(keyShares[0].Data) == 0 {
				t.Fatal("expected non-empty key share data")
			}
		})
	}

	t.Run("X25519 share matches deterministic private key", func(t *testing.T) {
		keyShares, err := buildKeyShares([]ftls.CurveID{ftls.X25519})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		privateKey, err := ecdh.X25519().NewPrivateKey(deterministicX25519PrivateKey)
		if err != nil {
			t.Fatalf("failed to derive deterministic private key: %v", err)
		}
		if got, want := keyShares[0].Data, privateKey.PublicKey().Bytes(); string(got) != string(want) {
			t.Fatalf("X25519 share is inconsistent with deterministic private key")
		}
	})

	t.Run("unsupported and unknown curves use no key share", func(t *testing.T) {
		keyShares, err := buildKeyShares([]ftls.CurveID{0xffff})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if keyShares == nil {
			t.Fatal("expected empty key share slice, got nil")
		}
		if len(keyShares) != 0 {
			t.Fatalf("expected no key shares for unsupported curves, got %+v", keyShares)
		}
	})

	t.Run("multiple curves preserve each key share", func(t *testing.T) {
		curves := []ftls.CurveID{ftls.CurveP256, ftls.MLKEM1024}
		keyShares, err := buildKeyShares(curves)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(keyShares) != len(curves) {
			t.Fatalf("expected %d key shares, got %d", len(curves), len(keyShares))
		}
		for i, curve := range curves {
			if keyShares[i].Group != curve {
				t.Fatalf("key share %d: expected group %v, got %v", i, curve, keyShares[i].Group)
			}
		}
	})

	t.Run("duplicate groups are deduplicated", func(t *testing.T) {
		keyShares, err := buildKeyShares([]ftls.CurveID{
			ftls.CurveP256,
			ftls.CurveP256,
			ftls.MLKEM1024,
			ftls.MLKEM1024,
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(keyShares) != 2 {
			t.Fatalf("expected 2 deduplicated key shares, got %d", len(keyShares))
		}
		if keyShares[0].Group != ftls.CurveP256 || keyShares[1].Group != ftls.MLKEM1024 {
			t.Fatalf("unexpected deduplicated key share order: %+v", keyShares)
		}
	})

	t.Run("SecP256r1MLKEM768 component order and lengths", func(t *testing.T) {
		keyShares, err := buildKeyShares([]ftls.CurveID{ftls.SecP256r1MLKEM768})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(keyShares) != 1 {
			t.Fatalf("expected 1 key share, got %d", len(keyShares))
		}

		data := keyShares[0].Data
		if got, want := len(data), 65+mlkem.EncapsulationKeySize768; got != want {
			t.Fatalf("unexpected hybrid key share length: got %d, want %d", got, want)
		}
		if data[0] != 0x04 {
			t.Fatalf("expected uncompressed P-256 point prefix 0x04, got 0x%02x", data[0])
		}
		if _, err := ecdh.P256().NewPublicKey(data[:65]); err != nil {
			t.Fatalf("invalid P-256 hybrid component: %v", err)
		}
		if _, err := mlkem.NewEncapsulationKey768(data[65:]); err != nil {
			t.Fatalf("invalid ML-KEM-768 hybrid component: %v", err)
		}
	})

	t.Run("SecP384r1MLKEM1024 component order and lengths", func(t *testing.T) {
		keyShares, err := buildKeyShares([]ftls.CurveID{ftls.SecP384r1MLKEM1024})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(keyShares) != 1 {
			t.Fatalf("expected 1 key share, got %d", len(keyShares))
		}

		data := keyShares[0].Data
		if got, want := len(data), 97+mlkem.EncapsulationKeySize1024; got != want {
			t.Fatalf("unexpected hybrid key share length: got %d, want %d", got, want)
		}
		if data[0] != 0x04 {
			t.Fatalf("expected uncompressed P-384 point prefix 0x04, got 0x%02x", data[0])
		}
		if _, err := ecdh.P384().NewPublicKey(data[:97]); err != nil {
			t.Fatalf("invalid P-384 hybrid component: %v", err)
		}
		if _, err := mlkem.NewEncapsulationKey1024(data[97:]); err != nil {
			t.Fatalf("invalid ML-KEM-1024 hybrid component: %v", err)
		}
	})

	t.Run("X25519MLKEM768 component order and lengths", func(t *testing.T) {
		keyShares, err := buildKeyShares([]ftls.CurveID{ftls.X25519MLKEM768})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(keyShares) != 1 {
			t.Fatalf("expected 1 key share, got %d", len(keyShares))
		}

		data := keyShares[0].Data
		if got, want := len(data), mlkem.EncapsulationKeySize768+32; got != want {
			t.Fatalf("unexpected hybrid key share length: got %d, want %d", got, want)
		}
		if _, err := mlkem.NewEncapsulationKey768(data[:mlkem.EncapsulationKeySize768]); err != nil {
			t.Fatalf("invalid ML-KEM-768 hybrid component: %v", err)
		}
		if _, err := ecdh.X25519().NewPublicKey(data[mlkem.EncapsulationKeySize768:]); err != nil {
			t.Fatalf("invalid X25519 hybrid component: %v", err)
		}
	})

	t.Run("MLKEM768 share length and component", func(t *testing.T) {
		keyShares, err := buildKeyShares([]ftls.CurveID{ftls.MLKEM768})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(keyShares) != 1 {
			t.Fatalf("expected 1 key share, got %d", len(keyShares))
		}
		if got, want := len(keyShares[0].Data), mlkem.EncapsulationKeySize768; got != want {
			t.Fatalf("unexpected ML-KEM-768 key share length: got %d, want %d", got, want)
		}
		if _, err := mlkem.NewEncapsulationKey768(keyShares[0].Data); err != nil {
			t.Fatalf("invalid ML-KEM-768 encapsulation key: %v", err)
		}
	})

	t.Run("MLKEM1024 share length and component", func(t *testing.T) {
		keyShares, err := buildKeyShares([]ftls.CurveID{ftls.MLKEM1024})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(keyShares) != 1 {
			t.Fatalf("expected 1 key share, got %d", len(keyShares))
		}
		if got, want := len(keyShares[0].Data), mlkem.EncapsulationKeySize1024; got != want {
			t.Fatalf("unexpected ML-KEM-1024 key share length: got %d, want %d", got, want)
		}
		if _, err := mlkem.NewEncapsulationKey1024(keyShares[0].Data); err != nil {
			t.Fatalf("invalid ML-KEM-1024 encapsulation key: %v", err)
		}
	})

	t.Run("unsupported ECDH curve errors", func(t *testing.T) {
		if _, err := deterministicECDHKeyShare(ftls.CurveID(0xffff)); err == nil {
			t.Fatal("expected error for unsupported ECDH curve")
		}
		if _, err := hybridKeyShare(ftls.X25519MLKEM768, ftls.CurveID(0xffff), nil, hybridOrderMLKEMFirst); err == nil {
			t.Fatal("expected error for unsupported ECDH curve in hybridKeyShare")
		}
	})
}

func TestCreateTLSRecord(t *testing.T) {
	t.Run("valid message", func(t *testing.T) {
		msg := []byte{0x01, 0x02, 0x03, 0x04}

		record, err := createTLSRecord(msg)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		expectedLen := 5 + len(msg)
		if len(record) != expectedLen {
			t.Fatalf("expected record length %d, got %d", expectedLen, len(record))
		}

		if record[0] != 0x16 || record[1] != 0x03 || record[2] != 0x03 {
			t.Errorf("unexpected TLS record header: %v", record[:3])
		}

		if int(record[3])<<8|int(record[4]) != len(msg) {
			t.Errorf("unexpected length bytes in record: %v", record[3:5])
		}
	})

	t.Run("message too large", func(t *testing.T) {
		largeMsg := make([]byte, 65536)

		_, err := createTLSRecord(largeMsg)
		if err == nil {
			t.Fatal("expected error for oversized message, got nil")
		}
	})
}

func TestTLSAlertName(t *testing.T) {
	tests := []struct {
		description uint8
		name        string
	}{
		{0, "close_notify"},
		{10, "unexpected_message"},
		{20, "bad_record_mac"},
		{21, "decryption_failed"},
		{22, "record_overflow"},
		{30, "decompression_failure"},
		{40, "handshake_failure"},
		{41, "no_certificate"},
		{42, "bad_certificate"},
		{43, "unsupported_certificate"},
		{44, "certificate_revoked"},
		{45, "certificate_expired"},
		{46, "certificate_unknown"},
		{47, "illegal_parameter"},
		{48, "unknown_ca"},
		{49, "access_denied"},
		{50, "decode_error"},
		{51, "decrypt_error"},
		{60, "export_restriction"},
		{70, "protocol_version"},
		{71, "insufficient_security"},
		{80, "internal_error"},
		{86, "inappropriate_fallback"},
		{90, "user_canceled"},
		{100, "no_renegotiation"},
		{109, "missing_extension"},
		{110, "unsupported_extension"},
		{111, "certificate_unobtainable"},
		{112, "unrecognized_name"},
		{113, "bad_certificate_status_response"},
		{114, "bad_certificate_hash_value"},
		{115, "unknown_psk_identity"},
		{116, "certificate_required"},
		{120, "no_application_protocol"},
		{121, "ech_required"},
		{255, "unknown"},
	}

	for _, tt := range tests {
		if got := tlsAlertName(tt.description); got != tt.name {
			t.Errorf("tlsAlertName(%d) = %q, want %q", tt.description, got, tt.name)
		}
	}
}

func TestParseServerResponse(t *testing.T) {
	t.Run("nil ServerHello", func(t *testing.T) {
		_, err := parseServerResponse(handshakeFlight{})
		if err == nil {
			t.Fatal("expected error for nil serverHelloBytes, got nil")
		}
	})

	t.Run("unmarshal ServerHello failure", func(t *testing.T) {
		_, err := parseServerResponse(handshakeFlight{serverHello: []byte{0x00, 0x01}})
		if err == nil {
			t.Fatal("expected unmarshal failure error, got nil")
		}
	})

	t.Run("valid ServerHello without key exchange", func(t *testing.T) {
		sh := &ftls.ServerHelloMsg{
			Vers:        ftls.VersionTLS12,
			Random:      make([]byte, 32),
			CipherSuite: 0xc02f,
		}

		shBytes, err := sh.Marshal()
		if err != nil {
			t.Fatalf("failed to marshal ServerHello: %v", err)
		}

		res, err := parseServerResponse(handshakeFlight{serverHello: shBytes})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if res.Protocol != tls.VersionTLS12 {
			t.Errorf("expected protocol %d, got %d", tls.VersionTLS12, res.Protocol)
		}

		if res.Cipher != 0xc02f {
			t.Errorf("expected cipher 0xc02f, got 0x%x", res.Cipher)
		}
	})

	t.Run("unmarshal ServerKeyExchange failure", func(t *testing.T) {
		sh := &ftls.ServerHelloMsg{
			Vers:        ftls.VersionTLS12,
			Random:      make([]byte, 32),
			CipherSuite: 0xc02f,
		}

		shBytes, err := sh.Marshal()
		if err != nil {
			t.Fatalf("failed to marshal ServerHello: %v", err)
		}

		invalidSkeBytes := []byte{0x0c, 0x00}

		_, err = parseServerResponse(handshakeFlight{
			serverHello:       shBytes,
			serverKeyExchange: invalidSkeBytes,
		})
		if err == nil {
			t.Fatal("expected error for invalid ServerKeyExchange, got nil")
		}
	})

	t.Run("ServerKeyExchange GetKey error", func(t *testing.T) {
		sh := &ftls.ServerHelloMsg{
			Vers:        ftls.VersionTLS12,
			Random:      make([]byte, 32),
			CipherSuite: 0xc02f,
		}

		shBytes, err := sh.Marshal()
		if err != nil {
			t.Fatalf("failed to marshal ServerHello: %v", err)
		}

		ske := &ftls.ServerKeyExchangeMsg{
			Key: []byte{0x03, 0x00}, // malformed key
		}

		skeBytes, err := ske.Marshal()
		if err != nil {
			t.Fatalf("failed to marshal ServerKeyExchange: %v", err)
		}

		res, err := parseServerResponse(handshakeFlight{
			serverHello:       shBytes,
			serverKeyExchange: skeBytes,
		})
		if err != nil {
			t.Fatalf("unexpected outer error: %v", err)
		}

		if res.Error == nil {
			t.Fatal("expected res.Error to be set for malformed key exchange")
		}
	})

	t.Run("Certificate parse error and SKE error are joined", func(t *testing.T) {
		sh := &ftls.ServerHelloMsg{
			Vers:        ftls.VersionTLS12,
			Random:      make([]byte, 32),
			CipherSuite: ftls.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256,
		}
		shBytes, err := sh.Marshal()
		if err != nil {
			t.Fatalf("failed to marshal ServerHello: %v", err)
		}

		malformedCertMsg := []byte{ftls.TypeCertificate, 0x00, 0x00, 0x02, 0x00, 0x00}
		ske := &ftls.ServerKeyExchangeMsg{
			Key: []byte{0x03, 0x00}, // malformed key
		}
		skeBytes, err := ske.Marshal()
		if err != nil {
			t.Fatalf("failed to marshal ServerKeyExchange: %v", err)
		}

		res, err := parseServerResponse(handshakeFlight{
			serverHello:       shBytes,
			certificate:       malformedCertMsg,
			serverKeyExchange: skeBytes,
		})
		if err != nil {
			t.Fatalf("unexpected outer error: %v", err)
		}
		if res.Protocol != tls.VersionTLS12 || res.Cipher != ftls.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256 {
			t.Fatalf("unexpected protocol/cipher: %#x / %#x", res.Protocol, res.Cipher)
		}
		if res.Error == nil {
			t.Fatal("expected res.Error to contain joined errors")
		}
		errMsg := res.Error.Error()
		if !strings.Contains(errMsg, "failed to unmarshal Certificate") ||
			!strings.Contains(errMsg, "failed to parse ServerKeyExchange") {
			t.Fatalf("expected joined certificate and SKE errors, got %q", errMsg)
		}
	})
}

func TestGetHandshakeMessages(t *testing.T) {
	t.Run("TLS alert is reported", func(t *testing.T) {
		data := []byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x2f}

		_, err := getHandshakeMessages(data)
		if err == nil {
			t.Fatal("expected TLS alert error")
		}
		if got, want := err.Error(), "TLS alert: illegal_parameter (0x2f)"; got != want {
			t.Fatalf("unexpected alert error: got %q, want %q", got, want)
		}
	})

	t.Run("warning alert after ServerHello is ignored", func(t *testing.T) {
		sh := &ftls.ServerHelloMsg{
			Vers:             ftls.VersionTLS12,
			SupportedVersion: ftls.VersionTLS13,
			Random:           make([]byte, 32),
			CipherSuite:      0x1301,
		}
		shBytes, err := sh.Marshal()
		if err != nil {
			t.Fatalf("failed to marshal ServerHello: %v", err)
		}

		serverHelloRecord, err := createTLSRecord(shBytes)
		if err != nil {
			t.Fatalf("failed to create ServerHello record: %v", err)
		}
		data := append(serverHelloRecord, 0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x00)
		flight, err := getHandshakeMessages(data)
		if err != nil {
			t.Fatalf("unexpected warning alert error: %v", err)
		}
		if flight.serverHello == nil {
			t.Fatal("expected ServerHello to be preserved")
		}
	})

	t.Run("malformed TLS alert is reported", func(t *testing.T) {
		data := []byte{0x15, 0x03, 0x03, 0x00, 0x01, 0x02}

		_, err := getHandshakeMessages(data)
		if err == nil {
			t.Fatal("expected malformed TLS alert error")
		}
		if got, want := err.Error(), "TLS alert with malformed payload length 1"; got != want {
			t.Fatalf("unexpected alert error: got %q, want %q", got, want)
		}
	})

	t.Run("no handshake messages found", func(t *testing.T) {
		// Non-handshake record type (0x15 = Alert)
		data := []byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x00}

		_, err := getHandshakeMessages(data)
		if err == nil {
			t.Fatal("expected error when no handshake message is present, got nil")
		}
	})

	t.Run("valid ServerHello message extracted", func(t *testing.T) {
		sh := &ftls.ServerHelloMsg{
			Vers:        ftls.VersionTLS12,
			Random:      make([]byte, 32),
			CipherSuite: 0xc02f,
		}

		shBytes, err := sh.Marshal()
		if err != nil {
			t.Fatalf("failed to marshal ServerHello: %v", err)
		}

		record, err := createTLSRecord(shBytes)
		if err != nil {
			t.Fatalf("failed to create record: %v", err)
		}

		flight, err := getHandshakeMessages(record)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if flight.serverHello == nil {
			t.Fatal("expected non-nil ServerHello")
		}

		if flight.serverKeyExchange != nil {
			t.Errorf("expected nil ServerKeyExchange, got %v", flight.serverKeyExchange)
		}
	})

	t.Run("truncated record data", func(t *testing.T) {
		// Header says length 10, but payload is only 2 bytes
		data := []byte{0x16, 0x03, 0x03, 0x00, 0x0a, 0x01, 0x02}

		_, err := getHandshakeMessages(data)
		if err == nil {
			t.Fatal("expected error for truncated record data, got nil")
		}
	})

	t.Run("fragmented handshake message across records is reassembled", func(t *testing.T) {
		sh := &ftls.ServerHelloMsg{
			Vers:        ftls.VersionTLS12,
			Random:      make([]byte, 32),
			CipherSuite: ftls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		}
		shBytes, err := sh.Marshal()
		if err != nil {
			t.Fatalf("failed to marshal ServerHello: %v", err)
		}

		ske := &ftls.ServerKeyExchangeMsg{
			Key: []byte{
				0x03,       // named curve
				0x00, 0x1d, // X25519 curve ID
				0x20, // 32 bytes key length
				1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
				17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32,
			},
		}
		skeBytes, err := ske.Marshal()
		if err != nil {
			t.Fatalf("failed to marshal ServerKeyExchange: %v", err)
		}

		stream := append(append([]byte{}, shBytes...), skeBytes...)
		splitAt := len(shBytes) + 5
		rec1, err := createTLSRecord(stream[:splitAt])
		if err != nil {
			t.Fatalf("failed to create first record: %v", err)
		}
		rec2, err := createTLSRecord(stream[splitAt:])
		if err != nil {
			t.Fatalf("failed to create second record: %v", err)
		}

		flight, err := getHandshakeMessages(append(rec1, rec2...))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if flight.serverHello == nil || flight.serverKeyExchange == nil {
			t.Fatalf("expected both ServerHello and ServerKeyExchange, got sh=%v ske=%v", flight.serverHello != nil, flight.serverKeyExchange != nil)
		}
	})

	t.Run("stops at ChangeCipherSpec and ApplicationData", func(t *testing.T) {
		sh := &ftls.ServerHelloMsg{
			Vers:        ftls.VersionTLS12,
			Random:      make([]byte, 32),
			CipherSuite: ftls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		}
		shBytes, err := sh.Marshal()
		if err != nil {
			t.Fatalf("failed to marshal ServerHello: %v", err)
		}
		shRec, err := createTLSRecord(shBytes)
		if err != nil {
			t.Fatalf("failed to create ServerHello record: %v", err)
		}

		trailingCert := []byte{ftls.TypeCertificate, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00}
		trailingCertRec, err := createTLSRecord(trailingCert)
		if err != nil {
			t.Fatalf("failed to create trailing cert record: %v", err)
		}

		for _, tc := range []struct {
			name string
			rec  []byte
		}{
			{
				name: "ChangeCipherSpec",
				rec:  []byte{tlsChangeCipherSpecRecordType, 0x03, 0x03, 0x00, 0x01, 0x01},
			},
			{
				name: "ApplicationData",
				rec:  []byte{tlsApplicationDataRecordType, 0x03, 0x03, 0x00, 0x02, 0xaa, 0xbb},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var data []byte
				data = append(data, shRec...)
				data = append(data, tc.rec...)
				data = append(data, trailingCertRec...)

				flight, err := getHandshakeMessages(data)
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if flight.serverHello == nil {
					t.Fatal("expected ServerHello")
				}
				if flight.certificate != nil {
					t.Fatalf("expected trailing Certificate after %s to be ignored", tc.name)
				}
			})
		}
	})
}

func TestIsTimeoutError(t *testing.T) {
	t.Run("net error with timeout true", func(t *testing.T) {
		err := &netErrorMock{timeout: true}
		if !isTimeoutError(err) {
			t.Error("expected isTimeoutError to return true")
		}
	})

	t.Run("net error with timeout false", func(t *testing.T) {
		err := &netErrorMock{timeout: false}
		if isTimeoutError(err) {
			t.Error("expected isTimeoutError to return false")
		}
	})

	t.Run("standard non-net error", func(t *testing.T) {
		err := errors.New("generic error")
		if isTimeoutError(err) {
			t.Error("expected isTimeoutError to return false for generic error")
		}
	})
}

type scriptedChunk struct {
	data []byte
	err  error
}

// scriptedConn implements net.Conn and fails the test immediately if Read is
// called after all scripted chunks have been consumed.
type scriptedConn struct {
	t      *testing.T
	chunks []scriptedChunk
	idx    int
}

func (c *scriptedConn) Read(p []byte) (int, error) {
	if c.idx >= len(c.chunks) {
		c.t.Errorf("unexpected extra Read after %d scripted chunk(s)", len(c.chunks))
		return 0, io.EOF
	}

	chunk := c.chunks[c.idx]
	n := copy(p, chunk.data)
	if n < len(chunk.data) {
		c.chunks[c.idx].data = chunk.data[n:]
		return n, nil
	}

	c.idx++
	return n, chunk.err
}

func (c *scriptedConn) Write(p []byte) (int, error) { return len(p), nil }
func (c *scriptedConn) Close() error                { return nil }
func (c *scriptedConn) LocalAddr() net.Addr         { return nil }
func (c *scriptedConn) RemoteAddr() net.Addr        { return nil }
func (c *scriptedConn) SetDeadline(time.Time) error { return nil }
func (c *scriptedConn) SetReadDeadline(time.Time) error {
	return nil
}
func (c *scriptedConn) SetWriteDeadline(time.Time) error {
	return nil
}

func TestReadExactOrPartial(t *testing.T) {
	t.Run("single read fills buffer and returns EOF", func(t *testing.T) {
		conn := &scriptedConn{
			t:      t,
			chunks: []scriptedChunk{{data: []byte{1, 2, 3, 4}, err: io.EOF}},
		}
		buf := make([]byte, 4)
		n, err := readExactOrPartial(conn, buf)
		if err != nil {
			t.Fatalf("readExactOrPartial() error = %v, want nil", err)
		}
		if n != 4 || string(buf) != string([]byte{1, 2, 3, 4}) {
			t.Fatalf("readExactOrPartial() = (%d, %v), want (4, [1 2 3 4])", n, buf)
		}
	})

	t.Run("multi-chunk read fills buffer on final chunk with error", func(t *testing.T) {
		readErr := errors.New("connection reset after final byte")
		conn := &scriptedConn{
			t: t,
			chunks: []scriptedChunk{
				{data: []byte{1, 2}},
				{data: []byte{3, 4}, err: readErr},
			},
		}
		buf := make([]byte, 4)
		n, err := readExactOrPartial(conn, buf)
		if err != nil {
			t.Fatalf("readExactOrPartial() error = %v, want nil", err)
		}
		if n != 4 || string(buf) != string([]byte{1, 2, 3, 4}) {
			t.Fatalf("readExactOrPartial() = (%d, %v), want (4, [1 2 3 4])", n, buf)
		}
	})

	t.Run("partial read returns bytes read and error", func(t *testing.T) {
		conn := &scriptedConn{
			t:      t,
			chunks: []scriptedChunk{{data: []byte{1, 2}, err: io.EOF}},
		}
		buf := make([]byte, 4)
		n, err := readExactOrPartial(conn, buf)
		if !errors.Is(err, io.EOF) {
			t.Fatalf("readExactOrPartial() error = %v, want io.EOF", err)
		}
		if n != 2 || string(buf[:n]) != string([]byte{1, 2}) {
			t.Fatalf("readExactOrPartial() = (%d, %v), want (2, [1 2])", n, buf[:n])
		}
	})
}

func TestReadTLSResponseEarlyStop(t *testing.T) {
	mustRecord := func(t *testing.T, payload []byte) []byte {
		t.Helper()
		rec, err := createTLSRecord(payload)
		if err != nil {
			t.Fatalf("createTLSRecord failed: %v", err)
		}
		return rec
	}

	mustMarshalSH := func(t *testing.T, sh *ftls.ServerHelloMsg) []byte {
		t.Helper()
		b, err := sh.Marshal()
		if err != nil {
			t.Fatalf("ServerHello.Marshal failed: %v", err)
		}
		return b
	}

	t.Run("TLS 1.2 ServerHello and ServerHelloDone", func(t *testing.T) {
		sh := mustMarshalSH(t, &ftls.ServerHelloMsg{
			Vers:        ftls.VersionTLS12,
			Random:      make([]byte, 32),
			CipherSuite: ftls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		})
		rec := mustRecord(t, append(sh, ftls.TypeServerHelloDone, 0x00, 0x00, 0x00))
		conn := &scriptedConn{t: t, chunks: []scriptedChunk{{data: rec}}}

		resp, err := readTLSResponse(conn)
		if err != nil {
			t.Fatalf("readTLSResponse() error = %v", err)
		}
		if string(resp) != string(rec) {
			t.Fatalf("unexpected response length: got %d, want %d", len(resp), len(rec))
		}
	})

	t.Run("TLS 1.3 ServerHello", func(t *testing.T) {
		sh := mustMarshalSH(t, &ftls.ServerHelloMsg{
			Vers:             ftls.VersionTLS12,
			SupportedVersion: ftls.VersionTLS13,
			Random:           make([]byte, 32),
			CipherSuite:      ftls.TLS_AES_128_GCM_SHA256,
			ServerShare: ftls.KeyShare{
				Group: ftls.X25519,
				Data:  make([]byte, 32),
			},
		})
		rec := mustRecord(t, sh)
		conn := &scriptedConn{t: t, chunks: []scriptedChunk{{data: rec}}}

		resp, err := readTLSResponse(conn)
		if err != nil {
			t.Fatalf("readTLSResponse() error = %v", err)
		}
		if string(resp) != string(rec) {
			t.Fatalf("unexpected response length: got %d, want %d", len(resp), len(rec))
		}
	})

	t.Run("fatal alert", func(t *testing.T) {
		alertRec := []byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28}
		conn := &scriptedConn{t: t, chunks: []scriptedChunk{{data: alertRec}}}

		resp, err := readTLSResponse(conn)
		if err != nil {
			t.Fatalf("readTLSResponse() error = %v", err)
		}
		if string(resp) != string(alertRec) {
			t.Fatalf("got %x, want %x", resp, alertRec)
		}
	})

	t.Run("invalid non-TLS record header", func(t *testing.T) {
		raw := []byte("not a")
		conn := &scriptedConn{t: t, chunks: []scriptedChunk{{data: raw}}}

		resp, err := readTLSResponse(conn)
		if err != nil {
			t.Fatalf("readTLSResponse() error = %v", err)
		}
		if string(resp) != string(raw) {
			t.Fatalf("got %x, want %x", resp, raw)
		}
	})

	t.Run("fragmented handshake messages across multiple records", func(t *testing.T) {
		sh := mustMarshalSH(t, &ftls.ServerHelloMsg{
			Vers:        ftls.VersionTLS12,
			Random:      make([]byte, 32),
			CipherSuite: ftls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		})
		certPayload := make([]byte, 10)
		certMsg := append([]byte{ftls.TypeCertificate, 0x00, 0x00, byte(len(certPayload))}, certPayload...)
		ske := &ftls.ServerKeyExchangeMsg{
			Key: []byte{
				0x03, 0x00, 0x1d, 0x20,
				1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
				17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32,
			},
		}
		skeBytes, err := ske.Marshal()
		if err != nil {
			t.Fatalf("ServerKeyExchange.Marshal failed: %v", err)
		}

		stream := append([]byte{}, sh...)
		stream = append(stream, certMsg...)
		stream = append(stream, skeBytes...)
		stream = append(stream, ftls.TypeServerHelloDone, 0x00, 0x00, 0x00)
		splitAt := len(sh) + 6
		rec1 := mustRecord(t, stream[:splitAt])
		rec2 := mustRecord(t, stream[splitAt:])
		want := append(append([]byte{}, rec1...), rec2...)

		conn := &scriptedConn{
			t: t,
			chunks: []scriptedChunk{
				{data: rec1},
				{data: rec2},
			},
		}

		resp, err := readTLSResponse(conn)
		if err != nil {
			t.Fatalf("readTLSResponse() error = %v", err)
		}
		if string(resp) != string(want) {
			t.Fatalf("unexpected response length: got %d, want %d", len(resp), len(want))
		}
	})

	t.Run("warning alert after ServerHello continues until ServerHelloDone", func(t *testing.T) {
		sh := mustMarshalSH(t, &ftls.ServerHelloMsg{
			Vers:        ftls.VersionTLS12,
			Random:      make([]byte, 32),
			CipherSuite: ftls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		})
		shRec := mustRecord(t, sh)
		warningAlert := []byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x70}
		tailRec := mustRecord(t, []byte{ftls.TypeServerHelloDone, 0x00, 0x00, 0x00})
		want := append(append(append([]byte{}, shRec...), warningAlert...), tailRec...)

		conn := &scriptedConn{
			t: t,
			chunks: []scriptedChunk{
				{data: shRec},
				{data: warningAlert},
				{data: tailRec},
			},
		}

		resp, err := readTLSResponse(conn)
		if err != nil {
			t.Fatalf("readTLSResponse() error = %v", err)
		}
		if string(resp) != string(want) {
			t.Fatalf("unexpected response length: got %d, want %d", len(resp), len(want))
		}
	})

	t.Run("terminal record payload delivered with EOF is processed cleanly", func(t *testing.T) {
		alertRec := []byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28}
		conn := &scriptedConn{
			t: t,
			chunks: []scriptedChunk{
				{data: alertRec[:tlsRecordHeaderLen]},
				{data: alertRec[tlsRecordHeaderLen:], err: io.EOF},
			},
		}

		resp, err := readTLSResponse(conn)
		if err != nil {
			t.Fatalf("readTLSResponse() error = %v", err)
		}
		if string(resp) != string(alertRec) {
			t.Fatalf("got %x, want %x", resp, alertRec)
		}
	})

	t.Run("terminal record payload delivered with non-EOF error is still processed", func(t *testing.T) {
		alertRec := []byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28}
		conn := &scriptedConn{
			t: t,
			chunks: []scriptedChunk{
				{data: alertRec[:tlsRecordHeaderLen]},
				{data: alertRec[tlsRecordHeaderLen:], err: errors.New("connection reset after full payload")},
			},
		}

		resp, err := readTLSResponse(conn)
		if err != nil {
			t.Fatalf("readTLSResponse() error = %v, want nil when record payload completed", err)
		}
		if string(resp) != string(alertRec) {
			t.Fatalf("got %x, want %x", resp, alertRec)
		}
	})
}

func generateTestCertChain(t *testing.T) (leafDER, interDER []byte) {
	t.Helper()

	interKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate intermediate key: %v", err)
	}
	interTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Intermediate CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	interDER, err = x509.CreateCertificate(rand.Reader, interTmpl, interTmpl, &interKey.PublicKey, interKey)
	if err != nil {
		t.Fatalf("failed to create intermediate cert: %v", err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate leaf key: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "dhe.example.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	leafDER, err = x509.CreateCertificate(rand.Reader, leafTmpl, interTmpl, &leafKey.PublicKey, interKey)
	if err != nil {
		t.Fatalf("failed to create leaf cert: %v", err)
	}

	return leafDER, interDER
}

func buildDH2048SKE(t *testing.T) []byte {
	t.Helper()

	// DH ServerKeyExchange: dh_p len (256 = 0x0100) + dh_p + dh_g len (1) + dh_g + dh_Ys len (1) + dh_Ys
	key := make([]byte, 0, 2+256+3+3)
	key = append(key, 0x01, 0x00)
	key = append(key, bytes.Repeat([]byte{0xff}, 256)...)
	key = append(key, 0x00, 0x01, 0x02)
	key = append(key, 0x00, 0x01, 0x03)

	ske := &ftls.ServerKeyExchangeMsg{Key: key}
	b, err := ske.Marshal()
	if err != nil {
		t.Fatalf("ServerKeyExchange.Marshal failed: %v", err)
	}
	return b
}

func TestTLSHandshakeCertificates(t *testing.T) {
	leafDER, interDER := generateTestCertChain(t)

	sh := &ftls.ServerHelloMsg{
		Vers:        ftls.VersionTLS12,
		Random:      make([]byte, 32),
		CipherSuite: ftls.TLS_DHE_RSA_WITH_AES_256_GCM_SHA384,
	}
	shBytes, err := sh.Marshal()
	if err != nil {
		t.Fatalf("ServerHello.Marshal failed: %v", err)
	}
	skeBytes := buildDH2048SKE(t)
	shdBytes := []byte{ftls.TypeServerHelloDone, 0x00, 0x00, 0x00}

	serveRecords := func(t *testing.T, records ...[]byte) (string, func()) {
		t.Helper()
		l, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("failed to listen: %v", err)
		}
		serverDone := make(chan struct{})
		go func() {
			defer close(serverDone)
			conn, acceptErr := l.Accept()
			if acceptErr != nil {
				return
			}
			defer conn.Close()

			buf := make([]byte, 4096)
			_, _ = conn.Read(buf)
			for _, rec := range records {
				if _, wErr := conn.Write(rec); wErr != nil {
					return
				}
			}
			// Keep socket open to prove early-stop avoids the 2s read timeout.
			_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			_, _ = conn.Read(buf)
		}()
		return l.Addr().String(), func() {
			_ = l.Close()
			<-serverDone
		}
	}

	t.Run("DHE flight with leaf and intermediate completes without stall", func(t *testing.T) {
		certMsg, err := (&ftls.CertificateMsg{Certificates: [][]byte{leafDER, interDER}}).Marshal()
		if err != nil {
			t.Fatalf("CertificateMsg.Marshal failed: %v", err)
		}
		stream := append(append(append(append([]byte{}, shBytes...), certMsg...), skeBytes...), shdBytes...)
		rec, err := createTLSRecord(stream)
		if err != nil {
			t.Fatalf("createTLSRecord failed: %v", err)
		}

		addr, cleanup := serveRecords(t, rec)
		defer cleanup()

		start := time.Now()
		res, err := PerformTLSHandshake(tls.VersionTLS12, nil, nil, addr)
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("PerformTLSHandshake failed: %v", err)
		}
		if elapsed > 500*time.Millisecond {
			t.Errorf("expected early stop well under 500ms, took %v", elapsed)
		}
		if res.Error != nil {
			t.Fatalf("expected nil res.Error, got %v", res.Error)
		}
		if res.Protocol != tls.VersionTLS12 {
			t.Errorf("Protocol = %#x, want %#x", res.Protocol, tls.VersionTLS12)
		}
		if res.Cipher != ftls.TLS_DHE_RSA_WITH_AES_256_GCM_SHA384 {
			t.Errorf("Cipher = %#x, want %#x", res.Cipher, ftls.TLS_DHE_RSA_WITH_AES_256_GCM_SHA384)
		}
		if res.CurveID != ftls.DH2048 {
			t.Errorf("CurveID = %v, want %v", res.CurveID, ftls.DH2048)
		}
		if len(res.RawCertificates) != 2 ||
			!bytes.Equal(res.RawCertificates[0], leafDER) ||
			!bytes.Equal(res.RawCertificates[1], interDER) {
			t.Fatalf("RawCertificates mismatch: got len %d", len(res.RawCertificates))
		}
		if len(res.Certificates) != 2 {
			t.Fatalf("len(Certificates) = %d, want 2", len(res.Certificates))
		}
		if res.Certificates[0].Subject.CommonName != "dhe.example.test" ||
			res.Certificates[1].Subject.CommonName != "Test Intermediate CA" {
			t.Fatalf("unexpected certificate order: %q, %q",
				res.Certificates[0].Subject.CommonName,
				res.Certificates[1].Subject.CommonName)
		}
	})

	t.Run("fragmented Certificate across 3 records reassembles cleanly", func(t *testing.T) {
		certMsg, err := (&ftls.CertificateMsg{Certificates: [][]byte{leafDER, interDER}}).Marshal()
		if err != nil {
			t.Fatalf("CertificateMsg.Marshal failed: %v", err)
		}
		partLen := len(certMsg) / 3
		rec1, err := createTLSRecord(append(append([]byte{}, shBytes...), certMsg[:partLen]...))
		if err != nil {
			t.Fatalf("createTLSRecord 1 failed: %v", err)
		}
		rec2, err := createTLSRecord(certMsg[partLen : 2*partLen])
		if err != nil {
			t.Fatalf("createTLSRecord 2 failed: %v", err)
		}
		rec3, err := createTLSRecord(append(append(append([]byte{}, certMsg[2*partLen:]...), skeBytes...), shdBytes...))
		if err != nil {
			t.Fatalf("createTLSRecord 3 failed: %v", err)
		}

		addr, cleanup := serveRecords(t, rec1, rec2, rec3)
		defer cleanup()

		res, err := PerformTLSHandshake(tls.VersionTLS12, nil, nil, addr)
		if err != nil {
			t.Fatalf("PerformTLSHandshake failed: %v", err)
		}
		if res.Error != nil {
			t.Fatalf("expected nil res.Error, got %v", res.Error)
		}
		if len(res.Certificates) != 2 || len(res.RawCertificates) != 2 {
			t.Fatalf("got %d parsed and %d raw certs, want 2 each", len(res.Certificates), len(res.RawCertificates))
		}
		if res.CurveID != ftls.DH2048 {
			t.Errorf("CurveID = %v, want %v", res.CurveID, ftls.DH2048)
		}
	})

	t.Run("malformed single DER still returns Protocol, Cipher, RawCertificates, and res.Error", func(t *testing.T) {
		badDER := []byte{0x30, 0x03, 0x02, 0x01, 0x00}
		certMsg, err := (&ftls.CertificateMsg{Certificates: [][]byte{badDER}}).Marshal()
		if err != nil {
			t.Fatalf("CertificateMsg.Marshal failed: %v", err)
		}
		stream := append(append(append(append([]byte{}, shBytes...), certMsg...), skeBytes...), shdBytes...)
		rec, err := createTLSRecord(stream)
		if err != nil {
			t.Fatalf("createTLSRecord failed: %v", err)
		}

		addr, cleanup := serveRecords(t, rec)
		defer cleanup()

		res, err := PerformTLSHandshake(tls.VersionTLS12, nil, nil, addr)
		if err != nil {
			t.Fatalf("PerformTLSHandshake failed: %v", err)
		}
		if res.Protocol != tls.VersionTLS12 || res.Cipher != ftls.TLS_DHE_RSA_WITH_AES_256_GCM_SHA384 {
			t.Fatalf("unexpected protocol/cipher: %#x / %#x", res.Protocol, res.Cipher)
		}
		if res.Error == nil {
			t.Fatal("expected non-nil res.Error for malformed DER")
		}
		if len(res.Certificates) != 0 {
			t.Fatalf("expected 0 parsed certs, got %d", len(res.Certificates))
		}
		if len(res.RawCertificates) != 1 || !bytes.Equal(res.RawCertificates[0], badDER) {
			t.Fatalf("expected raw malformed DER to be preserved, got %x", res.RawCertificates)
		}
	})

	t.Run("valid leaf with malformed intermediate keeps leaf and reports error", func(t *testing.T) {
		badDER := []byte{0xde, 0xad, 0xbe, 0xef}
		certMsg, err := (&ftls.CertificateMsg{Certificates: [][]byte{leafDER, badDER}}).Marshal()
		if err != nil {
			t.Fatalf("CertificateMsg.Marshal failed: %v", err)
		}
		stream := append(append(append(append([]byte{}, shBytes...), certMsg...), skeBytes...), shdBytes...)
		rec, err := createTLSRecord(stream)
		if err != nil {
			t.Fatalf("createTLSRecord failed: %v", err)
		}

		addr, cleanup := serveRecords(t, rec)
		defer cleanup()

		res, err := PerformTLSHandshake(tls.VersionTLS12, nil, nil, addr)
		if err != nil {
			t.Fatalf("PerformTLSHandshake failed: %v", err)
		}
		if res.Error == nil || !strings.Contains(res.Error.Error(), "certificate 1") {
			t.Fatalf("expected res.Error mentioning certificate 1, got %v", res.Error)
		}
		if len(res.RawCertificates) != 2 {
			t.Fatalf("len(RawCertificates) = %d, want 2", len(res.RawCertificates))
		}
		if len(res.Certificates) != 1 || res.Certificates[0].Subject.CommonName != "dhe.example.test" {
			t.Fatalf("expected valid leaf cert to be preserved, got %d certs", len(res.Certificates))
		}
	})
}

func TestPerformTLSHandshakeOnConn(t *testing.T) {
	t.Run("nil connection returns error", func(t *testing.T) {
		_, err := PerformTLSHandshakeOnConn(context.Background(), nil, HandshakeOptions{
			ProtocolVersion: tls.VersionTLS12,
		})
		if err == nil {
			t.Fatal("expected error for nil conn")
		}
	})

	t.Run("already canceled context returns context.Canceled", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()

		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		_, err := PerformTLSHandshakeOnConn(ctx, c1, HandshakeOptions{
			ProtocolVersion: tls.VersionTLS12,
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("error = %v, want context.Canceled", err)
		}
	})

	t.Run("mid-flight cancellation after ServerHello returns context.Canceled", func(t *testing.T) {
		l, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("failed to listen: %v", err)
		}
		defer l.Close()

		shSent := make(chan struct{})
		releaseServer := make(chan struct{})
		serverDone := make(chan struct{})

		go func() {
			defer close(serverDone)
			conn, acceptErr := l.Accept()
			if acceptErr != nil {
				return
			}
			defer conn.Close()

			buf := make([]byte, 4096)
			_, _ = conn.Read(buf)

			sh := &ftls.ServerHelloMsg{
				Vers:        ftls.VersionTLS12,
				Random:      make([]byte, 32),
				CipherSuite: ftls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			}
			shBytes, mErr := sh.Marshal()
			if mErr != nil {
				return
			}
			rec, rErr := createTLSRecord(shBytes)
			if rErr != nil {
				return
			}
			_, _ = conn.Write(rec)
			close(shSent)
			<-releaseServer
		}()

		dialConn, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			close(releaseServer)
			t.Fatalf("failed to dial mock server: %v", err)
		}
		defer dialConn.Close()
		defer func() {
			close(releaseServer)
			<-serverDone
		}()

		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			<-shSent
			time.Sleep(15 * time.Millisecond)
			cancel()
		}()

		start := time.Now()
		res, err := PerformTLSHandshakeOnConn(ctx, dialConn, HandshakeOptions{
			ProtocolVersion: tls.VersionTLS12,
			Timeout:         5 * time.Second,
		})
		elapsed := time.Since(start)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("PerformTLSHandshakeOnConn() res=%v err=%v, want context.Canceled", res, err)
		}
		if res != nil {
			t.Fatalf("expected nil result on cancellation, got %+v", res)
		}
		if elapsed > time.Second {
			t.Fatalf("cancellation took too long: %v", elapsed)
		}
	})

	t.Run("timeout expires with context.DeadlineExceeded", func(t *testing.T) {
		l, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("failed to listen: %v", err)
		}
		defer l.Close()

		releaseServer := make(chan struct{})
		serverDone := make(chan struct{})
		go func() {
			defer close(serverDone)
			conn, acceptErr := l.Accept()
			if acceptErr != nil {
				return
			}
			defer conn.Close()
			buf := make([]byte, 4096)
			_, _ = conn.Read(buf)
			<-releaseServer
		}()

		dialConn, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			close(releaseServer)
			t.Fatalf("failed to dial mock server: %v", err)
		}
		defer dialConn.Close()
		defer func() {
			close(releaseServer)
			<-serverDone
		}()

		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()

		_, err = PerformTLSHandshakeOnConn(ctx, dialConn, HandshakeOptions{
			ProtocolVersion: tls.VersionTLS12,
			Timeout:         5 * time.Second,
		})
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("error = %v, want context.DeadlineExceeded", err)
		}
	})

	t.Run("opts.Timeout without ctx deadline expires with context.DeadlineExceeded", func(t *testing.T) {
		l, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("failed to listen: %v", err)
		}
		defer l.Close()

		releaseServer := make(chan struct{})
		serverDone := make(chan struct{})
		go func() {
			defer close(serverDone)
			conn, acceptErr := l.Accept()
			if acceptErr != nil {
				return
			}
			defer conn.Close()
			buf := make([]byte, 4096)
			_, _ = conn.Read(buf)
			<-releaseServer
		}()

		dialConn, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			close(releaseServer)
			t.Fatalf("failed to dial mock server: %v", err)
		}
		defer dialConn.Close()
		defer func() {
			close(releaseServer)
			<-serverDone
		}()

		_, err = PerformTLSHandshakeOnConn(context.Background(), dialConn, HandshakeOptions{
			ProtocolVersion: tls.VersionTLS12,
			Timeout:         50 * time.Millisecond,
		})
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("error = %v, want context.DeadlineExceeded", err)
		}
	})

	t.Run("mid-flight deadline expiry after ServerHello returns context.DeadlineExceeded", func(t *testing.T) {
		l, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("failed to listen: %v", err)
		}
		defer l.Close()

		releaseServer := make(chan struct{})
		serverDone := make(chan struct{})
		go func() {
			defer close(serverDone)
			conn, acceptErr := l.Accept()
			if acceptErr != nil {
				return
			}
			defer conn.Close()
			buf := make([]byte, 4096)
			_, _ = conn.Read(buf)

			sh := &ftls.ServerHelloMsg{
				Vers:        ftls.VersionTLS12,
				Random:      make([]byte, 32),
				CipherSuite: ftls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			}
			shBytes, mErr := sh.Marshal()
			if mErr != nil {
				return
			}
			rec, rErr := createTLSRecord(shBytes)
			if rErr != nil {
				return
			}
			_, _ = conn.Write(rec)
			<-releaseServer
		}()

		dialConn, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			close(releaseServer)
			t.Fatalf("failed to dial mock server: %v", err)
		}
		defer dialConn.Close()
		defer func() {
			close(releaseServer)
			<-serverDone
		}()

		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()

		res, err := PerformTLSHandshakeOnConn(ctx, dialConn, HandshakeOptions{
			ProtocolVersion: tls.VersionTLS12,
		})
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("PerformTLSHandshakeOnConn() res=%v err=%v, want context.DeadlineExceeded", res, err)
		}
		if res != nil {
			t.Fatalf("expected nil result on deadline expiry, got %+v", res)
		}
	})

	t.Run("clears connection deadline on return", func(t *testing.T) {
		l, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("failed to listen: %v", err)
		}
		defer l.Close()

		serverDone := make(chan struct{})
		releaseServer := make(chan struct{})
		go func() {
			defer close(serverDone)
			// Connection 1: complete flight
			conn1, acceptErr := l.Accept()
			if acceptErr != nil {
				return
			}
			buf := make([]byte, 4096)
			_, _ = conn1.Read(buf)
			sh := &ftls.ServerHelloMsg{
				Vers:        ftls.VersionTLS12,
				Random:      make([]byte, 32),
				CipherSuite: ftls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			}
			shBytes, _ := sh.Marshal()
			rec, _ := createTLSRecord(append(shBytes, ftls.TypeServerHelloDone, 0x00, 0x00, 0x00))
			_, _ = conn1.Write(rec)
			_ = conn1.Close()

			// Connection 2: stall so timeout triggers AfterFunc
			conn2, acceptErr := l.Accept()
			if acceptErr != nil {
				return
			}
			_, _ = conn2.Read(buf)
			<-releaseServer
			_ = conn2.Close()
		}()
		defer func() {
			close(releaseServer)
			<-serverDone
		}()

		// Case 1: no ctx deadline (defaultIOTimeout sets conn deadline)
		raw1, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatalf("failed to dial mock server (1): %v", err)
		}
		defer raw1.Close()
		tracked1 := &deadlineTrackingConn{Conn: raw1}

		if _, err = PerformTLSHandshakeOnConn(context.Background(), tracked1, HandshakeOptions{
			ProtocolVersion: tls.VersionTLS12,
		}); err != nil {
			t.Fatalf("unexpected error on normal completion: %v", err)
		}
		if tracked1.lastDeadline.IsZero() != true {
			t.Fatalf("expected connection deadline to be cleared after completion, got %v", tracked1.lastDeadline)
		}
		if !tracked1.sawNonZeroDeadline {
			t.Fatal("expected default connection deadline to have been set when ctx had no deadline")
		}

		// Case 2: ctx timeout fires AfterFunc
		raw2, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatalf("failed to dial mock server (2): %v", err)
		}
		defer raw2.Close()
		tracked2 := &deadlineTrackingConn{Conn: raw2}

		_, err = PerformTLSHandshakeOnConn(context.Background(), tracked2, HandshakeOptions{
			ProtocolVersion: tls.VersionTLS12,
			Timeout:         50 * time.Millisecond,
		})
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("error = %v, want context.DeadlineExceeded", err)
		}
		if !tracked2.lastDeadline.IsZero() {
			t.Fatalf("expected connection deadline to be cleared after timeout, got %v", tracked2.lastDeadline)
		}
	})

	t.Run("wraps underlying net.Error for errors.As inspection", func(t *testing.T) {
		l, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("failed to listen: %v", err)
		}
		addr := l.Addr().String()
		_ = l.Close()

		_, err = PerformTLSHandshakeContext(context.Background(), addr, HandshakeOptions{
			ProtocolVersion: tls.VersionTLS12,
			SkipStartTLS:    true,
		})
		var netErr net.Error
		if !errors.As(err, &netErr) {
			t.Fatalf("expected error chain to contain net.Error, got %v", err)
		}
	})
}

type deadlineTrackingConn struct {
	net.Conn
	lastDeadline       time.Time
	sawNonZeroDeadline bool
}

func (c *deadlineTrackingConn) SetDeadline(t time.Time) error {
	c.lastDeadline = t
	if !t.IsZero() {
		c.sawNonZeroDeadline = true
	}
	return c.Conn.SetDeadline(t)
}

func TestPerformTLSHandshakeContext(t *testing.T) {
	t.Run("rejects zero and SSLv2 protocol versions", func(t *testing.T) {
		for _, ver := range []uint16{0, ftls.VersionSSL20} {
			_, err := PerformTLSHandshakeContext(context.Background(), "example.com:443", HandshakeOptions{
				ProtocolVersion: ver,
			})
			if err == nil {
				t.Fatalf("expected error for protocol version 0x%04x", ver)
			}
		}
	})

	startSNICaptureServer := func(t *testing.T) (addr string, sniCh <-chan string, cleanup func()) {
		t.Helper()
		l, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("failed to listen: %v", err)
		}
		ch := make(chan string, 1)
		serverDone := make(chan struct{})
		go func() {
			defer close(serverDone)
			conn, acceptErr := l.Accept()
			if acceptErr != nil {
				return
			}
			defer conn.Close()

			buf := make([]byte, 4096)
			n, rErr := conn.Read(buf)
			if rErr != nil || n < 5 {
				return
			}
			var clientHello ftls.ClientHelloMsg
			if clientHello.Unmarshal(buf[5:n]) {
				ch <- clientHello.ServerName
			} else {
				ch <- "<unmarshal-error>"
			}

			sh := &ftls.ServerHelloMsg{
				Vers:        ftls.VersionTLS12,
				Random:      make([]byte, 32),
				CipherSuite: ftls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			}
			shBytes, _ := sh.Marshal()
			payload := append(shBytes, ftls.TypeServerHelloDone, 0x00, 0x00, 0x00)
			rec, _ := createTLSRecord(payload)
			_, _ = conn.Write(rec)
		}()

		return l.Addr().String(), ch, func() {
			_ = l.Close()
			<-serverDone
		}
	}

	t.Run("omits IP literal from SNI and respects SkipStartTLS", func(t *testing.T) {
		addr, sniCh, cleanup := startSNICaptureServer(t)
		defer cleanup()

		res, err := PerformTLSHandshakeContext(context.Background(), addr, HandshakeOptions{
			ProtocolVersion: tls.VersionTLS12,
			SkipStartTLS:    true,
			Timeout:         2 * time.Second,
		})
		if err != nil {
			t.Fatalf("PerformTLSHandshakeContext failed: %v", err)
		}
		if res.Protocol != tls.VersionTLS12 {
			t.Fatalf("Protocol = %#x, want %#x", res.Protocol, tls.VersionTLS12)
		}
		if gotSNI := <-sniCh; gotSNI != "" {
			t.Fatalf("expected empty SNI for IP literal, got %q", gotSNI)
		}
	})

	t.Run("sends custom ServerName in SNI", func(t *testing.T) {
		addr, sniCh, cleanup := startSNICaptureServer(t)
		defer cleanup()

		_, err := PerformTLSHandshakeContext(context.Background(), addr, HandshakeOptions{
			ProtocolVersion: tls.VersionTLS12,
			ServerName:      "custom-sni.example.test",
			SkipStartTLS:    true,
			Timeout:         2 * time.Second,
		})
		if err != nil {
			t.Fatalf("PerformTLSHandshakeContext failed: %v", err)
		}
		if gotSNI := <-sniCh; gotSNI != "custom-sni.example.test" {
			t.Fatalf("SNI = %q, want %q", gotSNI, "custom-sni.example.test")
		}
	})
}
