package simulator

import (
	"context"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/tls"
	"errors"
	"io"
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

			// Synthetic Certificate message split across two TLS records.
			certPayload := make([]byte, 10)
			certMsg := append([]byte{ftls.TypeCertificate, 0x00, 0x00, byte(len(certPayload))}, certPayload...)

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
		_, err := parseServerResponse(nil, nil)
		if err == nil {
			t.Fatal("expected error for nil serverHelloBytes, got nil")
		}
	})

	t.Run("unmarshal ServerHello failure", func(t *testing.T) {
		_, err := parseServerResponse([]byte{0x00, 0x01}, nil)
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

		res, err := parseServerResponse(shBytes, nil)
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

		_, err = parseServerResponse(shBytes, invalidSkeBytes)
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

		res, err := parseServerResponse(shBytes, skeBytes)
		if err != nil {
			t.Fatalf("unexpected outer error: %v", err)
		}

		if res.Error == nil {
			t.Fatal("expected res.Error to be set for malformed key exchange")
		}
	})
}

func TestGetHandshakeMessages(t *testing.T) {
	t.Run("TLS alert is reported", func(t *testing.T) {
		data := []byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x2f}

		_, _, err := getHandshakeMessages(data)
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
		serverHello, _, err := getHandshakeMessages(data)
		if err != nil {
			t.Fatalf("unexpected warning alert error: %v", err)
		}
		if serverHello == nil {
			t.Fatal("expected ServerHello to be preserved")
		}
	})

	t.Run("malformed TLS alert is reported", func(t *testing.T) {
		data := []byte{0x15, 0x03, 0x03, 0x00, 0x01, 0x02}

		_, _, err := getHandshakeMessages(data)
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

		_, _, err := getHandshakeMessages(data)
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

		shExtracted, skeExtracted, err := getHandshakeMessages(record)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if shExtracted == nil {
			t.Fatal("expected non-nil ServerHello")
		}

		if skeExtracted != nil {
			t.Errorf("expected nil ServerKeyExchange, got %v", skeExtracted)
		}
	})

	t.Run("truncated record data", func(t *testing.T) {
		// Header says length 10, but payload is only 2 bytes
		data := []byte{0x16, 0x03, 0x03, 0x00, 0x0a, 0x01, 0x02}

		_, _, err := getHandshakeMessages(data)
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

		gotSH, gotSKE, err := getHandshakeMessages(append(rec1, rec2...))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if gotSH == nil || gotSKE == nil {
			t.Fatalf("expected both ServerHello and ServerKeyExchange, got sh=%v ske=%v", gotSH != nil, gotSKE != nil)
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
