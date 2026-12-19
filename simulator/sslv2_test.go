package simulator

import (
	"bytes"
	"context"
	"encoding/hex"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/jsandas/tls-simulator/ftls"
)

const testSSLv2ServerHelloRecordHex = "83bf0400010002038f001500103082038b30820273a003020102020900f6c1e643a8fbe5e6300d06092a864886f70d0101050500305c310b3009060355040613025553310f300d06035504080c0644656e69616c3114301206035504070c0b537072696e676669656c64310c300a060355040a0c034469733118301606035504030c0f7777772e6578616d706c652e636f6d301e170d3232303733313230333031345a170d3233303733313230333031345a305c310b3009060355040613025553310f300d06035504080c0644656e69616c3114301206035504070c0b537072696e676669656c64310c300a060355040a0c034469733118301606035504030c0f7777772e6578616d706c652e636f6d30820122300d06092a864886f70d01010105000382010f003082010a0282010100dce452e012a918968234868f778290ef6b53f45cc00ec743b69c2a850a59e9615b60185d414a4dab8aa30a30dc5d65c56e15e1851e8b3693b0824fc217fb0ac8fe6d515d0c65677a93728dcb9ad5e476e5b960f7c0810c745d56dbde9364b1089547070a7563c6bdd57ae9bb04757e63e301b318244745fdf4618186e5b83bdd2acfa0a0df851e260d3b44d4df41bdeff0a659764702f72b674ad9b6dd884074e2d4334ad845f48b632706a51968a65bcf400b144b6a85c5c5e6bec5ae15afc03538bade516fab1238ca4cf734bfc70300a6065a251507e2c83d899ebaab8fe085cfc5671b961d46b76e7e5e667048454e560e43c2dabac5940f655058d51ab10203010001a350304e301d0603551d0e04160414547fc8a25cf8e6cf3df5de0716d7efb88645c2e3301f0603551d23041830168014547fc8a25cf8e6cf3df5de0716d7efb88645c2e3300c0603551d13040530030101ff300d06092a864886f70d01010505000382010100a516dd9ccf868b11ec8b3a528f8c04796e1a299a1cf95a4770d98598029328c40dddfefcb081311ea66617338abc7b9e3251bef225d8c8421586696d69077d6e0bc8228e60725cfdcf68f412efa630f61240d3aeae4ab9d54af0535aed80446058219a7459dc33a0cb04f0b0041894e8f14d800bbc407d11be243f937ba6c58ec1aa722de42a90e1b37956dfb3a040db14385df5d7da285bb1787bacac1c55021c6e50ff4d34777ad6addf26a94ed9c20fa2d07d1780f61115a5b43db64a8ee92d0f818cd25a7bb837b66477d49cf27dbfc7fc8175177852aba2d496b65e2bab3b91a488950c7ac4669ccd1a2098f10e212b8aba322a72b2eb765e06fd641aa30700c00500800300800100800600400400800200801ba6246f75157f2265e86f23f73774f0"

func TestCreateSSLv2Record(t *testing.T) {
	t.Run("valid payload", func(t *testing.T) {
		payload := []byte{0x01, 0x00, 0x02}
		got, err := createSSLv2Record(payload)
		if err != nil {
			t.Fatalf("createSSLv2Record failed: %v", err)
		}

		want := []byte{0x80, 0x03, 0x01, 0x00, 0x02}
		if !bytes.Equal(got, want) {
			t.Fatalf("got %x, want %x", got, want)
		}
	})

	t.Run("empty payload", func(t *testing.T) {
		if _, err := createSSLv2Record(nil); err == nil {
			t.Fatal("expected error for empty payload, got nil")
		}
	})

	t.Run("oversized payload", func(t *testing.T) {
		if _, err := createSSLv2Record(make([]byte, maxSSLv2RecordLength+1)); err == nil {
			t.Fatal("expected error for oversized payload, got nil")
		}
	})
}

func TestParseSSLv2Record(t *testing.T) {
	t.Run("valid 2-byte record", func(t *testing.T) {
		raw := []byte{0x80, 0x03, 0x04, 0x00, 0x01}
		got, err := parseSSLv2Record(raw)
		if err != nil {
			t.Fatalf("parseSSLv2Record failed: %v", err)
		}

		want := []byte{0x04, 0x00, 0x01}
		if !bytes.Equal(got, want) {
			t.Fatalf("got %x, want %x", got, want)
		}
	})

	t.Run("TLS alert record", func(t *testing.T) {
		alert := []byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46}
		_, err := parseSSLv2Record(alert)
		if err == nil {
			t.Fatal("expected error for TLS alert, got nil")
		}

		if !strings.Contains(err.Error(), "TLS alert: protocol_version") {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("non-SSLv2 header", func(t *testing.T) {
		if _, err := parseSSLv2Record([]byte{0x16, 0x03, 0x01, 0x00, 0x02}); err == nil {
			t.Fatal("expected error for non-SSLv2 header, got nil")
		}
	})

	t.Run("empty and truncated", func(t *testing.T) {
		cases := [][]byte{
			nil,
			{0x80},
			{0x80, 0x00},
			{0x80, 0x05, 0x04, 0x00},
		}

		for _, tc := range cases {
			if _, err := parseSSLv2Record(tc); err == nil {
				t.Fatalf("expected error for %x, got nil", tc)
			}
		}
	})
}

func startMockSSLv2Server(t *testing.T, response []byte) (string, func()) {
	t.Helper()

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen: %v", err)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, acceptErr := l.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()

		buf := make([]byte, 4096)
		_, _ = conn.Read(buf)
		_, _ = conn.Write(response)
	}()

	cleanup := func() {
		_ = l.Close()
		<-done
	}

	return l.Addr().String(), cleanup
}

func TestPerformSSLv2Handshake(t *testing.T) {
	t.Run("invalid server address format", func(t *testing.T) {
		if _, err := PerformSSLv2Handshake(nil, "invalid-address-no-port"); err == nil {
			t.Fatal("expected error for invalid server address, got nil")
		}
	})

	t.Run("connection refused", func(t *testing.T) {
		l, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("failed to listen: %v", err)
		}

		addr := l.Addr().String()
		_ = l.Close()

		if _, err := PerformSSLv2Handshake(nil, addr); err == nil {
			t.Fatal("expected error for refused connection, got nil")
		}
	})

	t.Run("server supports SSLv2", func(t *testing.T) {
		rawResp, err := hex.DecodeString(testSSLv2ServerHelloRecordHex)
		if err != nil {
			t.Fatalf("failed to decode fixture: %v", err)
		}

		addr, cleanup := startMockSSLv2Server(t, rawResp)
		result, err := PerformSSLv2Handshake(nil, addr)
		cleanup()

		if err != nil {
			t.Fatalf("PerformSSLv2Handshake failed: %v", err)
		}

		if result.Protocol != ftls.VersionSSL20 {
			t.Errorf("Protocol = 0x%04x, want 0x%04x", result.Protocol, ftls.VersionSSL20)
		}

		if result.ServerHello == nil {
			t.Fatal("ServerHello is nil")
		}

		wantCiphers := []uint32{
			0x0700c0,
			0x050080,
			0x030080,
			0x010080,
			0x060040,
			0x040080,
			0x020080,
		}
		if !slices.Equal(result.Ciphers, wantCiphers) {
			t.Fatalf("Ciphers = %x, want %x", result.Ciphers, wantCiphers)
		}
	})

	t.Run("server returns zero cipher specs", func(t *testing.T) {
		// 2-byte header (0x800b = 11 bytes) + SSLv2 SERVER-HELLO with zero-length cert, ciphers, connID.
		rawResp := []byte{
			0x80, 0x0b,
			ftls.TypeSSLv2ServerHello,
			0x00, 0x01,
			0x00, 0x02,
			0x00, 0x00,
			0x00, 0x00,
			0x00, 0x00,
		}

		addr, cleanup := startMockSSLv2Server(t, rawResp)
		_, err := PerformSSLv2Handshake(nil, addr)
		cleanup()

		if err == nil {
			t.Fatal("expected error for zero cipher specs, got nil")
		}
	})

	t.Run("server returns TLS protocol_version alert", func(t *testing.T) {
		alert := []byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46}
		addr, cleanup := startMockSSLv2Server(t, alert)
		_, err := PerformSSLv2Handshake(nil, addr)
		cleanup()

		if err == nil {
			t.Fatal("expected error for TLS alert, got nil")
		}

		if !strings.Contains(err.Error(), "TLS alert: protocol_version") {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("server does not support SSLv2", func(t *testing.T) {
		server := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
			_, _ = rw.Write([]byte("Hello"))
		}))
		defer server.Close()

		addr := strings.TrimPrefix(server.URL, "https://")
		if _, err := PerformSSLv2Handshake(nil, addr); err == nil {
			t.Fatalf("expected error for non-SSLv2 server %s, got nil", addr)
		}
	})
}
