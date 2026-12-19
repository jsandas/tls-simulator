//go:build integration

package integrationtests

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"time"

	"github.com/jsandas/tls-simulator/ftls"
	"github.com/jsandas/tls-simulator/simulator"
)

// TestConfig holds configuration for integration tests.
type TestConfig struct {
	ServerAddr string
	Protocol   uint16
	Ciphers    []uint16
	Curves     []ftls.CurveID
	Timeout    time.Duration
}

// DefaultTestConfig returns a default test configuration.
func DefaultTestConfig() TestConfig {
	return TestConfig{
		ServerAddr: "127.0.0.1:443",
		Protocol:   tls.VersionTLS12,
		Ciphers:    []uint16{},
		Curves:     []ftls.CurveID{ftls.X25519, ftls.CurveP256},
		Timeout:    10 * time.Second,
	}
}

// WaitForServer waits for the server to be ready.
func WaitForServer(addr string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	const attemptTimeout = 2 * time.Second

	for time.Now().Before(deadline) {
		dialTimeout := attemptTimeout
		if remaining := time.Until(deadline); remaining < dialTimeout {
			dialTimeout = remaining
		}

		ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
		dialer := &net.Dialer{}

		conn, err := dialer.DialContext(ctx, "tcp", addr)
		cancel()
		if err == nil {
			cerr := conn.Close()
			if cerr != nil {
				return fmt.Errorf("failed to close connection: %v", cerr)
			}

			return nil
		}

		time.Sleep(500 * time.Millisecond)
	}

	return fmt.Errorf("server at %s not ready after %v", addr, timeout)
}

// ValidateTLSResult validates the basic structure of a TLS handshake result.
func ValidateTLSResult(result *simulator.TLSHandshakeResult, expectedProtocol uint16) error {
	if result == nil {
		return fmt.Errorf("result is nil")
	}

	if result.ServerHello == nil {
		return fmt.Errorf("ServerHello is nil")
	}

	if result.Protocol != int(expectedProtocol) {
		return fmt.Errorf("expected protocol %d, got %d", expectedProtocol, result.Protocol)
	}

	if result.Cipher == 0 {
		return fmt.Errorf("no cipher suite negotiated")
	}

	return nil
}

// ValidateCurve validates that the negotiated curve is one of the offered curves.
func ValidateCurve(result *simulator.TLSHandshakeResult, offeredCurves []ftls.CurveID) error {
	if result.CurveID == 0 {
		return fmt.Errorf("no curve negotiated")
	}

	for _, curve := range offeredCurves {
		if result.CurveID == curve {
			return nil
		}
	}

	return fmt.Errorf("negotiated curve 0x%04x is not one of the offered curves", result.CurveID)
}

// ValidateNegotiatedCurve validates that the server selected exactly the expected curve.
func ValidateNegotiatedCurve(result *simulator.TLSHandshakeResult, expected ftls.CurveID) error {
	if result.CurveID != expected {
		return fmt.Errorf("expected negotiated curve %s, got %s", GetCurveName(expected), GetCurveName(result.CurveID))
	}

	return nil
}

// ValidateCipher validates that the negotiated cipher is one of the offered ciphers.
func ValidateCipher(result *simulator.TLSHandshakeResult, offeredCiphers []uint16) error {
	for _, cipher := range offeredCiphers {
		if result.Cipher == cipher {
			return nil
		}
	}

	return fmt.Errorf("negotiated cipher 0x%04x is not one of the offered ciphers", result.Cipher)
}

// ValidateTLS13Cipher validates that the negotiated cipher is a valid TLS 1.3 cipher.
func ValidateTLS13Cipher(result *simulator.TLSHandshakeResult) error {
	validTLS13Ciphers := map[uint16]bool{
		tls.TLS_AES_128_GCM_SHA256:       true,
		tls.TLS_AES_256_GCM_SHA384:       true,
		tls.TLS_CHACHA20_POLY1305_SHA256: true,
	}

	if !validTLS13Ciphers[result.Cipher] {
		return fmt.Errorf("negotiated cipher 0x%04x is not a valid TLS 1.3 cipher", result.Cipher)
	}

	return nil
}

// GetCipherName returns a human-readable name for a cipher suite.
func GetCipherName(cipher uint16) string {
	if name, exists := ftls.CipherToName[cipher]; exists {
		return name
	}

	return fmt.Sprintf("0x%04x", cipher)
}

// GetSSLv2CipherName returns a human-readable name for a 24-bit SSLv2 cipher spec.
func GetSSLv2CipherName(cipher uint32) string {
	if name, exists := ftls.SSLv2CipherToName[cipher]; exists {
		return name
	}

	return fmt.Sprintf("0x%06x", cipher)
}

// GetCurveName returns a human-readable name for a curve ID.
func GetCurveName(curve ftls.CurveID) string {
	if name, exists := ftls.CurveIDToName[curve]; exists {
		return name
	}

	return fmt.Sprintf("0x%04x", curve)
}

// GetProtocolName returns a human-readable name for a protocol version.
func GetProtocolName(protocol int) string {
	if name, exists := ftls.ProtocolToName[protocol]; exists {
		return name
	}

	return fmt.Sprintf("%d", protocol)
}
