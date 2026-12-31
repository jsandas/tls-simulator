package ftls

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
)

func TestFinishedMsg(t *testing.T) {
	tests := []struct {
		name       string
		verifyData []byte
		wantBytes  []byte
		wantError  bool
	}{
		{
			name:       "Empty verify data",
			verifyData: []byte{},
			wantBytes:  []byte{TypeFinished, 0, 0, 0},
			wantError:  false,
		},
		{
			name:       "12-byte verify data (TLS 1.2)",
			verifyData: []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C},
			wantBytes:  []byte{TypeFinished, 0, 0, 12, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C},
			wantError:  false,
		},
		{
			name: "32-byte verify data (TLS 1.3)",
			verifyData: []byte{
				0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
				0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10,
				0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
				0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F, 0x20,
			},
			wantBytes: append([]byte{TypeFinished, 0, 0, 32},
				[]byte{
					0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
					0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10,
					0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
					0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F, 0x20,
				}...),
			wantError: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Test Marshal
			msg := &FinishedMsg{verifyData: tt.verifyData}

			got, err := msg.Marshal()
			if (err != nil) != tt.wantError {
				t.Errorf("Marshal() error = %v, wantError %v", err, tt.wantError)
				return
			}

			if !tt.wantError {
				if string(got) != string(tt.wantBytes) {
					t.Errorf("Marshal() = %v, want %v", got, tt.wantBytes)
				}
			}

			// Test Unmarshal
			if !tt.wantError {
				unmarshalMsg := &FinishedMsg{}
				if !unmarshalMsg.Unmarshal(tt.wantBytes) {
					t.Error("Unmarshal() returned false")
					return
				}

				if string(unmarshalMsg.verifyData) != string(tt.verifyData) {
					t.Errorf("Unmarshal() verifyData = %v, want %v", unmarshalMsg.verifyData, tt.verifyData)
				}
			}
		})
	}
}

func TestServerHelloMsg(t *testing.T) {
	tests := []struct {
		name             string
		msg              *ServerHelloMsg
		wantBytes        []byte
		wantUnmarshalErr bool
	}{
		{
			name: "Valid TLS 1.2 ServerHello",
			msg: &ServerHelloMsg{
				Vers: VersionTLS12,
				Random: []byte{
					0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
					0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10,
					0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
					0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F, 0x20,
				},
				SessionId:         []byte{0x30, 0x31, 0x32, 0x33}, // 4-byte session ID
				CipherSuite:       uint16(0x1301),                 // TLS_AES_128_GCM_SHA256
				CompressionMethod: 0x00,                           // no compression
			},
			wantBytes: append([]byte{
				TypeServerHello,
				0x00, 0x00, 0x2A, // 42 bytes of data
				0x03, 0x03, // TLS 1.2
			},
				append([]byte{ // random
					0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
					0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10,
					0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
					0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F, 0x20,
				},
					append([]byte{
						0x04,                   // session ID length
						0x30, 0x31, 0x32, 0x33, // session ID
						0x13, 0x01, // cipher suite
						0x00, // compression method
					}, nil...)...)...),
			wantUnmarshalErr: false,
		},
		{
			name: "Valid TLS 1.3 ServerHello",
			msg: &ServerHelloMsg{
				Vers: VersionTLS13,
				Random: []byte{
					0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28,
					0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F, 0x30,
					0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38,
					0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F, 0x40,
				},
				SessionId:         []byte{},       // empty session ID for TLS 1.3
				CipherSuite:       uint16(0x1302), // TLS_AES_256_GCM_SHA384
				CompressionMethod: 0x00,
			},
			wantBytes: append([]byte{
				TypeServerHello,
				0x00, 0x00, 0x26, // 38 bytes of data
				0x03, 0x04, // TLS 1.3
			},
				append([]byte{ // random
					0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28,
					0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F, 0x30,
					0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38,
					0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F, 0x40,
				},
					append([]byte{
						0x00,       // session ID length (empty)
						0x13, 0x02, // cipher suite
						0x00, // compression method
					}, nil...)...)...),
			wantUnmarshalErr: false,
		},
		{
			name: "Invalid short message",
			msg:  &ServerHelloMsg{},
			wantBytes: []byte{
				TypeServerHello,
				0x00, 0x00, 0x02, // incorrect length
				0x03, // truncated version
			},
			wantUnmarshalErr: true,
		},
		{
			name: "Invalid session ID length",
			msg: &ServerHelloMsg{
				Vers:              VersionTLS12,
				Random:            make([]byte, 32),
				SessionId:         make([]byte, 33), // session ID too long (max is 32)
				CipherSuite:       uint16(0x1301),
				CompressionMethod: 0x00,
			},
			wantUnmarshalErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Test Marshal
			if !tt.wantUnmarshalErr {
				got, err := tt.msg.Marshal()
				if err != nil {
					t.Errorf("Marshal() error = %v", err)
					return
				}

				if string(got) != string(tt.wantBytes) {
					t.Errorf("Marshal() = %v, want %v", got, tt.wantBytes)
				}
			}

			// Test Unmarshal
			msg := new(ServerHelloMsg)

			success := msg.Unmarshal(tt.wantBytes)
			if success == tt.wantUnmarshalErr {
				t.Errorf("Unmarshal() = %v, want %v", success, !tt.wantUnmarshalErr)
				return
			}

			// For valid messages, verify all fields were correctly unmarshaled
			if !tt.wantUnmarshalErr {
				if msg.Vers != tt.msg.Vers {
					t.Errorf("Unmarshal() version = %v, want %v", msg.Vers, tt.msg.Vers)
				}

				if string(msg.Random) != string(tt.msg.Random) {
					t.Errorf("Unmarshal() random = %v, want %v", msg.Random, tt.msg.Random)
				}

				if string(msg.SessionId) != string(tt.msg.SessionId) {
					t.Errorf("Unmarshal() sessionId = %v, want %v", msg.SessionId, tt.msg.SessionId)
				}

				if msg.CipherSuite != tt.msg.CipherSuite {
					t.Errorf("Unmarshal() cipherSuite = %v, want %v", msg.CipherSuite, tt.msg.CipherSuite)
				}

				if msg.CompressionMethod != tt.msg.CompressionMethod {
					t.Errorf("Unmarshal() compressionMethod = %v, want %v", msg.CompressionMethod, tt.msg.CompressionMethod)
				}
			}
		})
	}
}

func makeDHServerKeyExchange(primeBytes int) []byte {
	dhP := make([]byte, primeBytes)
	if len(dhP) > 0 {
		dhP[0] = 0xff
	}
	dhYs := make([]byte, primeBytes)

	out := make([]byte, 0, 2+primeBytes+4+2+primeBytes)
	out = append(out, byte(primeBytes>>8), byte(primeBytes))
	out = append(out, dhP...)
	out = append(out, 0x00, 0x02, 0x00, 0x02) // dh_g length (2) and value (2)
	out = append(out, byte(primeBytes>>8), byte(primeBytes))
	out = append(out, dhYs...)
	return out
}

func TestServerKeyExchangeMsgGetKey(t *testing.T) {
	tests := []struct {
		name          string
		key           []byte
		wantType      string
		wantSize      int
		wantCurveID   CurveID
		wantErr       bool
		wantErrSubstr string
	}{
		{
			name: "ECDHE X25519",
			key: []byte{
				0x03,       // named curve
				0x00, 0x1d, // X25519 curve ID
				0x20,                   // public key length (32 bytes)
				1, 2, 3, 4, 5, 6, 7, 8, // dummy public key data
				9, 10, 11, 12, 13, 14, 15, 16,
				17, 18, 19, 20, 21, 22, 23, 24,
				25, 26, 27, 28, 29, 30, 31, 32,
			},
			wantType:    "x25519",
			wantSize:    32,
			wantCurveID: X25519,
			wantErr:     false,
		},
		{
			name: "ECDHE P256",
			key: []byte{
				0x03,       // named curve
				0x00, 0x17, // P-256 curve ID
				0x20,                   // public key length (32 bytes)
				1, 2, 3, 4, 5, 6, 7, 8, // dummy public key data
				9, 10, 11, 12, 13, 14, 15, 16,
				17, 18, 19, 20, 21, 22, 23, 24,
				25, 26, 27, 28, 29, 30, 31, 32,
			},
			wantType:    "secp256r1",
			wantSize:    32,
			wantCurveID: CurveP256,
			wantErr:     false,
		},
		{
			name: "ECDHE P384",
			key: []byte{
				0x03,       // named curve
				0x00, 0x18, // P-384 curve ID
				0x30,                   // public key length (48 bytes)
				1, 2, 3, 4, 5, 6, 7, 8, // dummy public key data
				9, 10, 11, 12, 13, 14, 15, 16,
				17, 18, 19, 20, 21, 22, 23, 24,
				25, 26, 27, 28, 29, 30, 31, 32,
				33, 34, 35, 36, 37, 38, 39, 40,
				41, 42, 43, 44, 45, 46, 47, 48,
			},
			wantType:    "secp384r1",
			wantSize:    48,
			wantCurveID: CurveP384,
			wantErr:     false,
		},
		{
			name:        "ECDHE P521",
			key:         append([]byte{0x03, 0x00, 0x19, 0x42}, make([]byte, 66)...),
			wantType:    "secp521r1",
			wantSize:    66,
			wantCurveID: CurveP521,
			wantErr:     false,
		},
		{
			name:        "DH 1024-bit",
			key:         makeDHServerKeyExchange(128),
			wantType:    "ffdhe1024",
			wantSize:    128,
			wantCurveID: DH1024,
			wantErr:     false,
		},
		{
			name:        "DH 2048-bit",
			key:         makeDHServerKeyExchange(256),
			wantType:    "ffdhe2048",
			wantSize:    256,
			wantCurveID: DH2048,
			wantErr:     false,
		},
		{
			name:        "DH 3072-bit",
			key:         makeDHServerKeyExchange(384),
			wantType:    "ffdhe3072",
			wantSize:    384,
			wantCurveID: DH3072,
			wantErr:     false,
		},
		{
			name:        "DH 4096-bit",
			key:         makeDHServerKeyExchange(512),
			wantType:    "ffdhe4096",
			wantSize:    512,
			wantCurveID: DH4096,
			wantErr:     false,
		},
		{
			name:        "DH 6144-bit",
			key:         makeDHServerKeyExchange(768),
			wantType:    "ffdhe6144",
			wantSize:    768,
			wantCurveID: DH6144,
			wantErr:     false,
		},
		{
			name:        "DH 8192-bit",
			key:         makeDHServerKeyExchange(1024),
			wantType:    "ffdhe8192",
			wantSize:    1024,
			wantCurveID: DH8192,
			wantErr:     false,
		},
		{
			name:          "Too short message",
			key:           []byte{0x03, 0x00}, // incomplete message
			wantErr:       true,
			wantErrSubstr: "too short",
		},
		{
			name: "Unknown curve",
			key: []byte{
				0x03,       // named curve
				0xFF, 0xFF, // unknown curve ID
				0x04,       // public key length
				1, 2, 3, 4, // some data
			},
			wantErr:       true,
			wantErrSubstr: "unknown curve (0xffff)",
		},
		{
			name:          "Unknown curve with zero high byte and short payload",
			key:           []byte{0x03, 0x00, 0x15, 0x04, 1, 2, 3, 4},
			wantErr:       true,
			wantErrSubstr: "unknown curve (0x0015)",
		},
		{
			name: "Invalid public key length",
			key: []byte{
				0x03,       // named curve
				0x00, 0x1d, // X25519
				0xFF, // invalid length
				1, 2, // insufficient data
			},
			wantErr:       true,
			wantErrSubstr: "invalid public key length",
		},
		{
			name:          "DH unsupported prime size",
			key:           makeDHServerKeyExchange(64),
			wantErr:       true,
			wantErrSubstr: "DH-512",
		},
		{
			name:          "Unknown key exchange type",
			key:           []byte{0x00, 0x00, 0x01, 0x02, 0x03, 0x04},
			wantErr:       true,
			wantErrSubstr: "unknown key exchange type",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := &ServerKeyExchangeMsg{Key: tt.key}
			err := m.GetKey()

			// Check error condition
			if tt.wantErr {
				if err == nil {
					t.Error("GetKey() expected error but got nil")
					return
				}
				if tt.wantErrSubstr != "" && !strings.Contains(err.Error(), tt.wantErrSubstr) {
					t.Errorf("GetKey() error = %q, want substring %q", err.Error(), tt.wantErrSubstr)
				}

				return
			}

			if err != nil {
				t.Errorf("GetKey() unexpected error: %v", err)
				return
			}

			// Check results
			if m.KeyType != tt.wantType {
				t.Errorf("KeyType = %v, want %v", m.KeyType, tt.wantType)
			}

			if m.KeySize != tt.wantSize {
				t.Errorf("KeySize = %v, want %v", m.KeySize, tt.wantSize)
			}

			if m.CurveID != tt.wantCurveID {
				t.Errorf("CurveID = %v, want %v", m.CurveID, tt.wantCurveID)
			}
		})
	}
}

func hasExt(exts []uint16, want uint16) bool {
	for _, ext := range exts {
		if ext == want {
			return true
		}
	}

	return false
}

func clientHelloExtensionsLenOffset(handshake []byte) (int, error) {
	if len(handshake) < 4 {
		return 0, fmt.Errorf("handshake too short")
	}

	bodyLen := int(handshake[1])<<16 | int(handshake[2])<<8 | int(handshake[3])
	if bodyLen != len(handshake)-4 {
		return 0, fmt.Errorf("invalid handshake length: header=%d actual=%d", bodyLen, len(handshake)-4)
	}

	pos := 4
	if pos+2+32 > len(handshake) {
		return 0, fmt.Errorf("missing version/random")
	}

	pos += 2 + 32 // legacy_version + random

	if pos+1 > len(handshake) {
		return 0, fmt.Errorf("missing session_id length")
	}

	sessionIDLen := int(handshake[pos])

	pos++
	if pos+sessionIDLen > len(handshake) {
		return 0, fmt.Errorf("truncated session_id")
	}

	pos += sessionIDLen

	if pos+2 > len(handshake) {
		return 0, fmt.Errorf("missing cipher_suites length")
	}

	cipherSuitesLen := int(handshake[pos])<<8 | int(handshake[pos+1])

	pos += 2
	if pos+cipherSuitesLen > len(handshake) {
		return 0, fmt.Errorf("truncated cipher_suites")
	}

	pos += cipherSuitesLen

	if pos+1 > len(handshake) {
		return 0, fmt.Errorf("missing compression_methods length")
	}

	compressionMethodsLen := int(handshake[pos])

	pos++
	if pos+compressionMethodsLen > len(handshake) {
		return 0, fmt.Errorf("truncated compression_methods")
	}

	pos += compressionMethodsLen

	if pos+2 > len(handshake) {
		return 0, fmt.Errorf("missing extensions length")
	}

	extensionsLen := int(handshake[pos])<<8 | int(handshake[pos+1])
	if pos+2+extensionsLen != len(handshake) {
		return 0, fmt.Errorf("invalid extensions vector length")
	}

	return pos, nil
}

func TestClientHelloMarshalUnmarshalFull(t *testing.T) {
	msg := &ClientHelloMsg{
		Vers:               VersionTLS12,
		Random:             bytes.Repeat([]byte{0xAB}, 32),
		SessionId:          []byte{0x01, 0x02, 0x03, 0x04},
		CipherSuites:       []uint16{0x1301, 0x1302, scsvRenegotiation},
		CompressionMethods: []uint8{0x00},
		ServerName:         "example.com",
		OcspStapling:       true,
		SupportedCurves:    []CurveID{X25519, CurveP256},
		SupportedPoints:    []uint8{0x00},
		TicketSupported:    true,
		SessionTicket:      []uint8{0xAA, 0xBB},
		SupportedSignatureAlgorithms: []SignatureScheme{
			SignatureScheme(0x0403),
			SignatureScheme(0x0804),
		},
		SupportedSignatureAlgorithmsCert: []SignatureScheme{
			SignatureScheme(0x0805),
		},
		SecureRenegotiationSupported: true,
		SecureRenegotiation:          []byte{0xFF},
		ExtendedMasterSecret:         true,
		AlpnProtocols:                []string{"h2", "http/1.1"},
		Scts:                         true,
		SupportedVersions:            []uint16{VersionTLS13, VersionTLS12},
		Cookie:                       []byte{0x10, 0x11},
		KeyShares: []KeyShare{{
			Group: X25519,
			Data:  []byte{1, 2, 3, 4},
		}},
		EarlyData:               true,
		PskModes:                []uint8{0x01},
		PskIdentities:           []PskIdentity{{Label: []byte("psk-id"), ObfuscatedTicketAge: 7}},
		PskBinders:              [][]byte{{0x01, 0x02, 0x03}},
		QuicTransportParameters: []byte{},
		EncryptedClientHello:    []byte{byte(innerECHExt)}, // ECH with the inner marker, PSK is allowed
	}

	encoded, err := msg.MarshalMsg(false)
	if err != nil {
		t.Fatalf("MarshalMsg() error = %v", err)
	}

	var got ClientHelloMsg
	if !got.Unmarshal(encoded) {
		t.Fatal("Unmarshal() returned false")
	}

	if got.Vers != msg.Vers {
		t.Fatalf("version = %v, want %v", got.Vers, msg.Vers)
	}

	if !bytes.Equal(got.Random, msg.Random) {
		t.Fatalf("random mismatch")
	}

	if !got.OcspStapling || !got.TicketSupported || !got.SecureRenegotiationSupported ||
		!got.ExtendedMasterSecret || !got.Scts || !got.EarlyData {
		t.Fatalf("expected boolean extensions to round-trip")
	}

	if got.ServerName != msg.ServerName {
		t.Fatalf("server name = %q, want %q", got.ServerName, msg.ServerName)
	}

	if len(got.PskIdentities) != 1 || len(got.PskBinders) != 1 {
		t.Fatalf("expected one PSK identity and binder, got %d and %d", len(got.PskIdentities), len(got.PskBinders))
	}

	if !hasExt(got.Extensions, ExtensionPreSharedKey) {
		t.Fatalf("expected pre_shared_key extension to be present")
	}
}

func TestClientHelloMarshalMsgECHInner(t *testing.T) {
	msg := &ClientHelloMsg{
		Vers:               VersionTLS13,
		Random:             bytes.Repeat([]byte{0xCD}, 32),
		SessionId:          []byte{0x99, 0x88, 0x77},
		CipherSuites:       []uint16{0x1301},
		CompressionMethods: []uint8{0x00},
		OcspStapling:       true,
		SupportedCurves:    []CurveID{X25519},
		SupportedSignatureAlgorithms: []SignatureScheme{
			SignatureScheme(0x0403),
		},
		AlpnProtocols:     []string{"h2"},
		SupportedVersions: []uint16{VersionTLS13},
		Cookie:            []byte{0xAA},
		KeyShares:         []KeyShare{{Group: X25519, Data: []byte{0x01, 0x02}}},
		PskModes:          []uint8{0x01},
	}

	encoded, err := msg.MarshalMsg(true)
	if err != nil {
		t.Fatalf("MarshalMsg(true) error = %v", err)
	}

	var got ClientHelloMsg
	if !got.Unmarshal(encoded) {
		t.Fatal("Unmarshal() returned false")
	}

	if len(got.SessionId) != 0 {
		t.Fatalf("session id should be omitted for ECH inner")
	}

	if hasExt(got.Extensions, ExtensionStatusRequest) {
		t.Fatalf("status_request should not be directly encoded for ECH inner")
	}

	if !hasExt(got.Extensions, ExtensionECHOuterExtensions) {
		t.Fatalf("expected ech_outer_extensions extension")
	}
}

func TestClientHelloUnmarshalRejectsInvalid(t *testing.T) {
	t.Run("server name trailing dot", func(t *testing.T) {
		msg := &ClientHelloMsg{
			Vers:               VersionTLS12,
			Random:             bytes.Repeat([]byte{0x11}, 32),
			CipherSuites:       []uint16{0x1301},
			CompressionMethods: []uint8{0x00},
			ServerName:         "example.com.",
		}

		encoded, err := msg.MarshalMsg(false)
		if err != nil {
			t.Fatalf("MarshalMsg() error = %v", err)
		}

		var got ClientHelloMsg
		if got.Unmarshal(encoded) {
			t.Fatal("Unmarshal() expected false for trailing-dot SNI")
		}
	})

	t.Run("pre shared key not last", func(t *testing.T) {
		base := &ClientHelloMsg{
			Vers:               VersionTLS13,
			Random:             bytes.Repeat([]byte{0x22}, 32),
			CipherSuites:       []uint16{0x1301},
			CompressionMethods: []uint8{0x00},
			PskIdentities:      []PskIdentity{{Label: []byte("a"), ObfuscatedTicketAge: 1}},
			PskBinders:         [][]byte{{0x01}},
		}

		encoded, err := base.MarshalMsg(false)
		if err != nil {
			t.Fatalf("MarshalMsg() error = %v", err)
		}

		// Append an extra zero-length unknown extension after pre_shared_key
		// while updating both handshake and extension length fields.
		encoded = append([]byte(nil), encoded...)

		extLenOffset, err := clientHelloExtensionsLenOffset(encoded)
		if err != nil {
			t.Fatalf("failed to locate extensions length: %v", err)
		}

		extLen := int(encoded[extLenOffset])<<8 | int(encoded[extLenOffset+1])
		encoded[extLenOffset] = byte((extLen + 4) >> 8)
		encoded[extLenOffset+1] = byte(extLen + 4)
		encoded = append(encoded, 0xFA, 0xCE, 0x00, 0x00)

		handshakeLen := len(encoded) - 4
		encoded[1] = byte(handshakeLen >> 16)
		encoded[2] = byte(handshakeLen >> 8)
		encoded[3] = byte(handshakeLen)

		var got ClientHelloMsg
		if got.Unmarshal(encoded) {
			t.Fatal("Unmarshal() expected false when pre_shared_key is not last")
		}
	})
}

func TestServerHelloMarshalUnmarshalWithExtensions(t *testing.T) {
	msg := &ServerHelloMsg{
		Vers:                         VersionTLS13,
		Random:                       bytes.Repeat([]byte{0x33}, 32),
		SessionId:                    []byte{0x01, 0x02},
		CipherSuite:                  0x1301,
		CompressionMethod:            0,
		OcspStapling:                 true,
		TicketSupported:              true,
		SecureRenegotiationSupported: true,
		SecureRenegotiation:          []byte{0xAA},
		ExtendedMasterSecret:         true,
		AlpnProtocol:                 "h2",
		Scts:                         [][]byte{{0x01, 0x02}},
		SupportedVersion:             VersionTLS13,
		ServerShare:                  KeyShare{Group: X25519, Data: []byte{0x10, 0x20}},
		SelectedIdentityPresent:      true,
		SelectedIdentity:             2,
		SupportedPoints:              []uint8{0x00},
		EncryptedClientHello:         []byte{0xEE},
		ServerNameAck:                true,
		Cookie:                       []byte{0xCA, 0xFE},
	}

	encoded, err := msg.Marshal()
	if err != nil {
		t.Fatalf("Marshal() error = %v", err)
	}

	var got ServerHelloMsg
	if !got.Unmarshal(encoded) {
		t.Fatal("Unmarshal() returned false")
	}

	if !got.OcspStapling || !got.TicketSupported || !got.SecureRenegotiationSupported ||
		!got.ExtendedMasterSecret || !got.SelectedIdentityPresent || !got.ServerNameAck {
		t.Fatalf("expected boolean extension flags to be set")
	}

	if got.SelectedIdentity != msg.SelectedIdentity || got.SupportedVersion != msg.SupportedVersion {
		t.Fatalf("selected identity/version mismatch")
	}

	if got.ServerShare.Group != msg.ServerShare.Group || !bytes.Equal(got.ServerShare.Data, msg.ServerShare.Data) {
		t.Fatalf("server share mismatch")
	}

	if !bytes.Equal(got.OriginalBytes(), encoded) {
		t.Fatalf("OriginalBytes mismatch")
	}
}

func TestServerHelloUnmarshalHelloRetryRequestKeyShare(t *testing.T) {
	msg := &ServerHelloMsg{
		Vers:              VersionTLS13,
		Random:            bytes.Repeat([]byte{0x55}, 32),
		CipherSuite:       0x1301,
		CompressionMethod: 0,
		SelectedGroup:     CurveP256,
	}

	encoded, err := msg.Marshal()
	if err != nil {
		t.Fatalf("Marshal() error = %v", err)
	}

	var got ServerHelloMsg
	if !got.Unmarshal(encoded) {
		t.Fatal("Unmarshal() returned false")
	}

	if got.SelectedGroup != CurveP256 {
		t.Fatalf("selected group = %v, want %v", got.SelectedGroup, CurveP256)
	}
}

func TestServerKeyExchangeMarshalAndUnmarshal(t *testing.T) {
	t.Run("marshal normal", func(t *testing.T) {
		msg := &ServerKeyExchangeMsg{Key: []byte{0x01, 0x02, 0x03}}

		encoded, err := msg.Marshal()
		if err != nil {
			t.Fatalf("Marshal() error = %v", err)
		}

		want := []byte{TypeServerKeyExchange, 0x00, 0x00, 0x03, 0x01, 0x02, 0x03}
		if !bytes.Equal(encoded, want) {
			t.Fatalf("Marshal() = %v, want %v", encoded, want)
		}
	})

	t.Run("marshal too large", func(t *testing.T) {
		msg := &ServerKeyExchangeMsg{Key: make([]byte, 0x1000000)}

		_, err := msg.Marshal()
		if err == nil {
			t.Fatal("Marshal() expected error for oversized key")
		}
	})

	t.Run("unmarshal", func(t *testing.T) {
		msg := &ServerKeyExchangeMsg{}
		if msg.Unmarshal([]byte{TypeServerKeyExchange, 0x00, 0x00}) {
			t.Fatal("Unmarshal() expected false for short message")
		}

		if !msg.Unmarshal([]byte{TypeServerKeyExchange, 0x00, 0x00, 0x01, 0xAA}) {
			t.Fatal("Unmarshal() expected true")
		}

		if !bytes.Equal(msg.Key, []byte{0xAA}) {
			t.Fatalf("unexpected key bytes: %v", msg.Key)
		}
	})
}

func TestCertificateMsg(t *testing.T) {
	t.Run("round-trip single certificate", func(t *testing.T) {
		want := [][]byte{{0x30, 0x82, 0x01, 0x02, 0x03}}
		msg := &CertificateMsg{Certificates: want}

		encoded, err := msg.Marshal()
		if err != nil {
			t.Fatalf("Marshal() error = %v", err)
		}

		expectedWire := []byte{
			TypeCertificate, 0x00, 0x00, 0x0b, // type + body len (11)
			0x00, 0x00, 0x08, // certificate_list len (8)
			0x00, 0x00, 0x05, // cert 0 len (5)
			0x30, 0x82, 0x01, 0x02, 0x03, // cert 0 bytes
		}
		if !bytes.Equal(encoded, expectedWire) {
			t.Fatalf("Marshal() = %x, want %x", encoded, expectedWire)
		}

		var got CertificateMsg
		if !got.Unmarshal(encoded) {
			t.Fatal("Unmarshal() returned false")
		}
		if !bytes.Equal(got.Original, encoded) {
			t.Fatalf("Original mismatch: got %x, want %x", got.Original, encoded)
		}
		if !bytes.Equal(got.OriginalBytes(), encoded) {
			t.Fatalf("OriginalBytes mismatch: got %x, want %x", got.OriginalBytes(), encoded)
		}
		if len(got.Certificates) != 1 || !bytes.Equal(got.Certificates[0], want[0]) {
			t.Fatalf("Certificates = %x, want %x", got.Certificates, want)
		}
	})

	t.Run("round-trip multi-certificate chain", func(t *testing.T) {
		chain := [][]byte{
			bytes.Repeat([]byte{0xaa}, 12),
			bytes.Repeat([]byte{0xbb}, 20),
			bytes.Repeat([]byte{0xcc}, 300), // > 255 bytes to exercise uint24 encoding
		}
		msg := &CertificateMsg{Certificates: chain}

		encoded, err := msg.Marshal()
		if err != nil {
			t.Fatalf("Marshal() error = %v", err)
		}

		var got CertificateMsg
		if !got.Unmarshal(encoded) {
			t.Fatal("Unmarshal() returned false")
		}
		if len(got.Certificates) != len(chain) {
			t.Fatalf("len(Certificates) = %d, want %d", len(got.Certificates), len(chain))
		}
		for i := range chain {
			if !bytes.Equal(got.Certificates[i], chain[i]) {
				t.Fatalf("cert %d mismatch", i)
			}
		}
	})

	t.Run("round-trip empty certificate list", func(t *testing.T) {
		msg := &CertificateMsg{}
		encoded, err := msg.Marshal()
		if err != nil {
			t.Fatalf("Marshal() error = %v", err)
		}

		wantWire := []byte{TypeCertificate, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00}
		if !bytes.Equal(encoded, wantWire) {
			t.Fatalf("Marshal() = %x, want %x", encoded, wantWire)
		}

		var got CertificateMsg
		if !got.Unmarshal(encoded) {
			t.Fatal("Unmarshal() returned false")
		}
		if len(got.Certificates) != 0 {
			t.Fatalf("len(Certificates) = %d, want 0", len(got.Certificates))
		}
	})

	t.Run("marshal rejects zero-length certificate entry", func(t *testing.T) {
		msg := &CertificateMsg{Certificates: [][]byte{{0x01, 0x02}, {}}}
		if _, err := msg.Marshal(); err == nil {
			t.Fatal("Marshal() expected error for empty certificate entry")
		}
	})

	t.Run("unmarshal invalid inputs", func(t *testing.T) {
		tests := []struct {
			name string
			data []byte
		}{
			{
				name: "empty slice",
				data: nil,
			},
			{
				name: "wrong message type",
				data: []byte{TypeServerHello, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00},
			},
			{
				name: "truncated header",
				data: []byte{TypeCertificate, 0x00, 0x00},
			},
			{
				name: "truncated body",
				data: []byte{TypeCertificate, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00},
			},
			{
				name: "truncated certificate_list",
				data: []byte{TypeCertificate, 0x00, 0x00, 0x05, 0x00, 0x00, 0x04, 0x01, 0x02},
			},
			{
				name: "truncated cert entry",
				data: []byte{TypeCertificate, 0x00, 0x00, 0x07, 0x00, 0x00, 0x04, 0x00, 0x00, 0x05, 0xaa},
			},
			{
				name: "zero-length cert entry",
				data: []byte{TypeCertificate, 0x00, 0x00, 0x06, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00},
			},
			{
				name: "trailing bytes after handshake message",
				data: []byte{TypeCertificate, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0xff},
			},
			{
				name: "trailing bytes inside handshake body",
				data: []byte{TypeCertificate, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0xff},
			},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				msg := CertificateMsg{Certificates: [][]byte{{0xde, 0xad}}}
				if msg.Unmarshal(tt.data) {
					t.Fatalf("Unmarshal(%x) = true, want false", tt.data)
				}
				if len(msg.Certificates) != 0 {
					t.Fatalf("Unmarshal(%x) retained stale certificates: %x", tt.data, msg.Certificates)
				}
			})
		}
	})

	t.Run("reuse resets previous certificates", func(t *testing.T) {
		msg := CertificateMsg{Certificates: [][]byte{{0x01, 0x02}}}
		empty := []byte{TypeCertificate, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00}
		if !msg.Unmarshal(empty) {
			t.Fatal("Unmarshal() returned false")
		}
		if len(msg.Certificates) != 0 {
			t.Fatalf("expected 0 certificates after reuse, got %d", len(msg.Certificates))
		}
	})
}
