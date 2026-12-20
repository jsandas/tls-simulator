package ftls

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"testing"
)

const testSSLv2ServerHelloHex = "0400010002038f001500103082038b30820273a003020102020900f6c1e643a8fbe5e6300d06092a864886f70d0101050500305c310b3009060355040613025553310f300d06035504080c0644656e69616c3114301206035504070c0b537072696e676669656c64310c300a060355040a0c034469733118301606035504030c0f7777772e6578616d706c652e636f6d301e170d3232303733313230333031345a170d3233303733313230333031345a305c310b3009060355040613025553310f300d06035504080c0644656e69616c3114301206035504070c0b537072696e676669656c64310c300a060355040a0c034469733118301606035504030c0f7777772e6578616d706c652e636f6d30820122300d06092a864886f70d01010105000382010f003082010a0282010100dce452e012a918968234868f778290ef6b53f45cc00ec743b69c2a850a59e9615b60185d414a4dab8aa30a30dc5d65c56e15e1851e8b3693b0824fc217fb0ac8fe6d515d0c65677a93728dcb9ad5e476e5b960f7c0810c745d56dbde9364b1089547070a7563c6bdd57ae9bb04757e63e301b318244745fdf4618186e5b83bdd2acfa0a0df851e260d3b44d4df41bdeff0a659764702f72b674ad9b6dd884074e2d4334ad845f48b632706a51968a65bcf400b144b6a85c5c5e6bec5ae15afc03538bade516fab1238ca4cf734bfc70300a6065a251507e2c83d899ebaab8fe085cfc5671b961d46b76e7e5e667048454e560e43c2dabac5940f655058d51ab10203010001a350304e301d0603551d0e04160414547fc8a25cf8e6cf3df5de0716d7efb88645c2e3301f0603551d23041830168014547fc8a25cf8e6cf3df5de0716d7efb88645c2e3300c0603551d13040530030101ff300d06092a864886f70d01010505000382010100a516dd9ccf868b11ec8b3a528f8c04796e1a299a1cf95a4770d98598029328c40dddfefcb081311ea66617338abc7b9e3251bef225d8c8421586696d69077d6e0bc8228e60725cfdcf68f412efa630f61240d3aeae4ab9d54af0535aed80446058219a7459dc33a0cb04f0b0041894e8f14d800bbc407d11be243f937ba6c58ec1aa722de42a90e1b37956dfb3a040db14385df5d7da285bb1787bacac1c55021c6e50ff4d34777ad6addf26a94ed9c20fa2d07d1780f61115a5b43db64a8ee92d0f818cd25a7bb837b66477d49cf27dbfc7fc8175177852aba2d496b65e2bab3b91a488950c7ac4669ccd1a2098f10e212b8aba322a72b2eb765e06fd641aa30700c00500800300800100800600400400800200801ba6246f75157f2265e86f23f73774f0"

func TestSSLv2ClientHelloMarshal(t *testing.T) {
	challenge, err := hex.DecodeString("2922beb35a018b04fe5f8003a013ebc4")
	if err != nil {
		t.Fatalf("failed to decode challenge: %v", err)
	}

	t.Run("default cipher suites", func(t *testing.T) {
		msg := &SSLv2ClientHelloMsg{
			CipherSuites: DefaultSSLv2CipherSuites,
			Challenge:    challenge,
		}

		got, err := msg.Marshal()
		if err != nil {
			t.Fatalf("Marshal failed: %v", err)
		}

		want, err := hex.DecodeString(
			"01" + // TypeSSLv2ClientHello
				"0002" + // VersionSSL20
				"0018" + // 8 * 3 = 24 bytes of cipher specs
				"0000" + // session ID length
				"0010" + // challenge length (16)
				"0700c0" + // SSL2_DES_192_EDE3_CBC_WITH_MD5
				"050080" + // SSL2_IDEA_128_CBC_WITH_MD5
				"030080" + // SSL2_RC2_128_CBC_WITH_MD5
				"010080" + // SSL2_RC4_128_WITH_MD5
				"080080" + // SSL2_RC4_64_WITH_MD5
				"060040" + // SSL2_DES_64_CBC_WITH_MD5
				"040080" + // SSL2_RC2_128_CBC_EXPORT40_WITH_MD5
				"020080" + // SSL2_RC4_128_EXPORT40_WITH_MD5
				"2922beb35a018b04fe5f8003a013ebc4",
		)
		if err != nil {
			t.Fatalf("failed to decode expected bytes: %v", err)
		}

		if !bytes.Equal(got, want) {
			t.Fatalf("unexpected ClientHello bytes:\ngot:  %x\nwant: %x", got, want)
		}
	})

	t.Run("custom cipher suites and session ID", func(t *testing.T) {
		sessionID := bytes.Repeat([]byte{0xaa}, 16)
		msg := &SSLv2ClientHelloMsg{
			Vers:         VersionSSL20,
			CipherSuites: []uint32{SSL2_RC4_128_WITH_MD5, SSL2_DES_192_EDE3_CBC_WITH_MD5},
			SessionID:    sessionID,
			Challenge:    challenge,
		}

		got, err := msg.Marshal()
		if err != nil {
			t.Fatalf("Marshal failed: %v", err)
		}

		want, err := hex.DecodeString(
			"01" +
				"0002" +
				"0006" +
				"0010" +
				"0010" +
				"010080" +
				"0700c0" +
				"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" +
				"2922beb35a018b04fe5f8003a013ebc4",
		)
		if err != nil {
			t.Fatalf("failed to decode expected bytes: %v", err)
		}

		if !bytes.Equal(got, want) {
			t.Fatalf("unexpected ClientHello bytes:\ngot:  %x\nwant: %x", got, want)
		}
	})

	t.Run("validation errors", func(t *testing.T) {
		cases := []struct {
			name    string
			msg     SSLv2ClientHelloMsg
			wantErr string
		}{
			{
				name:    "empty ciphers",
				msg:     SSLv2ClientHelloMsg{Challenge: challenge},
				wantErr: "at least one cipher suite",
			},
			{
				name:    "cipher exceeds 24 bits",
				msg:     SSLv2ClientHelloMsg{CipherSuites: []uint32{0x01000000}, Challenge: challenge},
				wantErr: "invalid 24-bit SSLv2 cipher spec",
			},
			{
				name: "session ID not 0 or 16 bytes",
				msg: SSLv2ClientHelloMsg{
					CipherSuites: []uint32{SSL2_RC4_128_WITH_MD5},
					SessionID:    []byte{0xaa, 0xbb, 0xcc, 0xdd},
					Challenge:    challenge,
				},
				wantErr: "invalid SSLv2 session ID length 4",
			},
			{
				name:    "challenge too short",
				msg:     SSLv2ClientHelloMsg{CipherSuites: []uint32{SSL2_RC4_128_WITH_MD5}, Challenge: make([]byte, 15)},
				wantErr: "invalid SSLv2 challenge length 15",
			},
			{
				name:    "challenge too long",
				msg:     SSLv2ClientHelloMsg{CipherSuites: []uint32{SSL2_RC4_128_WITH_MD5}, Challenge: make([]byte, 33)},
				wantErr: "invalid SSLv2 challenge length 33",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := tc.msg.Marshal()
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("Marshal() error = %v, want error containing %q", err, tc.wantErr)
				}
			})
		}
	})
}

func TestSSLv2ServerHelloUnmarshal(t *testing.T) {
	raw, err := hex.DecodeString(testSSLv2ServerHelloHex)
	if err != nil {
		t.Fatalf("failed to decode fixture: %v", err)
	}

	var sh SSLv2ServerHelloMsg
	if err := sh.Unmarshal(raw); err != nil {
		t.Fatalf("Unmarshal failed: %v", err)
	}

	if sh.Vers != VersionSSL20 {
		t.Errorf("Vers = 0x%04x, want 0x%04x", sh.Vers, VersionSSL20)
	}

	if sh.SessionIDHit != 0 {
		t.Errorf("SessionIDHit = %d, want 0", sh.SessionIDHit)
	}

	if sh.CertificateType != 1 {
		t.Errorf("CertificateType = %d, want 1", sh.CertificateType)
	}

	if len(sh.Certificate) != 0x038f {
		t.Errorf("len(Certificate) = %d, want %d", len(sh.Certificate), 0x038f)
	}

	if len(sh.ConnectionID) != 16 {
		t.Errorf("len(ConnectionID) = %d, want 16", len(sh.ConnectionID))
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

	if !slices.Equal(sh.CipherSuites, wantCiphers) {
		t.Fatalf("CipherSuites = %x, want %x", sh.CipherSuites, wantCiphers)
	}

	for _, cipher := range sh.CipherSuites {
		if _, ok := SSLv2CipherToName[cipher]; !ok {
			t.Errorf("cipher 0x%06x missing from SSLv2CipherToName", cipher)
		}
	}
}

// buildTestSSLv2ServerHello encodes a SERVER-HELLO payload whose length fields match the supplied data.
func buildTestSSLv2ServerHello(hit, certType uint8, vers uint16, cert, cipherSpecs, connID []byte) []byte {
	b := []byte{TypeSSLv2ServerHello, hit, certType}
	b = binary.BigEndian.AppendUint16(b, vers)
	b = binary.BigEndian.AppendUint16(b, uint16(len(cert)))
	b = binary.BigEndian.AppendUint16(b, uint16(len(cipherSpecs)))
	b = binary.BigEndian.AppendUint16(b, uint16(len(connID)))
	b = append(b, cert...)
	b = append(b, cipherSpecs...)

	return append(b, connID...)
}

func TestSSLv2ServerHelloUnmarshalSessionIDHit(t *testing.T) {
	// On a session-id hit the certificate type, certificate, and cipher specs are empty.
	raw := buildTestSSLv2ServerHello(1, 0, VersionSSL20, nil, nil, make([]byte, 16))

	var sh SSLv2ServerHelloMsg
	if err := sh.Unmarshal(raw); err != nil {
		t.Fatalf("Unmarshal failed: %v", err)
	}

	if sh.SessionIDHit != 1 || len(sh.CipherSuites) != 0 {
		t.Fatalf("SessionIDHit = %d, CipherSuites = %x; want 1 and none", sh.SessionIDHit, sh.CipherSuites)
	}
}

func TestSSLv2ServerHelloUnmarshalError(t *testing.T) {
	cases := []struct {
		name     string
		code     uint16
		wantText string
	}{
		{name: "known code", code: SSLv2ErrorNoCipher, wantText: "SSLv2 error: no_cipher (0x0001)"},
		{name: "unknown code", code: 0x00ff, wantText: "SSLv2 error: unknown (0x00ff)"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var sh SSLv2ServerHelloMsg

			data := binary.BigEndian.AppendUint16([]byte{TypeSSLv2Error}, tc.code)

			err := sh.Unmarshal(data)

			var sslErr *SSLv2Error
			if !errors.As(err, &sslErr) {
				t.Fatalf("Unmarshal() error = %v, want *SSLv2Error", err)
			}

			if sslErr.Code != tc.code {
				t.Errorf("Code = 0x%04x, want 0x%04x", sslErr.Code, tc.code)
			}

			if err.Error() != tc.wantText {
				t.Errorf("Error() = %q, want %q", err.Error(), tc.wantText)
			}
		})
	}
}

func TestSSLv2ServerHelloUnmarshalMalformed(t *testing.T) {
	cipher := []byte{0x01, 0x00, 0x80}
	connID := make([]byte, 16)
	valid := buildTestSSLv2ServerHello(0, SSLv2CertTypeX509, VersionSSL20, nil, cipher, connID)

	cases := []struct {
		name    string
		data    []byte
		wantErr string
	}{
		{name: "empty", data: nil, wantErr: "missing message type"},
		{
			name:    "wrong msg type",
			data:    []byte{0x02, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
			wantErr: "unexpected SSLv2 message type",
		},
		{name: "truncated error", data: []byte{TypeSSLv2Error, 0x00}, wantErr: "error message truncated"},
		{name: "trailing error bytes", data: []byte{TypeSSLv2Error, 0x00, 0x01, 0xff}, wantErr: "unexpected trailing bytes"},
		{
			name:    "truncated header",
			data:    []byte{TypeSSLv2ServerHello, 0x00, 0x01, 0x00, 0x02},
			wantErr: "header truncated",
		},
		{
			name:    "wrong version",
			data:    buildTestSSLv2ServerHello(0, SSLv2CertTypeX509, VersionTLS12, nil, cipher, connID),
			wantErr: "unexpected SSLv2 ServerHello version",
		},
		{
			name: "cipher spec not multiple of 3",
			data: []byte{TypeSSLv2ServerHello, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00,
				0x01, 0x00, 0x80, 0x00},
			wantErr: "not a multiple of 3",
		},
		{
			name:    "truncated cert",
			data:    []byte{TypeSSLv2ServerHello, 0x00, 0x01, 0x00, 0x02, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0xaa, 0xbb},
			wantErr: "payload truncated",
		},
		{
			name:    "truncated ciphers",
			data:    []byte{TypeSSLv2ServerHello, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x01, 0x00},
			wantErr: "payload truncated",
		},
		{
			name:    "truncated connID",
			data:    []byte{TypeSSLv2ServerHello, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x01, 0x02},
			wantErr: "payload truncated",
		},
		{name: "trailing bytes", data: append(slices.Clone(valid), 0xff), wantErr: "unexpected trailing bytes"},
		{
			name:    "connID too short",
			data:    buildTestSSLv2ServerHello(0, SSLv2CertTypeX509, VersionSSL20, nil, cipher, make([]byte, 15)),
			wantErr: "invalid SSLv2 connection ID length 15",
		},
		{
			name:    "connID too long",
			data:    buildTestSSLv2ServerHello(0, SSLv2CertTypeX509, VersionSSL20, nil, cipher, make([]byte, 33)),
			wantErr: "invalid SSLv2 connection ID length 33",
		},
		{
			name:    "unsupported certificate type",
			data:    buildTestSSLv2ServerHello(0, 2, VersionSSL20, nil, cipher, connID),
			wantErr: "unsupported SSLv2 certificate type",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var sh SSLv2ServerHelloMsg

			err := sh.Unmarshal(tc.data)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("Unmarshal() error = %v, want error containing %q", err, tc.wantErr)
			}
		})
	}

	t.Run("valid baseline", func(t *testing.T) {
		var sh SSLv2ServerHelloMsg
		if err := sh.Unmarshal(valid); err != nil {
			t.Fatalf("Unmarshal() of valid baseline failed: %v", err)
		}
	})
}
