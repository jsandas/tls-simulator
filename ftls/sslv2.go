package ftls

import (
	"fmt"
	"math"

	"golang.org/x/crypto/cryptobyte"
)

// SSLv2 handshake message types.
const (
	TypeSSLv2Error       uint8 = 0
	TypeSSLv2ClientHello uint8 = 1
	TypeSSLv2ServerHello uint8 = 4
)

// SSLv2 error codes.
const (
	SSLv2ErrorNoCipher                   uint16 = 0x0001
	SSLv2ErrorNoCertificate              uint16 = 0x0002
	SSLv2ErrorBadCertificate             uint16 = 0x0004
	SSLv2ErrorUnsupportedCertificateType uint16 = 0x0006
)

// SSLv2 24-bit cipher specs.
const (
	SSL2_RC4_128_WITH_MD5              uint32 = 0x010080
	SSL2_RC4_128_EXPORT40_WITH_MD5     uint32 = 0x020080
	SSL2_RC2_128_CBC_WITH_MD5          uint32 = 0x030080
	SSL2_RC2_128_CBC_EXPORT40_WITH_MD5 uint32 = 0x040080
	SSL2_IDEA_128_CBC_WITH_MD5         uint32 = 0x050080
	SSL2_DES_64_CBC_WITH_MD5           uint32 = 0x060040
	SSL2_DES_192_EDE3_CBC_WITH_MD5     uint32 = 0x0700c0
	SSL2_RC4_64_WITH_MD5               uint32 = 0x080080
)

// DefaultSSLv2CipherSuites lists the default SSLv2 cipher specs in deterministic order.
var DefaultSSLv2CipherSuites = []uint32{
	SSL2_DES_192_EDE3_CBC_WITH_MD5,
	SSL2_IDEA_128_CBC_WITH_MD5,
	SSL2_RC2_128_CBC_WITH_MD5,
	SSL2_RC4_128_WITH_MD5,
	SSL2_RC4_64_WITH_MD5,
	SSL2_DES_64_CBC_WITH_MD5,
	SSL2_RC2_128_CBC_EXPORT40_WITH_MD5,
	SSL2_RC4_128_EXPORT40_WITH_MD5,
}

// SSLv2ClientHelloMsg represents an SSLv2 CLIENT-HELLO handshake message.
type SSLv2ClientHelloMsg struct {
	Vers         uint16
	CipherSuites []uint32
	SessionID    []byte
	Challenge    []byte
}

// Marshal encodes an SSLv2 CLIENT-HELLO message without the 2-byte record header.
func (m *SSLv2ClientHelloMsg) Marshal() ([]byte, error) {
	vers := m.Vers
	if vers == 0 {
		vers = VersionSSL20
	}

	if len(m.CipherSuites) == 0 {
		return nil, fmt.Errorf("SSLv2 ClientHello requires at least one cipher suite")
	}

	cipherSpecLen := len(m.CipherSuites) * 3
	if cipherSpecLen > math.MaxUint16 {
		return nil, fmt.Errorf("SSLv2 cipher spec list too large: %d bytes", cipherSpecLen)
	}

	for _, cipher := range m.CipherSuites {
		if cipher > 0xffffff {
			return nil, fmt.Errorf("invalid 24-bit SSLv2 cipher spec: 0x%x", cipher)
		}
	}

	sessionIDLen := len(m.SessionID)
	if sessionIDLen > math.MaxUint16 {
		return nil, fmt.Errorf("SSLv2 session ID too large: %d bytes", sessionIDLen)
	}

	challengeLen := len(m.Challenge)
	if challengeLen < 16 || challengeLen > 32 {
		return nil, fmt.Errorf("invalid SSLv2 challenge length %d: must be between 16 and 32 bytes", challengeLen)
	}

	var b cryptobyte.Builder
	b.AddUint8(TypeSSLv2ClientHello)
	b.AddUint16(vers)
	b.AddUint16(uint16(cipherSpecLen))
	b.AddUint16(uint16(sessionIDLen))
	b.AddUint16(uint16(challengeLen))

	for _, cipher := range m.CipherSuites {
		b.AddUint24(cipher)
	}

	b.AddBytes(m.SessionID)
	b.AddBytes(m.Challenge)

	return b.Bytes()
}

// SSLv2ServerHelloMsg represents an SSLv2 SERVER-HELLO handshake message.
type SSLv2ServerHelloMsg struct {
	Raw             []byte
	SessionIDHit    uint8
	CertificateType uint8
	Vers            uint16
	Certificate     []byte
	CipherSuites    []uint32
	ConnectionID    []byte
}

// Unmarshal decodes an SSLv2 SERVER-HELLO message payload (without the 2-byte record header).
func (m *SSLv2ServerHelloMsg) Unmarshal(data []byte) error {
	*m = SSLv2ServerHelloMsg{Raw: data}

	s := cryptobyte.String(data)

	var msgType uint8
	if !s.ReadUint8(&msgType) {
		return fmt.Errorf("SSLv2 message too short: missing message type")
	}

	if msgType == TypeSSLv2Error {
		var errCode uint16
		if !s.ReadUint16(&errCode) {
			return fmt.Errorf("SSLv2 error message truncated")
		}

		name := SSLv2ErrorToName[errCode]
		if name == "" {
			name = "unknown"
		}

		return fmt.Errorf("SSLv2 error: %s (0x%04x)", name, errCode)
	}

	if msgType != TypeSSLv2ServerHello {
		return fmt.Errorf("unexpected SSLv2 message type: 0x%02x", msgType)
	}

	var certLen, cipherSpecLen, connIDLen uint16
	if !s.ReadUint8(&m.SessionIDHit) ||
		!s.ReadUint8(&m.CertificateType) ||
		!s.ReadUint16(&m.Vers) ||
		!s.ReadUint16(&certLen) ||
		!s.ReadUint16(&cipherSpecLen) ||
		!s.ReadUint16(&connIDLen) {
		return fmt.Errorf("SSLv2 ServerHello header truncated")
	}

	if m.Vers != VersionSSL20 {
		return fmt.Errorf("unexpected SSLv2 ServerHello version: 0x%04x", m.Vers)
	}

	if cipherSpecLen%3 != 0 {
		return fmt.Errorf("invalid SSLv2 cipher spec length %d: not a multiple of 3", cipherSpecLen)
	}

	var cipherBytes []byte
	if !s.ReadBytes(&m.Certificate, int(certLen)) ||
		!s.ReadBytes(&cipherBytes, int(cipherSpecLen)) ||
		!s.ReadBytes(&m.ConnectionID, int(connIDLen)) {
		return fmt.Errorf("SSLv2 ServerHello payload truncated")
	}

	if !s.Empty() {
		return fmt.Errorf("SSLv2 ServerHello has %d unexpected trailing bytes", len(s))
	}

	cs := cryptobyte.String(cipherBytes)
	ciphers := make([]uint32, 0, int(cipherSpecLen)/3)
	for !cs.Empty() {
		var cipher uint32
		if !cs.ReadUint24(&cipher) {
			return fmt.Errorf("SSLv2 cipher spec truncated")
		}

		ciphers = append(ciphers, cipher)
	}

	m.CipherSuites = ciphers

	return nil
}
