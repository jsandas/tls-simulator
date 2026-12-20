package ftls

import (
	"errors"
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

// SSLv2CertTypeX509 is the only SSLv2 CERTIFICATE-TYPE value (SSL_CT_X509_CERTIFICATE).
const SSLv2CertTypeX509 uint8 = 1

// SSLv2 field length constraints from the SSLv2 specification.
const (
	sslv2SessionIDLen       = 16
	sslv2MinChallengeLen    = 16
	sslv2MaxChallengeLen    = 32
	sslv2MinConnectionIDLen = 16
	sslv2MaxConnectionIDLen = 32
)

// SSLv2Error is returned when the server answers with an SSLv2 ERROR message.
type SSLv2Error struct {
	Code uint16
}

// Error implements the error interface.
func (e *SSLv2Error) Error() string {
	name, ok := SSLv2ErrorToName[e.Code]
	if !ok {
		name = "unknown"
	}

	return fmt.Sprintf("SSLv2 error: %s (0x%04x)", name, e.Code)
}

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
// A zero Vers defaults to VersionSSL20.
func (m *SSLv2ClientHelloMsg) Marshal() ([]byte, error) {
	vers := m.Vers
	if vers == 0 {
		vers = VersionSSL20
	}

	if len(m.CipherSuites) == 0 {
		return nil, errors.New("SSLv2 ClientHello requires at least one cipher suite")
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
	if sessionIDLen != 0 && sessionIDLen != sslv2SessionIDLen {
		return nil, fmt.Errorf("invalid SSLv2 session ID length %d: must be 0 or %d bytes",
			sessionIDLen, sslv2SessionIDLen)
	}

	var wireSessionIDLen uint16
	if sessionIDLen != 0 {
		wireSessionIDLen = sslv2SessionIDLen
	}

	challengeLen := len(m.Challenge)
	if challengeLen < sslv2MinChallengeLen || challengeLen > sslv2MaxChallengeLen {
		return nil, fmt.Errorf("invalid SSLv2 challenge length %d: must be between %d and %d bytes",
			challengeLen, sslv2MinChallengeLen, sslv2MaxChallengeLen)
	}

	var b cryptobyte.Builder
	b.AddUint8(TypeSSLv2ClientHello)
	b.AddUint16(vers)
	b.AddUint16(uint16(cipherSpecLen))
	b.AddUint16(wireSessionIDLen)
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
// If the payload is an SSLv2 ERROR message, Unmarshal returns an *SSLv2Error.
func (m *SSLv2ServerHelloMsg) Unmarshal(data []byte) error {
	*m = SSLv2ServerHelloMsg{Raw: data}

	s := cryptobyte.String(data)

	var msgType uint8
	if !s.ReadUint8(&msgType) {
		return errors.New("SSLv2 message too short: missing message type")
	}

	switch msgType {
	case TypeSSLv2ServerHello:
	case TypeSSLv2Error:
		return parseSSLv2Error(&s)
	default:
		return fmt.Errorf("unexpected SSLv2 message type: 0x%02x", msgType)
	}

	err := m.unmarshalBody(&s)
	if err != nil {
		return err
	}

	return m.validate()
}

// unmarshalBody decodes the SERVER-HELLO fields that follow the message type.
func (m *SSLv2ServerHelloMsg) unmarshalBody(s *cryptobyte.String) error {
	var certLen, cipherSpecLen, connIDLen uint16
	if !s.ReadUint8(&m.SessionIDHit) ||
		!s.ReadUint8(&m.CertificateType) ||
		!s.ReadUint16(&m.Vers) ||
		!s.ReadUint16(&certLen) ||
		!s.ReadUint16(&cipherSpecLen) ||
		!s.ReadUint16(&connIDLen) {
		return errors.New("SSLv2 ServerHello header truncated")
	}

	if cipherSpecLen%3 != 0 {
		return fmt.Errorf("invalid SSLv2 cipher spec length %d: not a multiple of 3", cipherSpecLen)
	}

	var cipherBytes []byte
	if !s.ReadBytes(&m.Certificate, int(certLen)) ||
		!s.ReadBytes(&cipherBytes, int(cipherSpecLen)) ||
		!s.ReadBytes(&m.ConnectionID, int(connIDLen)) {
		return errors.New("SSLv2 ServerHello payload truncated")
	}

	if !s.Empty() {
		return fmt.Errorf("SSLv2 ServerHello has %d unexpected trailing bytes", len(*s))
	}

	m.CipherSuites = parseSSLv2CipherSpecs(cipherBytes)

	return nil
}

// validate enforces the SERVER-HELLO field constraints from the SSLv2 specification.
func (m *SSLv2ServerHelloMsg) validate() error {
	if m.Vers != VersionSSL20 {
		return fmt.Errorf("unexpected SSLv2 ServerHello version: 0x%04x", m.Vers)
	}

	connIDLen := len(m.ConnectionID)
	if connIDLen < sslv2MinConnectionIDLen || connIDLen > sslv2MaxConnectionIDLen {
		return fmt.Errorf("invalid SSLv2 connection ID length %d: must be between %d and %d bytes",
			connIDLen, sslv2MinConnectionIDLen, sslv2MaxConnectionIDLen)
	}

	// On a session-id hit the server omits the certificate and cipher specs,
	// so the certificate type is only meaningful for a fresh handshake.
	if m.SessionIDHit == 0 && m.CertificateType != SSLv2CertTypeX509 {
		return fmt.Errorf("unsupported SSLv2 certificate type: 0x%02x", m.CertificateType)
	}

	return nil
}

// parseSSLv2Error decodes the error code of an SSLv2 ERROR message.
func parseSSLv2Error(s *cryptobyte.String) error {
	var code uint16
	if !s.ReadUint16(&code) {
		return errors.New("SSLv2 error message truncated")
	}

	if !s.Empty() {
		return fmt.Errorf("SSLv2 error message has %d unexpected trailing bytes", len(*s))
	}

	return &SSLv2Error{Code: code}
}

// parseSSLv2CipherSpecs splits a cipher spec list into 24-bit values.
// The caller must ensure len(data) is a multiple of 3.
func parseSSLv2CipherSpecs(data []byte) []uint32 {
	s := cryptobyte.String(data)
	ciphers := make([]uint32, 0, len(data)/3)

	var cipher uint32
	for s.ReadUint24(&cipher) {
		ciphers = append(ciphers, cipher)
	}

	return ciphers
}
