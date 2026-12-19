package simulator

import (
	"encoding/binary"
	"fmt"
	"net"

	"github.com/jsandas/tls-simulator/ftls"
)

const (
	// maxSSLv2RecordLength is the maximum payload length encodable in a 2-byte SSLv2 record header.
	maxSSLv2RecordLength = 0x7fff
	sslv2RecordLenMask   = 0x7fff
	sslv2RecordHighBit   = 0x8000
)

// deterministicSSLv2Challenge is intentionally fixed for deterministic simulator output
// across test runs. It is not used as cryptographic randomness.
var deterministicSSLv2Challenge = []byte{
	0x29, 0x22, 0xbe, 0xb3, 0x5a, 0x01, 0x8b, 0x04,
	0xfe, 0x5f, 0x80, 0x03, 0xa0, 0x13, 0xeb, 0xc4,
}

// SSLv2HandshakeResult contains the parsed SSLv2 ServerHello and server cipher list.
type SSLv2HandshakeResult struct {
	ServerHello *ftls.SSLv2ServerHelloMsg
	Protocol    int
	Ciphers     []uint32
}

func buildSSLv2ClientHello(ciphers []uint32) *ftls.SSLv2ClientHelloMsg {
	offer := ciphers
	if len(offer) == 0 {
		offer = append([]uint32(nil), ftls.DefaultSSLv2CipherSuites...)
	}

	return &ftls.SSLv2ClientHelloMsg{
		Vers:         ftls.VersionSSL20,
		CipherSuites: offer,
		Challenge:    append([]byte(nil), deterministicSSLv2Challenge...),
	}
}

func createSSLv2Record(handshakeMsg []byte) ([]byte, error) {
	msgLen := len(handshakeMsg)
	if msgLen == 0 {
		return nil, fmt.Errorf("SSLv2 handshake message cannot be empty")
	}

	if msgLen > maxSSLv2RecordLength {
		return nil, fmt.Errorf("SSLv2 handshake message too large: %d bytes", msgLen)
	}

	record := make([]byte, 2+msgLen)
	binary.BigEndian.PutUint16(record[:2], sslv2RecordHighBit|uint16(msgLen))
	copy(record[2:], handshakeMsg)

	return record, nil
}

func parseSSLv2Record(data []byte) ([]byte, error) {
	if len(data) < 2 {
		return nil, fmt.Errorf("SSLv2 record too short: %d bytes", len(data))
	}

	if data[0] == 0x15 && len(data) >= 5 && data[1] == 0x03 {
		if binary.BigEndian.Uint16(data[3:5]) == 2 && len(data) >= 7 {
			alertDescription := data[6]
			return nil, fmt.Errorf("TLS alert: %s (0x%02x)", tlsAlertName(alertDescription), alertDescription)
		}

		return nil, fmt.Errorf("TLS alert received instead of SSLv2 ServerHello")
	}

	if data[0]&0x80 == 0 {
		return nil, fmt.Errorf("invalid SSLv2 record header: high bit not set (0x%02x)", data[0])
	}

	recordLen := int(binary.BigEndian.Uint16(data[:2]) & sslv2RecordLenMask)
	if recordLen == 0 {
		return nil, fmt.Errorf("invalid SSLv2 record length: 0")
	}

	if 2+recordLen > len(data) {
		return nil, fmt.Errorf("SSLv2 record truncated: expected %d bytes, got %d", recordLen, len(data)-2)
	}

	return data[2 : 2+recordLen], nil
}

func parseSSLv2ServerResponse(data []byte) (*SSLv2HandshakeResult, error) {
	payload, err := parseSSLv2Record(data)
	if err != nil {
		return nil, err
	}

	serverHello := &ftls.SSLv2ServerHelloMsg{}
	if err := serverHello.Unmarshal(payload); err != nil {
		return nil, fmt.Errorf("failed to unmarshal SSLv2 ServerHello: %w", err)
	}

	if len(serverHello.CipherSuites) == 0 {
		return nil, fmt.Errorf("SSLv2 ServerHello returned no cipher suites")
	}

	return &SSLv2HandshakeResult{
		ServerHello: serverHello,
		Protocol:    int(serverHello.Vers),
		Ciphers:     serverHello.CipherSuites,
	}, nil
}

// PerformSSLv2Handshake probes a server for SSLv2 support and returns the cipher specs advertised in SERVER-HELLO.
func PerformSSLv2Handshake(ciphers []uint32, serverAddr string) (*SSLv2HandshakeResult, error) {
	if _, _, err := net.SplitHostPort(serverAddr); err != nil {
		return nil, fmt.Errorf("invalid server address: %v", err)
	}

	clientMsg := buildSSLv2ClientHello(ciphers)
	clientHello, err := clientMsg.Marshal()
	if err != nil {
		return nil, fmt.Errorf("failed to marshal SSLv2 ClientHello: %w", err)
	}

	record, err := createSSLv2Record(clientHello)
	if err != nil {
		return nil, fmt.Errorf("failed to create SSLv2 record: %w", err)
	}

	resp, err := sendClientHello(serverAddr, record)
	if err != nil {
		return nil, fmt.Errorf("SSLv2 handshake failed: %w", err)
	}

	return parseSSLv2ServerResponse(resp)
}
