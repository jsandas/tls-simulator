package simulator

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"

	"github.com/jsandas/tls-simulator/ftls"
)

const (
	// sslv2HeaderLen is the length of the 2-byte SSLv2 record header used for
	// unpadded records. The 3-byte form (high bit clear) is only used for
	// padded, encrypted records and never carries a cleartext SERVER-HELLO.
	sslv2HeaderLen = 2
	// maxSSLv2RecordLength is the maximum payload length encodable in a 2-byte SSLv2 record header.
	maxSSLv2RecordLength = 0x7fff
	sslv2RecordHighBit   = 0x8000

	tlsRecordHeaderLen  = 5
	tlsAlertRecordType  = 0x15
	tlsAlertPayloadLen  = 2
	tlsVersionMajorByte = 0x03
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

// PerformSSLv2Handshake probes a server for SSLv2 support and returns the cipher specs
// advertised in SERVER-HELLO. Only the CLIENT-HELLO / SERVER-HELLO exchange is performed;
// CLIENT-MASTER-KEY is never sent, so no session keys are established.
func PerformSSLv2Handshake(ciphers []uint32, serverAddr string) (*SSLv2HandshakeResult, error) {
	_, _, err := net.SplitHostPort(serverAddr)
	if err != nil {
		return nil, fmt.Errorf("invalid server address: %w", err)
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

	resp, err := exchangeClientHello(serverAddr, record, readSSLv2Response)
	if err != nil {
		return nil, fmt.Errorf("SSLv2 handshake failed: %w", err)
	}

	return parseSSLv2ServerResponse(resp)
}

func buildSSLv2ClientHello(ciphers []uint32) *ftls.SSLv2ClientHelloMsg {
	if len(ciphers) == 0 {
		ciphers = ftls.DefaultSSLv2CipherSuites
	}

	return &ftls.SSLv2ClientHelloMsg{
		CipherSuites: ciphers,
		Challenge:    slices.Clone(deterministicSSLv2Challenge),
	}
}

func createSSLv2Record(handshakeMsg []byte) ([]byte, error) {
	msgLen := len(handshakeMsg)
	if msgLen == 0 {
		return nil, errors.New("SSLv2 handshake message cannot be empty")
	}

	if msgLen > maxSSLv2RecordLength {
		return nil, fmt.Errorf("SSLv2 handshake message too large: %d bytes", msgLen)
	}

	record := make([]byte, sslv2HeaderLen+msgLen)
	binary.BigEndian.PutUint16(record[:sslv2HeaderLen], sslv2RecordHighBit|uint16(msgLen))
	copy(record[sslv2HeaderLen:], handshakeMsg)

	return record, nil
}

// readSSLv2Response reads exactly one record from conn. A 2-byte SSLv2 record is
// read in full using its length header, so a successful probe returns as soon as
// SERVER-HELLO arrives instead of waiting for the read deadline (the server keeps
// the connection open while it waits for CLIENT-MASTER-KEY). If the server answers
// with a TLS alert record instead, that record is returned so it can be reported.
func readSSLv2Response(conn net.Conn) ([]byte, error) {
	header := make([]byte, sslv2HeaderLen)

	_, err := io.ReadFull(conn, header)
	if err != nil {
		return nil, fmt.Errorf("failed to read SSLv2 record header: %w", err)
	}

	if header[0]&0x80 == 0 {
		if header[0] == tlsAlertRecordType && header[1] == tlsVersionMajorByte {
			return readTLSAlertTail(conn, header), nil
		}

		return header, nil
	}

	recordLen := int(binary.BigEndian.Uint16(header) &^ sslv2RecordHighBit)
	record := make([]byte, sslv2HeaderLen+recordLen)
	copy(record, header)

	_, err = io.ReadFull(conn, record[sslv2HeaderLen:])
	if err != nil {
		return nil, fmt.Errorf("failed to read SSLv2 record body (%d bytes): %w", recordLen, err)
	}

	return record, nil
}

// readTLSAlertTail completes a TLS alert record whose first bytes are in prefix.
// It is best-effort: on a short read it returns what was received and leaves the
// diagnosis to parseSSLv2Record.
func readTLSAlertTail(conn net.Conn, prefix []byte) []byte {
	record := make([]byte, tlsRecordHeaderLen+tlsAlertPayloadLen)
	n := copy(record, prefix)

	read, _ := io.ReadFull(conn, record[n:tlsRecordHeaderLen])
	n += read

	if n < tlsRecordHeaderLen ||
		binary.BigEndian.Uint16(record[3:tlsRecordHeaderLen]) != tlsAlertPayloadLen {
		return record[:n]
	}

	read, _ = io.ReadFull(conn, record[tlsRecordHeaderLen:])

	return record[:tlsRecordHeaderLen+read]
}

func parseSSLv2Record(data []byte) ([]byte, error) {
	if len(data) < sslv2HeaderLen {
		return nil, fmt.Errorf("SSLv2 record too short: %d bytes", len(data))
	}

	if data[0] == tlsAlertRecordType && data[1] == tlsVersionMajorByte {
		return nil, parseTLSAlert(data)
	}

	if data[0]&0x80 == 0 {
		return nil, fmt.Errorf("invalid SSLv2 record header: high bit not set (0x%02x)", data[0])
	}

	recordLen := int(binary.BigEndian.Uint16(data[:sslv2HeaderLen]) &^ sslv2RecordHighBit)
	if recordLen == 0 {
		return nil, errors.New("invalid SSLv2 record length: 0")
	}

	if sslv2HeaderLen+recordLen > len(data) {
		return nil, fmt.Errorf("SSLv2 record truncated: expected %d bytes, got %d",
			recordLen, len(data)-sslv2HeaderLen)
	}

	return data[sslv2HeaderLen : sslv2HeaderLen+recordLen], nil
}

// parseTLSAlert describes a TLS alert record received in place of an SSLv2 reply.
func parseTLSAlert(data []byte) error {
	if len(data) >= tlsRecordHeaderLen+tlsAlertPayloadLen &&
		binary.BigEndian.Uint16(data[3:tlsRecordHeaderLen]) == tlsAlertPayloadLen {
		alertDescription := data[tlsRecordHeaderLen+1]

		return fmt.Errorf("TLS alert: %s (0x%02x)", tlsAlertName(alertDescription), alertDescription)
	}

	return errors.New("TLS alert received instead of SSLv2 ServerHello")
}

// parseSSLv2ServerResponse decodes the server's SSLv2 record payload into a handshake result.
func parseSSLv2ServerResponse(data []byte) (*SSLv2HandshakeResult, error) {
	payload, err := parseSSLv2Record(data)
	if err != nil {
		return nil, err
	}

	serverHello := &ftls.SSLv2ServerHelloMsg{}

	err = serverHello.Unmarshal(payload)
	if err != nil {
		return nil, fmt.Errorf("failed to unmarshal SSLv2 ServerHello: %w", err)
	}

	// The probe never offers a session ID, so a cache hit is a protocol violation.
	if serverHello.SessionIDHit != 0 {
		return nil, errors.New("unexpected SSLv2 session-id hit: no session ID was offered")
	}

	if len(serverHello.CipherSuites) == 0 {
		return nil, errors.New("SSLv2 ServerHello returned no cipher suites")
	}

	return &SSLv2HandshakeResult{
		ServerHello: serverHello,
		Protocol:    int(serverHello.Vers),
		Ciphers:     serverHello.CipherSuites,
	}, nil
}
