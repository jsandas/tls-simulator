package simulator

import (
	"context"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/jsandas/starttls-go/starttls"

	"github.com/jsandas/tls-simulator/ftls"
)

// TLSHandshakeResult contains the parsed ServerHello and key exchange information.
type TLSHandshakeResult struct {
	ServerHello *ftls.ServerHelloMsg
	Protocol    int
	Cipher      uint16
	// KeyType     string
	// KeySize     int
	CurveID ftls.CurveID
	Error   error
}

var (
	deterministicX25519PrivateKey = []byte{
		0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
		0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
		0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
		0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
	}
	deterministicBaseSeed = []byte{
		0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
		0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
		0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
		0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
		0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
		0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
		0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
		0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f,
	}
	// This simulator intentionally reuses one deterministic base seed across
	// ML-KEM key sizes and ECDH curves to keep output reproducible in tests.
	// The derived names make that reuse explicit and avoid hidden coupling.
	// These values are test fixtures, not cryptographic randomness.
	deterministicP256Seed = deterministicBaseSeed[:32]
	deterministicP384Seed = deterministicBaseSeed[:48]
	// ecdh.P521 requires a 66-byte private key seed, so the 64-byte base seed
	// is extended by 2 zero bytes to reach the required length.
	deterministicP521Seed = append(append([]byte{}, deterministicBaseSeed...), make([]byte, 2)...)
)

func deterministicECDHKeyShare(ecdhGroup ftls.CurveID) (ftls.KeyShare, error) {
	var (
		curveImpl ecdh.Curve
		seed      []byte
	)

	switch ecdhGroup {
	case ftls.X25519:
		curveImpl = ecdh.X25519()
		seed = deterministicX25519PrivateKey
	case ftls.CurveP256:
		curveImpl = ecdh.P256()
		seed = deterministicP256Seed
	case ftls.CurveP384:
		curveImpl = ecdh.P384()
		seed = deterministicP384Seed
	case ftls.CurveP521:
		curveImpl = ecdh.P521()
		seed = deterministicP521Seed
	default:
		return ftls.KeyShare{}, fmt.Errorf("unsupported key share curve: %v", ecdhGroup)
	}

	privateKey, err := curveImpl.NewPrivateKey(seed)
	if err != nil {
		return ftls.KeyShare{}, fmt.Errorf("failed to create deterministic %v private key: %w", ecdhGroup, err)
	}

	return ftls.KeyShare{Group: ecdhGroup, Data: privateKey.PublicKey().Bytes()}, nil
}

type hybridKeyOrder uint8

const (
	hybridOrderECDHFirst hybridKeyOrder = iota
	hybridOrderMLKEMFirst
)

type mlkemEncapsulationKeyFunc func() ([]byte, error)

type hybridKeyShareSpec struct {
	ecdhGroup               ftls.CurveID
	mlkemEncapsulationKeyFn mlkemEncapsulationKeyFunc
	order                   hybridKeyOrder
}

var hybridKeyShareSpecs = map[ftls.CurveID]hybridKeyShareSpec{
	ftls.X25519MLKEM768: {
		ecdhGroup:               ftls.X25519,
		mlkemEncapsulationKeyFn: mlkem768EncapsulationKey,
		order:                   hybridOrderMLKEMFirst,
	},
	ftls.SecP256r1MLKEM768: {
		ecdhGroup:               ftls.CurveP256,
		mlkemEncapsulationKeyFn: mlkem768EncapsulationKey,
		order:                   hybridOrderECDHFirst,
	},
	ftls.SecP384r1MLKEM1024: {
		ecdhGroup:               ftls.CurveP384,
		mlkemEncapsulationKeyFn: mlkem1024EncapsulationKey,
		order:                   hybridOrderECDHFirst,
	},
}

func hybridKeyShare(group ftls.CurveID, ecdhGroup ftls.CurveID, mlkemEncapsulationKey []byte, order hybridKeyOrder) (ftls.KeyShare, error) {
	ecdhShare, err := deterministicECDHKeyShare(ecdhGroup)
	if err != nil {
		return ftls.KeyShare{}, err
	}

	var data []byte
	if order == hybridOrderMLKEMFirst {
		data = append([]byte{}, mlkemEncapsulationKey...)
		data = append(data, ecdhShare.Data...)
	} else {
		data = append([]byte{}, ecdhShare.Data...)
		data = append(data, mlkemEncapsulationKey...)
	}

	return ftls.KeyShare{Group: group, Data: data}, nil
}

func mlkem768EncapsulationKey() ([]byte, error) {
	decapsulationKey, err := mlkem.NewDecapsulationKey768(deterministicBaseSeed)
	if err != nil {
		return nil, fmt.Errorf("failed to create deterministic ML-KEM-768 decapsulation key: %w", err)
	}
	return decapsulationKey.EncapsulationKey().Bytes(), nil
}

func mlkem1024EncapsulationKey() ([]byte, error) {
	decapsulationKey, err := mlkem.NewDecapsulationKey1024(deterministicBaseSeed)
	if err != nil {
		return nil, fmt.Errorf("failed to create deterministic ML-KEM-1024 decapsulation key: %w", err)
	}
	return decapsulationKey.EncapsulationKey().Bytes(), nil
}

func deterministicMLKEM768KeyShare() (ftls.KeyShare, error) {
	encapsulationKey, err := mlkem768EncapsulationKey()
	if err != nil {
		return ftls.KeyShare{}, err
	}
	return ftls.KeyShare{Group: ftls.MLKEM768, Data: encapsulationKey}, nil
}

func deterministicMLKEM1024KeyShare() (ftls.KeyShare, error) {
	encapsulationKey, err := mlkem1024EncapsulationKey()
	if err != nil {
		return ftls.KeyShare{}, err
	}
	return ftls.KeyShare{Group: ftls.MLKEM1024, Data: encapsulationKey}, nil
}

func buildKeyShares(curves []ftls.CurveID) ([]ftls.KeyShare, error) {
	keyShares := make([]ftls.KeyShare, 0, len(curves))
	seenGroups := make(map[ftls.CurveID]struct{}, len(curves))

	for _, curve := range curves {
		if _, seen := seenGroups[curve]; seen {
			continue
		}
		seenGroups[curve] = struct{}{}

		var (
			keyShare ftls.KeyShare
			err      error
		)

		switch curve {
		case ftls.X25519, ftls.CurveP256, ftls.CurveP384, ftls.CurveP521:
			keyShare, err = deterministicECDHKeyShare(curve)
		case ftls.MLKEM1024:
			keyShare, err = deterministicMLKEM1024KeyShare()
		case ftls.MLKEM768:
			keyShare, err = deterministicMLKEM768KeyShare()
		default:
			spec, ok := hybridKeyShareSpecs[curve]
			if !ok {
				// Skip groups that do not use the TLS 1.3 key_share payload format,
				// such as finite-field ffdhe groups.
				continue
			}
			mlkemEncapsulationKey, mlkemErr := spec.mlkemEncapsulationKeyFn()
			if mlkemErr != nil {
				err = mlkemErr
			} else {
				keyShare, err = hybridKeyShare(curve, spec.ecdhGroup, mlkemEncapsulationKey, spec.order)
			}
		}

		if err != nil {
			return nil, err
		}
		keyShares = append(keyShares, keyShare)
	}

	return keyShares, nil
}

func isTLS13PQCShareCurve(curve ftls.CurveID) bool {
	switch curve {
	case ftls.X25519MLKEM768, ftls.SecP256r1MLKEM768, ftls.SecP384r1MLKEM1024, ftls.MLKEM768, ftls.MLKEM1024:
		return true
	default:
		return false
	}
}

func isTLS13ClassicalShareCurve(curve ftls.CurveID) bool {
	switch curve {
	case ftls.X25519, ftls.CurveP256, ftls.CurveP384, ftls.CurveP521:
		return true
	default:
		return false
	}
}

// selectTLS13KeyShareCurves picks at most one PQC/hybrid group and one
// classical ECDH group, preserving the caller's offered-group order.
func selectTLS13KeyShareCurves(curves []ftls.CurveID) []ftls.CurveID {
	selected := make([]ftls.CurveID, 0, 2)
	hasPQC := false
	hasClassical := false

	for _, curve := range curves {
		if !hasPQC && isTLS13PQCShareCurve(curve) {
			selected = append(selected, curve)
			hasPQC = true
			if hasClassical {
				break
			}
			continue
		}

		if !hasClassical && isTLS13ClassicalShareCurve(curve) {
			selected = append(selected, curve)
			hasClassical = true
			if hasPQC {
				break
			}
		}
	}

	return selected
}

// buildClientHello creates a ClientHelloMsg with the specified parameters.
func buildClientHello(protocolVer uint16, ciphers []uint16,
	curves []ftls.CurveID, sniHost string) (*ftls.ClientHelloMsg, error) {
	clientMsg := &ftls.ClientHelloMsg{
		Vers:               protocolVer,
		CipherSuites:       ciphers,
		CompressionMethods: []uint8{ftls.CompressionNone},
		ServerName:         sniHost,
		SessionId:          []byte{},
		// Intentionally fixed for deterministic simulator output and stable fingerprints
		// across test runs. This is not used as cryptographic randomness.
		Random: []byte{0x3a, 0x6e, 0x72, 0xcc, 0xf9, 0x3b, 0x29, 0xbb, 0xfb, 0x2d, 0xd0, 0xa3,
			0x2b, 0x76, 0x3a, 0x9d, 0x28, 0x89, 0x11, 0xae, 0xfe, 0x4f, 0xf, 0x37, 0x6d,
			0xce, 0xa0, 0x4a, 0xf, 0x8d, 0x6e, 0x15},
		SupportedPoints: []uint8{ftls.PointFormatUncompressed},
		SupportedCurves: curves,
		SupportedSignatureAlgorithms: []ftls.SignatureScheme{
			ftls.MLDSA44, ftls.MLDSA65, ftls.MLDSA87,
			ftls.PSSWithSHA512, ftls.PKCS1WithSHA512, ftls.ECDSAWithP521AndSHA512,
			ftls.PSSWithSHA384, ftls.PKCS1WithSHA384, ftls.ECDSAWithP384AndSHA384,
			ftls.PKCS1WithSHA256, ftls.PSSWithSHA256, ftls.ECDSAWithP256AndSHA256,
			ftls.PKCS1WithSHA1, ftls.ECDSAWithSHA1,
		},
		AlpnProtocols: []string{"h2", "http/1.1"},
	}

	if protocolVer == tls.VersionTLS13 {
		clientMsg.SupportedVersions = []uint16{tls.VersionTLS13}
		if len(ciphers) == 0 {
			clientMsg.CipherSuites = ftls.DefaultCipherSuitesTLS13
		}
	} else if len(ciphers) == 0 {
		clientMsg.CipherSuites = ftls.DefaultCipherSuitesForSimulator
	}

	if len(curves) == 0 {
		switch protocolVer {
		case tls.VersionTLS13:
			clientMsg.SupportedCurves = append([]ftls.CurveID(nil), ftls.DefaultCurvesTLS13...)
		default:
			clientMsg.SupportedCurves = append([]ftls.CurveID(nil), ftls.DefaultCurves...)
		}
	}

	keyShareCurves := clientMsg.SupportedCurves
	if protocolVer == tls.VersionTLS13 {
		keyShareCurves = selectTLS13KeyShareCurves(clientMsg.SupportedCurves)
	}

	keyShares, err := buildKeyShares(keyShareCurves)
	if err != nil {
		return nil, err
	}
	if protocolVer == tls.VersionTLS13 && len(clientMsg.SupportedCurves) > 0 && len(keyShares) == 0 {
		return nil, fmt.Errorf("no TLS 1.3 key shares could be built from supported curves")
	}

	clientMsg.KeyShares = keyShares

	return clientMsg, nil
}

// createTLSRecord wraps a handshake message in a TLS record.
func createTLSRecord(handshakeMsg []byte) ([]byte, error) {
	messageLen := len(handshakeMsg)
	if messageLen > 65535 {
		return nil, fmt.Errorf("handshake message too large: %d bytes", messageLen)
	}

	record := make([]byte, 5+messageLen)
	record[0] = 0x16                                            // Handshake record type
	record[1] = 0x03                                            // TLS version major
	record[2] = 0x03                                            // TLS version minor
	binary.BigEndian.PutUint16(record[3:5], uint16(messageLen)) // Record length
	copy(record[5:], handshakeMsg)                              // Handshake data

	return record, nil
}

// parseServerResponse processes the server's response and creates a TLSHandshakeResult.
func parseServerResponse(serverHelloBytes, serverKeyExchangeBytes []byte) (*TLSHandshakeResult, error) {
	result := &TLSHandshakeResult{}

	if serverHelloBytes == nil {
		return nil, fmt.Errorf("no ServerHello message received")
	}

	serverHello := &ftls.ServerHelloMsg{}
	if !serverHello.Unmarshal(serverHelloBytes) {
		return nil, fmt.Errorf("failed to unmarshal ServerHello")
	}

	result.ServerHello = serverHello
	if serverHello.SupportedVersion != 0 {
		result.Protocol = int(serverHello.SupportedVersion)
	} else {
		result.Protocol = int(serverHello.Vers)
	}

	result.Cipher = serverHello.CipherSuite

	if serverHello.ServerShare.Group != 0 {
		result.CurveID = serverHello.ServerShare.Group
	}

	if serverKeyExchangeBytes != nil {
		serverKeyExchange := &ftls.ServerKeyExchangeMsg{}
		if !serverKeyExchange.Unmarshal(serverKeyExchangeBytes) {
			return nil, fmt.Errorf("failed to unmarshal ServerKeyExchange")
		}

		err := serverKeyExchange.GetKey()
		if err != nil {
			result.Error = fmt.Errorf("failed to parse ServerKeyExchange: %v", err)
		} else {
			result.ServerHello.ServerShare.Group = serverKeyExchange.CurveID
			result.CurveID = serverKeyExchange.CurveID
		}
	}

	return result, nil
}

// PerformTLSHandshake performs a TLS handshake with the specified parameters.
func PerformTLSHandshake(protocolVer uint16, ciphers []uint16,
	curves []ftls.CurveID, serverAddr string) (*TLSHandshakeResult, error) {
	sniHost, _, err := net.SplitHostPort(serverAddr)
	if err != nil {
		return nil, fmt.Errorf("invalid server address: %v", err)
	}

	clientMsg, err := buildClientHello(protocolVer, ciphers, curves, sniHost)
	if err != nil {
		return nil, fmt.Errorf("failed to build ClientHello: %v", err)
	}

	clientHello, err := clientMsg.MarshalMsg(false)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal ClientHello: %v", err)
	}

	tlsRecord, err := createTLSRecord(clientHello)
	if err != nil {
		return nil, fmt.Errorf("failed to create TLS record: %v", err)
	}

	resp, err := sendClientHello(serverAddr, tlsRecord)
	if err != nil {
		return nil, fmt.Errorf("handshake failed: %v", err)
	}

	serverHello, serverKeyExchange, err := getHandshakeMessages(resp)
	if err != nil {
		return nil, fmt.Errorf("failed to get handshake messages: %v", err)
	}

	return parseServerResponse(serverHello, serverKeyExchange)
}

// responseReader reads a server's reply from conn after the ClientHello is written.
type responseReader func(conn net.Conn) ([]byte, error)

const (
	tlsChangeCipherSpecRecordType = 0x14
	tlsHandshakeRecordType        = 0x16
	tlsApplicationDataRecordType  = 0x17
	// maxTLSRecordPayload is the maximum RFC 5246/8446 ciphertext record length (16 KiB + 2 KiB).
	maxTLSRecordPayload = 16384 + 2048
	// maxTLSHandshakeBytes bounds response buffering against hostile peers.
	maxTLSHandshakeBytes = 512 * 1024
	// maxTLSRecords bounds the number of TLS records read during a single probe.
	maxTLSRecords = 128
)

// sendClientHello writes clientHello to addr and reads the server's initial TLS
// response, stopping as soon as the handshake flight or a terminal alert arrives.
func sendClientHello(addr string, clientHello []byte) ([]byte, error) {
	return exchangeClientHello(addr, clientHello, readTLSResponse)
}

// exchangeClientHello dials addr, performs STARTTLS when required for the port,
// writes clientHello, and returns the response produced by read.
func exchangeClientHello(addr string, clientHello []byte, read responseReader) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	dialer := &net.Dialer{}

	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("connection failed: %v", err)
	}
	defer conn.Close()

	// Get the port for STARTTLS check
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("invalid address format: %v", err)
	}

	// Attempt STARTTLS if needed for this port
	err = starttls.StartTLS(ctx, conn, port)
	if err != nil {
		return nil, fmt.Errorf("STARTTLS negotiation failed: %v", err)
	}

	// Set write deadline and send ClientHello
	err = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if err != nil {
		return nil, fmt.Errorf("failed to set write deadline: %v", err)
	}

	_, err = conn.Write(clientHello)
	if err != nil {
		return nil, fmt.Errorf("failed to write ClientHello: %v", err)
	}

	// Set read deadline and read response
	err = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if err != nil {
		return nil, fmt.Errorf("failed to set read deadline: %v", err)
	}

	return read(conn)
}

type tlsStreamState struct {
	handshakeBuf      []byte
	serverHello       []byte
	serverKeyExchange []byte
	done              bool
	alertErr          error
}

func (s *tlsStreamState) processRecord(contentType uint8, payload []byte) {
	switch contentType {
	case tlsAlertRecordType:
		if len(payload) != tlsAlertPayloadLen {
			s.alertErr = fmt.Errorf("TLS alert with malformed payload length %d", len(payload))
			s.done = true
			return
		}

		alertLevel := payload[0]
		alertDescription := payload[1]
		// Fatal alerts are always terminal. Warning alerts are also treated
		// as terminal until we have parsed a ServerHello or ServerKeyExchange.
		if alertLevel == 2 || (s.serverHello == nil && s.serverKeyExchange == nil) {
			s.alertErr = fmt.Errorf("TLS alert: %s (0x%02x)",
				tlsAlertName(alertDescription), alertDescription)
			s.done = true
		}

	case tlsHandshakeRecordType:
		s.handshakeBuf = append(s.handshakeBuf, payload...)
		s.drainHandshakeMessages()

	case tlsChangeCipherSpecRecordType, tlsApplicationDataRecordType:
		if s.serverHello != nil {
			s.done = true
		}
	}
}

func (s *tlsStreamState) drainHandshakeMessages() {
	for len(s.handshakeBuf) >= 4 {
		handshakeType := s.handshakeBuf[0]
		handshakeLenUint := uint32(s.handshakeBuf[1])<<16 |
			uint32(s.handshakeBuf[2])<<8 |
			uint32(s.handshakeBuf[3])
		if handshakeLenUint > maxTLSHandshakeBytes {
			s.done = true
			return
		}

		handshakeLen := int(handshakeLenUint)
		if 4+handshakeLen > len(s.handshakeBuf) {
			return
		}

		msg := make([]byte, 4+handshakeLen)
		copy(msg, s.handshakeBuf[:4+handshakeLen])
		s.handshakeBuf = s.handshakeBuf[4+handshakeLen:]

		switch handshakeType {
		case ftls.TypeServerHello:
			if s.serverHello == nil {
				s.serverHello = msg
				sh := &ftls.ServerHelloMsg{}
				if sh.Unmarshal(msg) && sh.SupportedVersion == ftls.VersionTLS13 {
					s.done = true
				}
			}
		case ftls.TypeServerKeyExchange:
			if s.serverKeyExchange == nil {
				s.serverKeyExchange = msg
			}
		case ftls.TypeServerHelloDone:
			s.done = true
		}
	}
}

// readTLSResponse reads TLS records from conn and stops as soon as the server's
// initial flight completes (ServerHelloDone, TLS 1.3 ServerHello/HRR, terminal
// alert, or CCS/ApplicationData after ServerHello) instead of waiting for the
// read deadline to expire.
func readTLSResponse(conn net.Conn) ([]byte, error) {
	var (
		resp  []byte
		state tlsStreamState
	)

	header := make([]byte, tlsRecordHeaderLen)

	for range maxTLSRecords {
		if state.done || len(resp) >= maxTLSHandshakeBytes {
			break
		}

		n, err := readExactOrPartial(conn, header)
		if n > 0 {
			resp = append(resp, header[:n]...)
		}
		if err != nil {
			return handleTLSReadError(resp, err)
		}

		if !isValidTLSRecordHeader(header) {
			return resp, nil
		}

		contentType := header[0]
		recordLen := int(binary.BigEndian.Uint16(header[3:tlsRecordHeaderLen]))

		var payload []byte
		if recordLen > 0 {
			payload = make([]byte, recordLen)
			n, err = readExactOrPartial(conn, payload)
			if n > 0 {
				resp = append(resp, payload[:n]...)
			}
			if err != nil {
				return handleTLSReadError(resp, err)
			}
		}

		state.processRecord(contentType, payload)
	}

	return resp, nil
}

func readExactOrPartial(conn net.Conn, buf []byte) (int, error) {
	total := 0
	for total < len(buf) {
		n, err := conn.Read(buf[total:])
		if n > 0 {
			total += n
		}
		if total == len(buf) {
			return total, nil
		}
		if err != nil {
			return total, err
		}
	}

	return total, nil
}

func handleTLSReadError(resp []byte, err error) ([]byte, error) {
	// A peer may close immediately after sending ServerHello records; keep
	// successfully read bytes for timeout/EOF so parsing can proceed.
	if len(resp) > 0 && (isTimeoutError(err) || errors.Is(err, io.EOF)) {
		return resp, nil
	}
	if isTimeoutError(err) {
		return nil, fmt.Errorf("read timeout: %v", err)
	}

	return nil, fmt.Errorf("read error: %v", err)
}

func isValidTLSRecordHeader(header []byte) bool {
	if len(header) != tlsRecordHeaderLen {
		return false
	}

	switch header[0] {
	case tlsChangeCipherSpecRecordType, tlsAlertRecordType, tlsHandshakeRecordType, tlsApplicationDataRecordType:
	default:
		return false
	}

	if header[1] != tlsVersionMajorByte || header[2] > 0x04 {
		return false
	}

	recordLen := int(binary.BigEndian.Uint16(header[3:tlsRecordHeaderLen]))
	return recordLen <= maxTLSRecordPayload
}

// isTimeoutError returns true if the error is a timeout.
func isTimeoutError(err error) bool {
	if err, ok := err.(net.Error); ok {
		return err.Timeout()
	}
	return false
}

// tlsAlertName returns the string representation of a TLS alert description code.
// https://www.iana.org/assignments/tls-parameters#tls-parameters-6
func tlsAlertName(description uint8) string {
	if name, ok := ftls.TLSAlertToName[description]; ok {
		return name
	}
	return "unknown"
}

func getHandshakeMessages(data []byte) (serverHello, serverKeyExchange []byte, err error) {
	var state tlsStreamState

	i := 0
	for i+tlsRecordHeaderLen <= len(data) {
		contentType := data[i]
		length := int(binary.BigEndian.Uint16(data[i+3 : i+tlsRecordHeaderLen]))
		if i+tlsRecordHeaderLen+length > len(data) {
			break // Malformed record
		}

		recordPayload := data[i+tlsRecordHeaderLen : i+tlsRecordHeaderLen+length]
		state.processRecord(contentType, recordPayload)
		if state.alertErr != nil {
			return nil, nil, state.alertErr
		}

		i += tlsRecordHeaderLen + length
	}

	if state.serverHello == nil && state.serverKeyExchange == nil {
		return nil, nil, fmt.Errorf("no ServerHello or ServerKeyExchange found in response")
	}

	return state.serverHello, state.serverKeyExchange, nil
}
