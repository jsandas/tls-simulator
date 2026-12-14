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
	deterministicMLKEMSeed = []byte{
		0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
		0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
		0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
		0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
		0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
		0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
		0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
		0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f,
	}
	// Reuse fixed simulator seeds across groups for deterministic output and
	// stable fingerprints in tests; these are not cryptographically random.
	deterministicMLKEM768Seed  = deterministicMLKEMSeed
	deterministicMLKEM1024Seed = deterministicMLKEMSeed
	deterministicP256Seed      = deterministicMLKEMSeed[:32]
	deterministicP384Seed      = deterministicMLKEMSeed[:48]
	// ecdh.P521 requires a 66-byte private key seed.
	deterministicP521Seed = append(append([]byte{}, deterministicMLKEMSeed...), make([]byte, 2)...)
)

var tlsAlertNames = map[uint8]string{
	0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac",
	21: "decryption_failed", 22: "record_overflow", 30: "decompression_failure",
	40: "handshake_failure", 41: "no_certificate", 42: "bad_certificate",
	43: "unsupported_certificate", 44: "certificate_revoked", 45: "certificate_expired",
	46: "certificate_unknown", 47: "illegal_parameter", 48: "unknown_ca",
	49: "access_denied", 50: "decode_error", 51: "decrypt_error",
	60: "export_restriction", 70: "protocol_version", 71: "insufficient_security",
	80: "internal_error", 86: "inappropriate_fallback", 90: "user_canceled",
	100: "no_renegotiation", 109: "missing_extension", 110: "unsupported_extension",
	111: "certificate_unobtainable", 112: "unrecognized_name",
	113: "bad_certificate_status_response", 114: "bad_certificate_hash_value",
	115: "unknown_psk_identity", 116: "certificate_required",
	120: "no_application_protocol", 121: "ech_required",
}

func deterministicX25519MLKEM768KeyShare() (ftls.KeyShare, error) {
	x25519PrivateKey, err := ecdh.X25519().NewPrivateKey(deterministicX25519PrivateKey)
	if err != nil {
		return ftls.KeyShare{}, fmt.Errorf("failed to create deterministic X25519 private key: %w", err)
	}

	mlkemDecapsulationKey, err := mlkem.NewDecapsulationKey768(deterministicMLKEM768Seed)
	if err != nil {
		return ftls.KeyShare{}, fmt.Errorf("failed to create deterministic ML-KEM-768 decapsulation key: %w", err)
	}

	keyShareData := append([]byte{}, mlkemDecapsulationKey.EncapsulationKey().Bytes()...)
	keyShareData = append(keyShareData, x25519PrivateKey.PublicKey().Bytes()...)

	return ftls.KeyShare{
		Group: ftls.X25519MLKEM768,
		Data:  keyShareData,
	}, nil
}

func deterministicECDHKeyShare(curve ftls.CurveID) (ftls.KeyShare, error) {
	var (
		ecdhCurve ecdh.Curve
		seed      []byte
	)

	switch curve {
	case ftls.X25519:
		ecdhCurve = ecdh.X25519()
		seed = deterministicX25519PrivateKey
	case ftls.CurveP256:
		ecdhCurve = ecdh.P256()
		seed = deterministicP256Seed
	case ftls.CurveP384:
		ecdhCurve = ecdh.P384()
		seed = deterministicP384Seed
	case ftls.CurveP521:
		ecdhCurve = ecdh.P521()
		seed = deterministicP521Seed
	default:
		return ftls.KeyShare{}, fmt.Errorf("unsupported key share curve: %v", curve)
	}

	privateKey, err := ecdhCurve.NewPrivateKey(seed)
	if err != nil {
		return ftls.KeyShare{}, fmt.Errorf("failed to create deterministic %v private key: %w", curve, err)
	}

	return ftls.KeyShare{Group: curve, Data: privateKey.PublicKey().Bytes()}, nil
}

func hybridKeyShare(group ftls.CurveID, curve ftls.CurveID, mlkemKey []byte) (ftls.KeyShare, error) {
	ecdhShare, err := deterministicECDHKeyShare(curve)
	if err != nil {
		return ftls.KeyShare{}, err
	}

	data := append([]byte{}, ecdhShare.Data...)
	data = append(data, mlkemKey...)
	return ftls.KeyShare{Group: group, Data: data}, nil
}

func deterministicMLKEM768KeyShare(group ftls.CurveID) (ftls.KeyShare, error) {
	decapsulationKey, err := mlkem.NewDecapsulationKey768(deterministicMLKEM768Seed)
	if err != nil {
		return ftls.KeyShare{}, fmt.Errorf("failed to create deterministic ML-KEM-768 decapsulation key: %w", err)
	}
	return ftls.KeyShare{Group: group, Data: decapsulationKey.EncapsulationKey().Bytes()}, nil
}

func deterministicMLKEM1024KeyShare(group ftls.CurveID) (ftls.KeyShare, error) {
	decapsulationKey, err := mlkem.NewDecapsulationKey1024(deterministicMLKEM1024Seed)
	if err != nil {
		return ftls.KeyShare{}, fmt.Errorf("failed to create deterministic ML-KEM-1024 decapsulation key: %w", err)
	}
	return ftls.KeyShare{Group: group, Data: decapsulationKey.EncapsulationKey().Bytes()}, nil
}

func buildKeyShares(curves []ftls.CurveID) ([]ftls.KeyShare, error) {
	var keyShares []ftls.KeyShare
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
		case ftls.X25519:
			keyShare, err = deterministicECDHKeyShare(ftls.X25519)
		case ftls.CurveP256:
			keyShare, err = deterministicECDHKeyShare(ftls.CurveP256)
		case ftls.CurveP384:
			keyShare, err = deterministicECDHKeyShare(ftls.CurveP384)
		case ftls.CurveP521:
			keyShare, err = deterministicECDHKeyShare(ftls.CurveP521)
		case ftls.X25519MLKEM768:
			keyShare, err = deterministicX25519MLKEM768KeyShare()
		case ftls.SecP256r1MLKEM768:
			mlkemShare, mlkemErr := deterministicMLKEM768KeyShare(curve)
			if mlkemErr != nil {
				err = mlkemErr
			} else {
				keyShare, err = hybridKeyShare(curve, ftls.CurveP256, mlkemShare.Data)
			}
		case ftls.SecP384r1MLKEM1024:
			mlkemShare, mlkemErr := deterministicMLKEM1024KeyShare(curve)
			if mlkemErr != nil {
				err = mlkemErr
			} else {
				keyShare, err = hybridKeyShare(curve, ftls.CurveP384, mlkemShare.Data)
			}
		case ftls.MLKEM1024:
			keyShare, err = deterministicMLKEM1024KeyShare(curve)
		case ftls.MLKEM768:
			keyShare, err = deterministicMLKEM768KeyShare(curve)
		default:
			continue
		}

		if err != nil {
			return nil, err
		}
		keyShares = append(keyShares, keyShare)
	}

	return keyShares, nil
}

func selectTLS13KeyShareCurves(curves []ftls.CurveID) []ftls.CurveID {
	var (
		selectedPQC ftls.CurveID
		hasX25519   bool
	)

	for _, curve := range curves {
		switch curve {
		case ftls.X25519:
			hasX25519 = true
		case ftls.X25519MLKEM768, ftls.SecP256r1MLKEM768, ftls.SecP384r1MLKEM1024, ftls.MLKEM768, ftls.MLKEM1024:
			if selectedPQC == 0 {
				selectedPQC = curve
			}
		}
	}

	switch {
	case selectedPQC != 0 && hasX25519:
		if selectedPQC == ftls.X25519 {
			return []ftls.CurveID{ftls.X25519}
		}
		return []ftls.CurveID{selectedPQC, ftls.X25519}
	case selectedPQC != 0:
		return []ftls.CurveID{selectedPQC}
	case hasX25519:
		return []ftls.CurveID{ftls.X25519}
	default:
		return nil
	}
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
		clientMsg.CipherSuites = ftls.DefaultCipherSuites
	}

	if len(curves) == 0 {
		switch protocolVer {
		case tls.VersionTLS13:
			clientMsg.SupportedCurves = ftls.DefaultCurvesTLS13
		default:
			clientMsg.SupportedCurves = ftls.DefaultCurves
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

func sendClientHello(addr string, clientHello []byte) ([]byte, error) {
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

	var resp []byte

	buffer := make([]byte, 4096)

	for {
		n, err := conn.Read(buffer)
		if n > 0 {
			resp = append(resp, buffer[:n]...)
		}

		if err != nil {
			if len(resp) > 0 && (isTimeoutError(err) || errors.Is(err, io.EOF)) {
				return resp, nil
			}
			if isTimeoutError(err) {
				return nil, fmt.Errorf("read timeout: %v", err)
			}

			return nil, fmt.Errorf("read error: %v", err)
		}
	}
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
	if name, ok := tlsAlertNames[description]; ok {
		return name
	}
	return "unknown"
}

func getHandshakeMessages(data []byte) (serverHello, serverKeyExchange []byte, err error) {
	i := 0
	for i+5 <= len(data) {
		// Parse TLS record header
		contentType := data[i]

		length := int(binary.BigEndian.Uint16(data[i+3 : i+5]))
		if i+5+length > len(data) {
			break // Malformed record
		}

		recordPayload := data[i+5 : i+5+length]

		if contentType == 0x15 { // Alert
			if len(recordPayload) == 2 {
				alertLevel := recordPayload[0]
				alertDescription := recordPayload[1]
				// Fatal alerts are always terminal. Warning alerts are also treated
				// as terminal until we have parsed a ServerHello or ServerKeyExchange.
				if alertLevel == 2 || (serverHello == nil && serverKeyExchange == nil) {
					return nil, nil, fmt.Errorf("TLS alert: %s (0x%02x)",
						tlsAlertName(alertDescription), alertDescription)
				}
				i += 5 + length
				continue
			}
			return nil, nil, fmt.Errorf("TLS alert with malformed payload length %d", len(recordPayload))
		}

		if contentType == 0x16 { // Handshake
			// Parse handshake messages within this record
			j := 0
			for j+4 <= len(recordPayload) {
				handshakeType := recordPayload[j]
				// Calculate handshake length using uint32 for safe arithmetic
				handshakeLenUint := uint32(recordPayload[j+1])<<16 | uint32(recordPayload[j+2])<<8 | uint32(recordPayload[j+3])

				// Check if the calculated length exceeds the maximum safe int value
				if handshakeLenUint > (1<<31 - 1) {
					break // Length too large, skip this message
				}

				handshakeLen := int(handshakeLenUint)
				if handshakeLen < 0 || j+4+handshakeLen > len(recordPayload) {
					break // Malformed handshake message
				}

				handshakeMessage := recordPayload[j : j+4+handshakeLen]

				switch handshakeType {
				case ftls.TypeServerHello:
					if serverHello == nil {
						serverHello = handshakeMessage
					}
				case ftls.TypeServerKeyExchange:
					if serverKeyExchange == nil {
						serverKeyExchange = handshakeMessage
					}
				}

				j += 4 + handshakeLen
			}
		}

		i += 5 + length
	}

	if serverHello == nil && serverKeyExchange == nil {
		return nil, nil, fmt.Errorf("no ServerHello or ServerKeyExchange found in response")
	}

	return serverHello, serverKeyExchange, nil
}
