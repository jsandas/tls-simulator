# Testing Guide

This document describes how to run the unit and integration tests for the TLS Simulator module.

## Prerequisites

- Go 1.25 or later
- Docker and Docker Compose (required only for integration tests)
- Target containers defined in `integration_tests/docker-compose.yml`

## Test Structure

### Unit Tests

Unit tests reside within their respective packages:

- **Simulator Unit Tests** (`simulator/simulator_test.go`): Tests handshake orchestration (`PerformTLSHandshake`), ClientHello formatting, record construction, response parsing, message extraction, and network timeout handling.
- **Simulator SSLv2 Unit Tests** (`simulator/sslv2_test.go`): Tests SSLv2 record framing/parsing and `PerformSSLv2Handshake` against mock TCP servers and `httptest.NewTLSServer`.
- **FTLS Message Tests** (`ftls/handshake_messages_test.go`): Tests marshaling and unmarshaling of TLS handshake messages (`ClientHello`, `ServerHello`, `Finished`, `ServerKeyExchange`), including extension-heavy and malformed-message cases.
- **FTLS SSLv2 Message Tests** (`ftls/sslv2_test.go`): Tests marshaling of `SSLv2ClientHelloMsg` and unmarshaling of `SSLv2ServerHelloMsg`, including SSLv2 `ERROR` responses and malformed/truncated inputs.

### Integration Tests

The integration tests reside in the `integration_tests/` directory:

- **Setup & Teardown** (`setup_test.go`): Manages starting and stopping docker compose containers and waiting for service health
- **Nginx 1.30.0 Tests** (`nginx_1_30_0_test.go`): Tests TLS 1.3/1.2 negotiation, ciphers, curves, version constraints, and dedicated PQC group scenarios across Nginx 1.30.0 containers
  - Dedicated PQC tests cover `X25519MLKEM768` and `SecP384r1MLKEM1024` as the only offered key exchange group.
- **Nginx 1.2.9 Tests** (`nginx_1_2_9_test.go`): Tests legacy SSL 2.0, SSL 3.0, and TLS 1.0–1.2 configurations on Nginx 1.2.9 with OpenSSL 1.0.1f, verifying SSL 2.0 support via `PerformSSLv2Handshake` on `nginx_1.2.9_sslv2-tls12` (port 5443) and SSL 2.0 rejection on `nginx_1.2.9_tls10-tls12` (port 4443), alongside SSL 3.0 and TLS 1.0–1.2 via `PerformTLSHandshake`
- **Postfix STARTTLS Tests** (`postfix_test.go`): Tests SMTP STARTTLS negotiation on ports 25 and 587
- **MariaDB TLS Tests** (`mariadb_test.go`): Tests MySQL/MariaDB TLS connection on port 3306
- **Test Helpers** (`test_helpers.go` in root package `simulator`): Utility functions for test validation and string formatting

## Simulator Package Unit Tests (`simulator/simulator_test.go`)

### `TestPerformTLSHandshake`

Main entrypoint test for `PerformTLSHandshake`. Uses in-memory TCP mock servers to test network interaction and response processing.

- **`invalid server address format`**: Verifies error returned when target address string is malformed (missing port).
- **`connection refused`**: Validates error handling when connecting to a closed or unreachable TCP port.
- **`valid TLS 1.2 handshake`**: Tests TLS 1.2 handshake flow against an in-memory TCP mock server, verifying `Protocol` & `Cipher`.
- **`valid TLS 1.3 handshake`**: Tests TLS 1.3 handshake flow, verifying supported version extensions and `KeyShare` curve parsing (`X25519`).
- **`handshake with server key exchange`**: Verifies parsing when server responds with combined `ServerHello` + `ServerKeyExchange` records.
- **`server sends invalid response`**: Validates error handling when server returns non-TLS formatted data.
- **`server sends no data timeout`**: Verifies error handling when server accepts connection but times out without sending data.

### `TestBuildClientHello`

Tests construction of `ftls.ClientHelloMsg` with default and custom parameters.

- **`TLS 1.2 defaults`**: Ensures default TLS 1.2 ciphers and curves are populated when empty slices are passed.
- **`TLS 1.3 defaults`**: Ensures `SupportedVersions` array and TLS 1.3 default ciphers are populated for TLS 1.3.
- **`custom ciphers and curves`**: Confirms custom cipher suite slices and curve ID lists override defaults.
- **`PQC-only curves use ML-KEM key share`**: Ensures a PQC-only curve list selects the `X25519MLKEM768` key share and expected payload size.
- **`TestBuildKeyShares`**: Verifies key-share generation, duplicate-group deduplication, fallback behavior, and exact ML-KEM/hybrid component order and lengths for `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM768`, and `MLKEM1024`.
- **TLS alert tests**: Verifies IANA TLS alert names and warning-alert handling after a parsed `ServerHello`.
- **`ClientHello includes ML-DSA signature schemes`**: Verifies ML-DSA signature scheme codepoints are advertised in `SupportedSignatureAlgorithms`.

### `TestCreateTLSRecord`

Tests wrapping raw handshake payload bytes into a standard 5-byte TLS record header.

- **`valid message`**: Validates header byte assembly (`0x16 0x03 0x03` + 2-byte length) for valid handshake bytes.
- **`message too large`**: Verifies error returned when payload length exceeds 65,535 bytes.

### `TestParseServerResponse`

Tests parsing `ServerHello` and `ServerKeyExchange` byte buffers into a `TLSHandshakeResult`.

- **`nil ServerHello`**: Confirms error returned if `serverHelloBytes` is `nil`.
- **`unmarshal ServerHello failure`**: Confirms error returned if `serverHelloBytes` contains malformed data.
- **`valid ServerHello without key exchange`**: Verifies field mapping (`Protocol`, `Cipher`) for a standard `ServerHello` message.
- **`unmarshal ServerKeyExchange failure`**: Verifies error returned when `serverKeyExchangeBytes` length < 4 bytes.
- **`ServerKeyExchange GetKey error`**: Ensures `result.Error` is set when key/curve extraction from `ServerKeyExchange` fails.

### `TestGetHandshakeMessages`

Tests extracting `ServerHello` and `ServerKeyExchange` handshake payloads from TLS record streams.

- **`no handshake messages found`**: Verifies error returned when record contains non-handshake types (e.g. Alert records).
- **`valid ServerHello message extracted`**: Verifies extraction of a single `ServerHello` handshake message from a TLS record.
- **`truncated record data`**: Verifies error handling when header length exceeds available buffer length.

### `TestIsTimeoutError`

Tests helper function checking `net.Error.Timeout()`.

- **`net error with timeout true`**: Confirms `isTimeoutError` returns `true` for a mock `net.Error` with `Timeout() == true`.
- **`net error with timeout false`**: Confirms `isTimeoutError` returns `false` for a mock `net.Error` with `Timeout() == false`.
- **`standard non-net error`**: Confirms `isTimeoutError` returns `false` for standard Go `error` objects.

## Simulator SSLv2 Unit Tests (`simulator/sslv2_test.go`)

SSLv2 probing is tested through `PerformSSLv2Handshake` rather than `PerformTLSHandshake` because SSLv2 uses 2-byte high-bit-set record framing, 24-bit (`uint32`) cipher specs returned as a list in `SERVER-HELLO`, and has no curves or TLS extensions (while sharing the underlying `exchangeClientHello` transport with a framed SSLv2 record reader).

### `TestCreateSSLv2Record`

Tests wrapping raw SSLv2 handshake bytes in a 2-byte length header (`0x8000 | length`).

- **`valid payload`**: Validates the 2-byte header and payload bytes.
- **`empty payload`**: Confirms the expected error is returned for an empty handshake message.
- **`oversized payload`**: Confirms the expected error is returned when length exceeds `0x7fff` bytes.

### `TestParseSSLv2Record`

Tests validating and stripping 2-byte SSLv2 record headers.

- **`valid 2-byte record`**: Extracts the payload when the high bit is set and length matches.
- **`TLS alert record`**: Decodes a TLS alert record received in place of an SSLv2 response and reports the alert name (`protocol_version`).
- **`truncated TLS alert record`**: Reports a generic TLS alert error when the alert record payload is incomplete.
- **`non-SSLv2 header`**: Rejects records whose high bit is not set.
- **`empty and truncated`**: Rejects `nil`, single-byte, zero-length, and truncated records with specific error checks.

### `TestPerformSSLv2Handshake`

Main entrypoint test for `PerformSSLv2Handshake`.

- **`invalid server address format`**: Verifies the expected error when the target address is missing a port.
- **`connection refused`**: Validates the connection error when dialing a closed local port.
- **`server supports SSLv2`**: Uses a mock TCP server that verifies the exact `CLIENT-HELLO` record sent and holds the connection open after returning a captured SSLv2 `SERVER-HELLO` record. Asserts the framed read returns well before the 2-second read deadline, and verifies `Protocol == ftls.VersionSSL20`, non-nil `ServerHello`, `CertificateType == ftls.SSLv2CertTypeX509`, 16-byte `ConnectionID`, and the exact 7 advertised 24-bit cipher specs.
- **`server returns SSLv2 ERROR`**: Verifies an SSLv2 `ERROR` record surfaces as `*ftls.SSLv2Error` with the expected code (`ftls.SSLv2ErrorNoCipher`).
- **`server returns session-id hit`**: Verifies a `SessionIDHit != 0` response is rejected when no session ID was offered.
- **`server returns zero cipher specs`**: Uses a valid 16-byte `ConnectionID` and confirms an error is returned when `SERVER-HELLO` advertises no cipher specs.
- **`server returns TLS protocol_version alert`**: Verifies that a TLS `protocol_version` alert is surfaced with its alert name.
- **`server does not support SSLv2`**: Verifies protocol rejection (not a connection failure) against `httptest.NewTLSServer`.

## FTLS Package Unit Tests (`ftls/handshake_messages_test.go`)

### `TestFinishedMsg`

Tests `Finished` handshake message encoding/decoding for multiple verify-data sizes.

- **`Empty verify data`**: Marshals/unmarshals a zero-length verify payload.
- **`12-byte verify data (TLS 1.2)`**: Verifies classic TLS 1.2 `Finished` payload length.
- **`32-byte verify data (TLS 1.3)`**: Verifies larger TLS 1.3-style verify payload length.

### `TestServerHelloMsg` and `TestServerHelloMarshalUnmarshalWithExtensions`

Tests both basic and extension-rich `ServerHello` marshal/unmarshal paths.

- **Basic handshake cases**: Valid TLS 1.2 and TLS 1.3 messages plus malformed/truncated inputs.
- **Extension-rich round trip**: OCSP, session ticket, renegotiation info, extended master secret, ALPN, SCT, supported versions, key share, pre-shared key identity, supported points, ECH payload, and SNI acknowledgment.
- **`OriginalBytes` behavior**: Confirms unmarshaled message preserves original wire bytes.

### `TestServerHelloUnmarshalHelloRetryRequestKeyShare`

Tests HelloRetryRequest-compatible key_share parsing.

- **Selected group format**: Verifies the 2-byte key_share format is accepted and parsed into `SelectedGroup`.

### `TestClientHelloMarshalUnmarshalFull`

Covers a comprehensive `ClientHello` round trip with most supported extensions enabled.

- **Extensions covered**: SNI, status request, supported curves/points, session ticket, signature algorithms (+ cert), renegotiation info, extended master secret, ALPN, SCT, supported versions, cookie, key share, early data, PSK modes, pre-shared key identities/binders, QUIC transport parameters, and encrypted client hello payload.

### `TestClientHelloMarshalMsgECHInner`

Tests ECH-inner behavior of `ClientHello` marshaling.

- **ECH outer extension list**: Verifies `ECHOuterExtensions` is emitted.
- **Inner CH constraints**: Verifies direct extension placement and session-id behavior for ECH inner encoding.

### `TestClientHelloUnmarshalRejectsInvalid`

Tests strict validation on malformed `ClientHello` extension state.

- **Trailing-dot SNI rejection**: Confirms hostnames ending with `.` are rejected.
- **PSK ordering rule**: Confirms `pre_shared_key` must be the final extension.

### `TestServerKeyExchangeMsgGetKey` and `TestServerKeyExchangeMarshalAndUnmarshal`

Tests key extraction and wire-format processing for `ServerKeyExchange`.

- **ECDHE key parsing**: X25519, P-256, and P-384 recognition.
- **Finite-field DH parsing**: Known DH modulus sizes (e.g., 2048/3072) map to expected group labels.
- **Error paths**: Unknown curve, invalid key lengths, and short messages.
- **Marshal safeguards**: Verifies oversized key payloads are rejected.

## FTLS SSLv2 Unit Tests (`ftls/sslv2_test.go`)

### `TestSSLv2ClientHelloMarshal`

Tests encoding `SSLv2ClientHelloMsg` with `cryptobyte.Builder`.

- **`default cipher suites`**: Verifies exact wire bytes for `DefaultSSLv2CipherSuites` and a 16-byte challenge (defaulting `Vers` to `VersionSSL20`).
- **`custom cipher suites and session ID`**: Verifies exact wire bytes with custom 24-bit ciphers and a valid 16-byte `SessionID`.
- **`validation errors`**: Confirms specific errors for empty cipher list, cipher exceeding 24 bits, session ID not 0 or 16 bytes, challenge shorter than 16 bytes, and challenge longer than 32 bytes.

### `TestSSLv2ServerHelloUnmarshal`

Decodes a real captured OpenSSL SSLv2 `SERVER-HELLO` payload and asserts `Vers == VersionSSL20`, `SessionIDHit`, `CertificateType`, certificate length (`0x038f`), 16-byte `ConnectionID`, the exact 7 cipher specs, and presence of each cipher in `SSLv2CipherToName`.

### `TestSSLv2ServerHelloUnmarshalSessionIDHit`

Verifies that a `SessionIDHit != 0` message with empty certificate type, certificate, and cipher specs unmarshals cleanly.

### `TestSSLv2ServerHelloUnmarshalError`

Confirms SSLv2 `ERROR` messages (`TypeSSLv2Error`) return a typed `*SSLv2Error` with the expected code and formatted text for both known (for example, `no_cipher`) and unknown codes.

### `TestSSLv2ServerHelloUnmarshalMalformed`

Verifies specific errors without panicking on `empty`, `wrong msg type`, `truncated error`, `trailing error bytes`, `truncated header`, `wrong version`, `cipher spec not multiple of 3`, `truncated cert`, `truncated ciphers`, `truncated connID`, `trailing bytes`, `connID too short`, `connID too long`, and `unsupported certificate type`, alongside a valid baseline case.

## Running Tests

### Quick Start

```bash
# Run all tests (quality checks + integration tests)
make test

# Run only integration tests
make test-integration

# Run unit tests
make test-unit
```

### Individual Service Test Targets

```bash
# Test Nginx 1.30.0 containers
make test-nginx-1-30-0

# Test Nginx 1.2.9 containers
make test-nginx-1-2-9

# Test Postfix STARTTLS
make test-postfix

# Test MariaDB TLS
make test-mariadb
```

### Manual Docker Control

```bash
# Start integration containers
make docker-up

# Stop integration containers
make docker-down
```

### Direct Go Test Commands

```bash
# Run simulator unit tests with coverage (writes coverage.out)
go test -v -coverprofile=coverage.out ./simulator/...

# Run FTLS message unit tests only
go test -v ./ftls -run "Test(FinishedMsg|ServerHelloMsg|ServerHelloMarshalUnmarshalWithExtensions|ServerHelloUnmarshalHelloRetryRequestKeyShare|ClientHelloMarshalUnmarshalFull|ClientHelloMarshalMsgECHInner|ClientHelloUnmarshalRejectsInvalid|ServerKeyExchangeMsgGetKey|ServerKeyExchangeMarshalAndUnmarshal)$"

# Run FTLS unit tests with per-file coverage report
go test -v -coverprofile=coverage.out ./ftls && go tool cover -func=coverage.out | grep handshake_messages.go

# Run SSLv2 unit tests in ftls and simulator
go test -v ./ftls -run "TestSSLv2"
go test -v ./simulator -run "SSLv2"

# Run all unit tests (exclude integration_tests, which requires -tags integration)
go test -v $(go list ./... | grep -v "/integration_tests$")

# Run all integration tests
go test -v -tags integration ./integration_tests/...

# Run specific test file or scenario
go test -v -tags integration -run "^TestNginx1300_TLS13" ./integration_tests/...
```

## Test Configuration

Tests use containers defined in `integration_tests/docker-compose.yml`:

- **nginx_1.30.0_tls12-tls13**: `127.0.0.1:443` - TLS 1.2 + TLS 1.3
- **nginx_1.30.0_tls12**: `127.0.0.1:1443` - TLS 1.2 only
- **nginx_1.30.0_tls10-tls13**: `127.0.0.1:2443` - TLS 1.0 through TLS 1.3
- **nginx_1.30.0_pqc**: `127.0.0.1:6443` - TLS 1.3 PQC-focused groups (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, and `X25519`) with startup ML-DSA certificate generation
- **nginx_1.2.9_tls12**: `127.0.0.1:3443` - TLS 1.2 with OpenSSL 1.0.1f
- **nginx_1.2.9_tls10-tls12**: `127.0.0.1:4443` - TLS 1.0 through TLS 1.2
- **nginx_1.2.9_sslv2-tls12**: `127.0.0.1:5443` - SSLv2 through TLS 1.2
- **postfix-2.11.0_sslv2-tls12**: `127.0.0.1:25` & `127.0.0.1:587` - STARTTLS ports
- **mariadb-12.3**: `127.0.0.1:3306` - MariaDB TLS port

## Test Validation

Each test validates:

- **Protocol Version**: Correct protocol version negotiation (`SSL 2.0`, `SSL 3.0`, `TLS 1.0`, `1.1`, `1.2`, `1.3`)
- **Cipher Suite**: Proper cipher suite selection matching client capabilities (for SSL 2.0, `ftls.VersionSSL20` and a non-empty list of 24-bit cipher specs returned in `SERVER-HELLO`)
- **Curve ID**: Valid elliptic curve negotiation (for ECDHE)
- **ServerHello**: Valid server response parsing
