# TLS Simulator

[![Integration Tests](https://github.com/jsandas/tls-simulator/actions/workflows/integration.yml/badge.svg)](https://github.com/jsandas/tls-simulator/actions/workflows/integration.yml)
[![Code Tests](https://github.com/jsandas/tls-simulator/actions/workflows/code.yml/badge.svg)](https://github.com/jsandas/tls-simulator/actions/workflows/code.yml)
[![Quality Checks](https://github.com/jsandas/tls-simulator/actions/workflows/quality.yml/badge.svg)](https://github.com/jsandas/tls-simulator/actions/workflows/quality.yml)
[![codecov](https://codecov.io/gh/jsandas/tls-simulator/graph/badge.svg?token=9O0Y21LVFR)](https://codecov.io/gh/jsandas/tls-simulator)
[![GoDoc](https://godoc.org/github.com/jsandas/tls-simulator?status.svg)](https://godoc.org/github.com/jsandas/tls-simulator)

A Go module for performing TLS handshakes and analyzing cryptographic parameters used in TLS connections.

## Features

- **TLS Handshake Simulation**: Perform TLS handshakes with custom parameters
- **Protocol Version Detection**: Identify negotiated TLS protocol version
- **Cipher Suite Analysis**: Determine the selected cipher suite from the handshake
- **Key Exchange Analysis**: Identify elliptic curves used for ECDHE and DH key exchange parameters
- **Comprehensive Support**: TLS 1.0, 1.1, 1.2, and 1.3 support with various cipher suites

## Installation

```bash
go get github.com/jsandas/tls-simulator
```

## Usage

### Basic Usage

```go
package main

import (
    "crypto/tls"
    "fmt"
    "log"

    "github.com/jsandas/tls-simulator"
    "github.com/jsandas/tls-simulator/ftls"
)

func main() {
    // Define cipher suites to offer
    ciphers := []uint16{
        ftls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        ftls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        ftls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    }

    // Define elliptic curves to support
    curves := []ftls.CurveID{
        ftls.X25519,
        ftls.CurveP256,
        ftls.CurveP384,
        ftls.CurveP521,
    }

    // Perform TLS handshake
    result, err := simulator.PerformTLSHandshake(
        tls.VersionTLS12,   // Protocol version
        ciphers,           // Cipher suites
        curves,            // Elliptic curves
        "127.0.0.1:443",   // Server address
    )
    if err != nil {
        log.Fatalf("TLS handshake failed: %v", err)
    }

    // Analyze results
    fmt.Printf("ServerHello: %+v\n", result.ServerHello)
    if result.Protocol != 0 {
        fmt.Printf("Protocol Version: %d\n", result.Protocol)
    }
    if result.Cipher != 0 {
        fmt.Printf("Cipher Suite: 0x%04x\n", result.Cipher)
    }
    if result.CurveID != 0 {
        fmt.Printf("Curve ID: 0x%04x\n", result.CurveID)
    }
    if result.Error != nil {
        fmt.Printf("Error: %v\n", result.Error)
    }
    
    // For detailed key exchange analysis, access ServerHello.ServerShare
    if result.ServerHello != nil && result.ServerHello.ServerShare.Group != 0 {
        fmt.Printf("Key Exchange Group: 0x%04x\n", result.ServerHello.ServerShare.Group)
    }
}
```

### Analysis Capabilities

The module can identify and analyze:

#### Protocol Information
- **TLS Version**: The negotiated protocol version (TLS 1.0, 1.1, 1.2, or 1.3)
- **Cipher Suite**: The selected cipher suite from the offered list

#### Key Exchange Analysis
- **ECDHE Curves**: Identifies the elliptic curve used for ECDHE key exchange
  - **x25519**: Curve25519 for high-performance implementations
  - **secp256r1**: NIST P-256 curve
  - **secp384r1**: NIST P-384 curve
  - **secp521r1**: NIST P-521 curve

- **Post-Quantum and Hybrid Curves**: Identifies ML-KEM and hybrid key exchange groups
  - **X25519MLKEM768**: X25519 with ML-KEM-768
  - **SecP256r1MLKEM768**: P-256/secp256r1 with ML-KEM-768
  - **SecP384r1MLKEM1024**: P-384/secp384r1 with ML-KEM-1024
  - **MLKEM768**: ML-KEM-768
  - **MLKEM1024**: ML-KEM-1024

For TLS 1.3 ClientHello generation, the simulator advertises all configured
`SupportedCurves`, but limits key shares to at most:
- one PQC/hybrid group (first offered among `X25519MLKEM768`,
  `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM768`, `MLKEM1024`)
- one classical ECDH group (first offered among `X25519`, `secp256r1`,
  `secp384r1`, `secp521r1`)

When both are present, their key-share order follows the caller's offered-group
order.

If no TLS 1.3 key share can be built from the offered groups, handshake
construction fails with an explicit error.

- **DH (Finite Field Diffie-Hellman)**: Identifies DH key exchange parameters
  - **ffdhe1024**: 1024-bit keys (legacy, not in RFC 7919)
  - **ffdhe2048**: 2048-bit keys (RFC 7919)
  - **ffdhe3072**: 3072-bit keys (RFC 7919)
  - **ffdhe4096**: 4096-bit keys (RFC 7919)
  - **ffdhe6144**: 6144-bit keys (RFC 7919)
  - **ffdhe8192**: 8192-bit keys (RFC 7919)

### Release note: breaking change in curve display names

The curve display names now match their IANA TLS named-group names. Code using
`CurveIDToName` or depending on the previous display strings must update:

| Curve ID | Previous name | IANA name |
| --- | --- | --- |
| `CurveP256` | `P-256` | `secp256r1` |
| `CurveP384` | `P-384` | `secp384r1` |
| `CurveP521` | `P-521` | `secp521r1` |
| `X25519` | `X25519` | `x25519` |
| `DH1024` | `DH-1024` | `ffdhe1024` |
| `DH2048` | `DH-2048` | `ffdhe2048` |
| `DH3072` | `DH-3072` | `ffdhe3072` |
| `DH4096` | `DH-4096` | `ffdhe4096` |
| `DH6144` | `DH-6144` | `ffdhe6144` |
| `DH8192` | `DH-8192` | `ffdhe8192` |

This is a breaking change for consumers that compare or serialize
`CurveIDToName` values. The numeric `CurveID` constants are unchanged.
Helpers that surface `CurveIDToName` values (for example
`integration_tests.GetCurveName`) now return these IANA names.

## API Reference

### `PerformTLSHandshake`

```go
func PerformTLSHandshake(
    protocolVer uint16,           // TLS protocol version
    ciphers []uint16,             // Cipher suites to offer
    curves []ftls.CurveID,        // Elliptic curves to support
    serverAddr string,            // Server address (host:port)
) (*TLSHandshakeResult, error)
```

### `TLSHandshakeResult`

```go
type TLSHandshakeResult struct {
    ServerHello *ftls.ServerHelloMsg  // Parsed ServerHello message
    Protocol    int                   // Negotiated protocol version
    Cipher      uint16                // Negotiated cipher suite
    CurveID     ftls.CurveID          // Curve ID for ECDHE key exchange
    Error       error                 // Any parsing errors
}
```

### Alert handling behavior

Before any `ServerHello`/`ServerKeyExchange` is parsed, both fatal and warning
TLS alerts (including `close_notify`) are treated as terminal handshake errors.

## Examples

Run the example:

```bash
go run examples/example.go
```

## Building

```bash
go build ./...
```

## Testing

### Local Testing
```bash
# Run all integration tests (requires Docker)
make test-integration

# Run specific target service tests
make test-nginx-1-30-0
make test-nginx-1-2-9
make test-postfix
make test-mariadb
```

### CI/CD
This project uses GitHub Actions for continuous integration:
- **Integration Tests**: Run on every PR and push to main branch
- **Security Scanning**: Automated security checks with gosec

See [`.github/README.md`](.github/README.md) for detailed workflow documentation.

## Dependencies

- `golang.org/x/crypto`: For cryptographic operations
- `github.com/jsandas/starttls-go`: For STARTTLS negotiation

## License

This project is licensed under the MIT License.
