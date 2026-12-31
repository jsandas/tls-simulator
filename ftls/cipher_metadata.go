package ftls

import (
	"slices"
	"strings"
)

// CipherAuth identifies the authentication and key-exchange family required by
// a TLS cipher suite.
type CipherAuth string

const (
	// CipherAuthNone marks non-negotiable entries such as SCSV values and NULL_NULL.
	CipherAuthNone CipherAuth = "NONE"
	// CipherAuthTLS13 marks TLS 1.3 cipher suites, whose authentication is decoupled from the suite.
	CipherAuthTLS13 CipherAuth = "TLS13"
	// CipherAuthRSA marks suites requiring an RSA server certificate.
	CipherAuthRSA CipherAuth = "RSA"
	// CipherAuthECDSA marks suites requiring an ECDSA server certificate.
	CipherAuthECDSA CipherAuth = "ECDSA"
	// CipherAuthDSS marks suites requiring a DSA server certificate.
	CipherAuthDSS CipherAuth = "DSS"
	// CipherAuthPSK marks pure pre-shared-key suites without a server certificate.
	CipherAuthPSK CipherAuth = "PSK"
	// CipherAuthRSAPSK marks suites requiring both an RSA server certificate and a PSK.
	CipherAuthRSAPSK CipherAuth = "RSA_PSK"
	// CipherAuthSRP marks Secure Remote Password suites.
	CipherAuthSRP CipherAuth = "SRP"
	// CipherAuthKRB5 marks Kerberos suites.
	CipherAuthKRB5 CipherAuth = "KRB5"
	// CipherAuthAnon marks anonymous Diffie-Hellman suites without server authentication.
	CipherAuthAnon CipherAuth = "ANON"
	// CipherAuthGOST marks TLS 1.0–1.2 GOST cipher suites.
	CipherAuthGOST CipherAuth = "GOST"
	// CipherAuthECCPWD marks RFC 8492 Dragonfly PAKE cipher suites.
	CipherAuthECCPWD CipherAuth = "ECCPWD"
)

// CipherSuiteInfo holds static, RFC-derived metadata for a TLS cipher suite.
type CipherSuiteInfo struct {
	ID         uint16
	Name       string
	MinVersion uint16
	MaxVersion uint16
	Auth       CipherAuth
	Negotiable bool
	Export     bool
	NullCipher bool
	AEAD       bool
}

// SupportsProtocol reports whether the cipher suite is negotiable under version.
func (c CipherSuiteInfo) SupportsProtocol(version uint16) bool {
	return c.Negotiable && version >= c.MinVersion && version <= c.MaxVersion
}

// CipherFilter specifies criteria for selecting cipher suites.
type CipherFilter struct {
	// Protocol limits negotiable suites to those supported by this TLS/SSL version when non-zero.
	Protocol uint16
	// Auth limits results to suites matching one of these families when non-empty.
	Auth []CipherAuth
	// ExcludeAuth removes suites matching any of these families.
	ExcludeAuth []CipherAuth
	// AEADOnly limits results to AEAD suites when true.
	AEADOnly bool
	// ExcludeExport removes EXPORT and EXPORT1024 suites when true.
	ExcludeExport bool
	// ExcludeNull removes NULL-encryption and integrity-only suites when true.
	ExcludeNull bool
	// IncludeNonNegotiable keeps non-negotiable entries (SCSV, NULL_NULL) when true,
	// bypassing the Protocol version check for those entries while still applying
	// other filter criteria.
	IncludeNonNegotiable bool
}

var (
	cipherMetadata   map[uint16]CipherSuiteInfo
	orderedCipherIDs []uint16
)

func init() {
	cipherMetadata = make(map[uint16]CipherSuiteInfo, len(CipherToName))
	orderedCipherIDs = make([]uint16, 0, len(CipherToName))

	for id, name := range CipherToName {
		cipherMetadata[id] = classifyCipher(id, name)
		orderedCipherIDs = append(orderedCipherIDs, id)
	}

	slices.Sort(orderedCipherIDs)
}

func classifyCipher(id uint16, name string) CipherSuiteInfo {
	if info, ok := classifySpecialCipher(id, name); ok {
		return info
	}

	trimmed := strings.TrimPrefix(name, "TLS_")
	kxAuth, cipherMac, ok := strings.Cut(trimmed, "_WITH_")
	if !ok {
		return CipherSuiteInfo{ID: id, Name: name}
	}

	export := strings.Contains(kxAuth, "_EXPORT")
	baseKX := strings.ReplaceAll(kxAuth, "_EXPORT1024", "")
	baseKX = strings.ReplaceAll(baseKX, "_EXPORT", "")

	auth := classifyAuth(baseKX)
	nullCipher := strings.HasPrefix(cipherMac, "NULL_")
	aead := isAEAD(cipherMac)
	if auth == "" {
		return CipherSuiteInfo{
			ID:         id,
			Name:       name,
			Export:     export,
			NullCipher: nullCipher,
			AEAD:       aead,
		}
	}

	maxVersion := uint16(VersionTLS12)
	if export {
		maxVersion = VersionTLS10
	}

	return CipherSuiteInfo{
		ID:         id,
		Name:       name,
		MinVersion: minVersionForSuite(baseKX, cipherMac, aead),
		MaxVersion: maxVersion,
		Auth:       auth,
		Negotiable: true,
		Export:     export,
		NullCipher: nullCipher,
		AEAD:       aead,
	}
}

func classifySpecialCipher(id uint16, name string) (CipherSuiteInfo, bool) {
	switch id {
	case TLS_NULL_WITH_NULL_NULL:
		return CipherSuiteInfo{ID: id, Name: name, Auth: CipherAuthNone, NullCipher: true}, true
	case TLS_EMPTY_RENEGOTIATION_INFO_SCSV, TLS_FALLBACK_SCSV:
		return CipherSuiteInfo{ID: id, Name: name, Auth: CipherAuthNone}, true

	// TLS 1.3-only AEAD suites (RFC 8446/9846, RFC 8998, RFC 9367, NIST SP 800-232, drafts).
	case TLS_AES_128_GCM_SHA256,
		TLS_AES_256_GCM_SHA384,
		TLS_CHACHA20_POLY1305_SHA256,
		TLS_AES_128_CCM_SHA256,
		TLS_AES_128_CCM_8_SHA256,
		TLS_AEGIS_256_SHA512,
		TLS_AEGIS_128L_SHA256,
		TLS_ASCONAEAD128_ASCONHASH256,
		TLS_ASCONAEAD128_SHA256,
		TLS_AES_128_GCM_ASCONHASH256,
		TLS_AES_128_CCM_ASCONHASH256,
		TLS_BELT_CHE256_BELT_HASH,
		TLS_BASH_PRG_AE2561_BASH256,
		TLS_SM4_GCM_SM3,
		TLS_SM4_CCM_SM3,
		TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_L,
		TLS_GOSTR341112_256_WITH_MAGMA_MGM_L,
		TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_S,
		TLS_GOSTR341112_256_WITH_MAGMA_MGM_S:
		return CipherSuiteInfo{
			ID:         id,
			Name:       name,
			MinVersion: VersionTLS13,
			MaxVersion: VersionTLS13,
			Auth:       CipherAuthTLS13,
			Negotiable: true,
			AEAD:       true,
		}, true

	// RFC 9150 integrity-only TLS 1.3 suites.
	case TLS_SHA256_SHA256, TLS_SHA384_SHA384:
		return CipherSuiteInfo{
			ID:         id,
			Name:       name,
			MinVersion: VersionTLS13,
			MaxVersion: VersionTLS13,
			Auth:       CipherAuthTLS13,
			Negotiable: true,
			NullCipher: true,
		}, true

	// RFC 8492 Dragonfly PAKE suites (usable in both TLS 1.2 and TLS 1.3).
	case TLS_ECCPWD_WITH_AES_128_GCM_SHA256,
		TLS_ECCPWD_WITH_AES_256_GCM_SHA384,
		TLS_ECCPWD_WITH_AES_128_CCM_SHA256,
		TLS_ECCPWD_WITH_AES_256_CCM_SHA384:
		return CipherSuiteInfo{
			ID:         id,
			Name:       name,
			MinVersion: VersionTLS12,
			MaxVersion: VersionTLS13,
			Auth:       CipherAuthECCPWD,
			Negotiable: true,
			AEAD:       true,
		}, true

	// Legacy and RFC 9189 GOST suites for TLS <= 1.2.
	case TLS_GOSTR341001_WITH_28147_CNT_IMIT:
		return CipherSuiteInfo{
			ID:         id,
			Name:       name,
			MinVersion: VersionTLS10,
			MaxVersion: VersionTLS12,
			Auth:       CipherAuthGOST,
			Negotiable: true,
		}, true
	case TLS_GOSTR341112_256_WITH_KUZNYECHIK_CTR_OMAC,
		TLS_GOSTR341112_256_WITH_MAGMA_CTR_OMAC,
		TLS_GOSTR341112_256_WITH_28147_CNT_IMIT,
		TLS_GOSTR341112_256_WITH_KUZNYECHIK_CTR_OMAC_OLD:
		return CipherSuiteInfo{
			ID:         id,
			Name:       name,
			MinVersion: VersionTLS12,
			MaxVersion: VersionTLS12,
			Auth:       CipherAuthGOST,
			Negotiable: true,
		}, true
	default:
		return CipherSuiteInfo{}, false
	}
}

func classifyAuth(baseKX string) CipherAuth {
	switch baseKX {
	case "RSA", "DH_RSA", "DHE_RSA", "ECDH_RSA", "ECDHE_RSA":
		return CipherAuthRSA
	case "ECDH_ECDSA", "ECDHE_ECDSA":
		return CipherAuthECDSA
	case "DH_DSS", "DHE_DSS":
		return CipherAuthDSS
	case "PSK", "DHE_PSK", "PSK_DHE", "ECDHE_PSK":
		return CipherAuthPSK
	case "RSA_PSK":
		return CipherAuthRSAPSK
	case "SRP_SHA", "SRP_SHA_RSA", "SRP_SHA_DSS":
		return CipherAuthSRP
	case "KRB5":
		return CipherAuthKRB5
	case "DH_anon", "ECDH_anon":
		return CipherAuthAnon
	default:
		return ""
	}
}

func isAEAD(cipherMac string) bool {
	return strings.Contains(cipherMac, "_GCM_") ||
		strings.Contains(cipherMac, "_CCM") ||
		strings.Contains(cipherMac, "CHACHA20_POLY1305")
}

func isSSL30Suite(baseKX, cipherMac string) bool {
	switch baseKX {
	case "RSA", "DH_DSS", "DH_RSA", "DHE_DSS", "DHE_RSA", "DH_anon":
	default:
		return false
	}

	switch cipherMac {
	case "NULL_MD5", "NULL_SHA",
		"RC4_40_MD5", "RC4_56_MD5", "RC4_56_SHA", "RC4_128_MD5", "RC4_128_SHA",
		"RC2_CBC_40_MD5", "RC2_CBC_56_MD5",
		"IDEA_CBC_SHA",
		"DES40_CBC_SHA", "DES_CBC_SHA", "3DES_EDE_CBC_SHA":
		return true
	default:
		return false
	}
}

func minVersionForSuite(baseKX, cipherMac string, aead bool) uint16 {
	if aead ||
		strings.HasSuffix(cipherMac, "_SHA256") ||
		strings.HasSuffix(cipherMac, "_SHA384") ||
		strings.HasSuffix(cipherMac, "_SHA256_OLD") {
		return VersionTLS12
	}

	if isSSL30Suite(baseKX, cipherMac) {
		return VersionSSL30
	}

	return VersionTLS10
}

// CipherInfo returns static RFC-derived metadata for a cipher suite ID.
func CipherInfo(id uint16) (CipherSuiteInfo, bool) {
	info, ok := cipherMetadata[id]
	return info, ok
}

// CiphersForProtocol returns all known negotiable cipher suites supported by
// version in deterministic ascending ID order.
func CiphersForProtocol(version uint16) []uint16 {
	if version == 0 || version == VersionSSL20 {
		return nil
	}

	return FilterCiphers(CipherFilter{Protocol: version})
}

// FilterCiphers returns all known cipher suites matching filter in
// deterministic ascending ID order.
func FilterCiphers(filter CipherFilter) []uint16 {
	return FilterCipherList(orderedCipherIDs, filter)
}

// FilterCipherList filters ciphers according to filter while preserving
// first-occurrence input order. Duplicate and unknown cipher suite IDs are
// excluded.
func FilterCipherList(ciphers []uint16, filter CipherFilter) []uint16 {
	includeSet := authSet(filter.Auth)
	excludeSet := authSet(filter.ExcludeAuth)
	seen := make(map[uint16]struct{}, len(ciphers))

	var out []uint16
	for _, id := range ciphers {
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}

		info, ok := cipherMetadata[id]
		if !ok {
			continue
		}

		if matchesFilter(info, filter, includeSet, excludeSet) {
			out = append(out, id)
		}
	}

	return out
}

// GroupCiphersByAuth groups known cipher suites by their authentication family,
// preserving first-occurrence input order within each group. Duplicate and
// unknown cipher suite IDs are ignored.
func GroupCiphersByAuth(ciphers []uint16) map[CipherAuth][]uint16 {
	grouped := make(map[CipherAuth][]uint16)
	seen := make(map[uint16]struct{}, len(ciphers))
	for _, id := range ciphers {
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}

		info, ok := cipherMetadata[id]
		if !ok {
			continue
		}

		grouped[info.Auth] = append(grouped[info.Auth], id)
	}

	return grouped
}

func authSet(auths []CipherAuth) map[CipherAuth]struct{} {
	if len(auths) == 0 {
		return nil
	}

	set := make(map[CipherAuth]struct{}, len(auths))
	for _, auth := range auths {
		set[auth] = struct{}{}
	}

	return set
}

func matchesFilter(
	info CipherSuiteInfo,
	filter CipherFilter,
	includeSet map[CipherAuth]struct{},
	excludeSet map[CipherAuth]struct{},
) bool {
	if !info.Negotiable {
		if !filter.IncludeNonNegotiable {
			return false
		}
	} else if filter.Protocol != 0 && !info.SupportsProtocol(filter.Protocol) {
		return false
	}

	if includeSet != nil {
		if _, ok := includeSet[info.Auth]; !ok {
			return false
		}
	}

	if excludeSet != nil {
		if _, excluded := excludeSet[info.Auth]; excluded {
			return false
		}
	}

	if filter.AEADOnly && !info.AEAD {
		return false
	}

	if filter.ExcludeExport && info.Export {
		return false
	}

	if filter.ExcludeNull && info.NullCipher {
		return false
	}

	return true
}
