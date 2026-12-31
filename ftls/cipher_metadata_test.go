package ftls

import (
	"slices"
	"testing"
)

func TestCipherMetadataCoversAllCipherToName(t *testing.T) {
	nonNegotiable := map[uint16]bool{
		TLS_NULL_WITH_NULL_NULL:           true,
		TLS_EMPTY_RENEGOTIATION_INFO_SCSV: true,
		TLS_FALLBACK_SCSV:                 true,
	}

	for id, name := range CipherToName {
		info, ok := CipherInfo(id)
		if !ok {
			t.Errorf("missing metadata for 0x%04x (%s)", id, name)
			continue
		}

		if info.ID != id {
			t.Errorf("0x%04x (%s): ID = 0x%04x", id, name, info.ID)
		}

		if info.Name != name {
			t.Errorf("0x%04x: Name = %q, want %q", id, info.Name, name)
		}

		if info.Auth == "" {
			t.Errorf("0x%04x (%s): empty Auth classification", id, name)
		}

		wantNeg := !nonNegotiable[id]
		if info.Negotiable != wantNeg {
			t.Errorf("0x%04x (%s): Negotiable = %v, want %v", id, name, info.Negotiable, wantNeg)
		}

		if info.Negotiable {
			if info.MinVersion == 0 || info.MaxVersion == 0 {
				t.Errorf("0x%04x (%s): negotiable suite has zero version bounds (%#x..%#x)",
					id, name, info.MinVersion, info.MaxVersion)
			}
			if info.MinVersion > info.MaxVersion {
				t.Errorf("0x%04x (%s): MinVersion %#x > MaxVersion %#x",
					id, name, info.MinVersion, info.MaxVersion)
			}
		} else if info.MinVersion != 0 || info.MaxVersion != 0 {
			t.Errorf("0x%04x (%s): non-negotiable suite should have zero version bounds, got %#x..%#x",
				id, name, info.MinVersion, info.MaxVersion)
		}
	}

	if len(cipherMetadata) != len(CipherToName) {
		t.Errorf("cipherMetadata has %d entries, CipherToName has %d", len(cipherMetadata), len(CipherToName))
	}
}

func TestDefaultCipherSuitesMetadata(t *testing.T) {
	for _, id := range DefaultCipherSuites {
		info, ok := CipherInfo(id)
		if !ok {
			t.Fatalf("missing metadata for default cipher 0x%04x", id)
		}
		if !info.SupportsProtocol(VersionTLS12) {
			t.Errorf("default cipher 0x%04x (%s) should support TLS 1.2", id, info.Name)
		}
	}

	for _, id := range DefaultCipherSuitesTLS13 {
		info, ok := CipherInfo(id)
		if !ok {
			t.Fatalf("missing metadata for default TLS 1.3 cipher 0x%04x", id)
		}
		if !info.SupportsProtocol(VersionTLS13) {
			t.Errorf("default TLS 1.3 cipher 0x%04x (%s) should support TLS 1.3", id, info.Name)
		}
		if info.SupportsProtocol(VersionTLS12) {
			t.Errorf("default TLS 1.3 cipher 0x%04x (%s) should not support TLS 1.2", id, info.Name)
		}
	}
}

func TestCipherClassifications(t *testing.T) {
	cases := []struct {
		id   uint16
		want CipherSuiteInfo
	}{
		{
			id: TLS_NULL_WITH_NULL_NULL,
			want: CipherSuiteInfo{
				ID: TLS_NULL_WITH_NULL_NULL, Name: "TLS_NULL_WITH_NULL_NULL",
				Auth: CipherAuthNone, Negotiable: false, NullCipher: true,
			},
		},
		{
			id: TLS_EMPTY_RENEGOTIATION_INFO_SCSV,
			want: CipherSuiteInfo{
				ID: TLS_EMPTY_RENEGOTIATION_INFO_SCSV, Name: "TLS_EMPTY_RENEGOTIATION_INFO_SCSV",
				Auth: CipherAuthNone, Negotiable: false,
			},
		},
		{
			id: TLS_FALLBACK_SCSV,
			want: CipherSuiteInfo{
				ID: TLS_FALLBACK_SCSV, Name: "TLS_FALLBACK_SCSV",
				Auth: CipherAuthNone, Negotiable: false,
			},
		},
		{
			id: TLS_RSA_WITH_3DES_EDE_CBC_SHA,
			want: CipherSuiteInfo{
				ID: TLS_RSA_WITH_3DES_EDE_CBC_SHA, Name: "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
				MinVersion: VersionSSL30, MaxVersion: VersionTLS12,
				Auth: CipherAuthRSA, Negotiable: true,
			},
		},
		{
			id: TLS_RSA_WITH_AES_128_CBC_SHA,
			want: CipherSuiteInfo{
				ID: TLS_RSA_WITH_AES_128_CBC_SHA, Name: "TLS_RSA_WITH_AES_128_CBC_SHA",
				MinVersion: VersionTLS10, MaxVersion: VersionTLS12,
				Auth: CipherAuthRSA, Negotiable: true,
			},
		},
		{
			id: TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
			want: CipherSuiteInfo{
				ID: TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, Name: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
				MinVersion: VersionTLS10, MaxVersion: VersionTLS12,
				Auth: CipherAuthRSA, Negotiable: true,
			},
		},
		{
			id: TLS_RSA_WITH_CAMELLIA_128_CBC_SHA,
			want: CipherSuiteInfo{
				ID: TLS_RSA_WITH_CAMELLIA_128_CBC_SHA, Name: "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA",
				MinVersion: VersionTLS10, MaxVersion: VersionTLS12,
				Auth: CipherAuthRSA, Negotiable: true,
			},
		},
		{
			id: TLS_RSA_WITH_SEED_CBC_SHA,
			want: CipherSuiteInfo{
				ID: TLS_RSA_WITH_SEED_CBC_SHA, Name: "TLS_RSA_WITH_SEED_CBC_SHA",
				MinVersion: VersionTLS10, MaxVersion: VersionTLS12,
				Auth: CipherAuthRSA, Negotiable: true,
			},
		},
		{
			id: TLS_PSK_WITH_RC4_128_SHA,
			want: CipherSuiteInfo{
				ID: TLS_PSK_WITH_RC4_128_SHA, Name: "TLS_PSK_WITH_RC4_128_SHA",
				MinVersion: VersionTLS10, MaxVersion: VersionTLS12,
				Auth: CipherAuthPSK, Negotiable: true,
			},
		},
		{
			id: TLS_DHE_DSS_WITH_RC4_128_SHA,
			want: CipherSuiteInfo{
				ID: TLS_DHE_DSS_WITH_RC4_128_SHA, Name: "TLS_DHE_DSS_WITH_RC4_128_SHA",
				MinVersion: VersionSSL30, MaxVersion: VersionTLS12,
				Auth: CipherAuthDSS, Negotiable: true,
			},
		},
		{
			id: TLS_RSA_EXPORT_WITH_RC4_40_MD5,
			want: CipherSuiteInfo{
				ID: TLS_RSA_EXPORT_WITH_RC4_40_MD5, Name: "TLS_RSA_EXPORT_WITH_RC4_40_MD5",
				MinVersion: VersionSSL30, MaxVersion: VersionTLS10,
				Auth: CipherAuthRSA, Negotiable: true, Export: true,
			},
		},
		{
			id: TLS_DHE_DSS_EXPORT1024_WITH_RC4_56_SHA,
			want: CipherSuiteInfo{
				ID: TLS_DHE_DSS_EXPORT1024_WITH_RC4_56_SHA, Name: "TLS_DHE_DSS_EXPORT1024_WITH_RC4_56_SHA",
				MinVersion: VersionSSL30, MaxVersion: VersionTLS10,
				Auth: CipherAuthDSS, Negotiable: true, Export: true,
			},
		},
		{
			id: TLS_KRB5_WITH_DES_CBC_SHA,
			want: CipherSuiteInfo{
				ID: TLS_KRB5_WITH_DES_CBC_SHA, Name: "TLS_KRB5_WITH_DES_CBC_SHA",
				MinVersion: VersionTLS10, MaxVersion: VersionTLS12,
				Auth: CipherAuthKRB5, Negotiable: true,
			},
		},
		{
			id: TLS_KRB5_EXPORT_WITH_RC4_40_SHA,
			want: CipherSuiteInfo{
				ID: TLS_KRB5_EXPORT_WITH_RC4_40_SHA, Name: "TLS_KRB5_EXPORT_WITH_RC4_40_SHA",
				MinVersion: VersionTLS10, MaxVersion: VersionTLS10,
				Auth: CipherAuthKRB5, Negotiable: true, Export: true,
			},
		},
		{
			id: TLS_RSA_WITH_NULL_SHA256,
			want: CipherSuiteInfo{
				ID: TLS_RSA_WITH_NULL_SHA256, Name: "TLS_RSA_WITH_NULL_SHA256",
				MinVersion: VersionTLS12, MaxVersion: VersionTLS12,
				Auth: CipherAuthRSA, Negotiable: true, NullCipher: true,
			},
		},
		{
			id: TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384,
			want: CipherSuiteInfo{
				ID: TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384, Name: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
				MinVersion: VersionTLS12, MaxVersion: VersionTLS12,
				Auth: CipherAuthECDSA, Negotiable: true,
			},
		},
		{
			id: TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			want: CipherSuiteInfo{
				ID: TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, Name: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
				MinVersion: VersionTLS12, MaxVersion: VersionTLS12,
				Auth: CipherAuthRSA, Negotiable: true, AEAD: true,
			},
		},
		{
			id: TLS_DHE_RSA_WITH_AES_128_CCM_8,
			want: CipherSuiteInfo{
				ID: TLS_DHE_RSA_WITH_AES_128_CCM_8, Name: "TLS_DHE_RSA_WITH_AES_128_CCM_8",
				MinVersion: VersionTLS12, MaxVersion: VersionTLS12,
				Auth: CipherAuthRSA, Negotiable: true, AEAD: true,
			},
		},
		{
			id: TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256_OLD,
			want: CipherSuiteInfo{
				ID: TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256_OLD, Name: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256_OLD",
				MinVersion: VersionTLS12, MaxVersion: VersionTLS12,
				Auth: CipherAuthRSA, Negotiable: true, AEAD: true,
			},
		},
		{
			id: TLS_PSK_DHE_WITH_AES_128_CCM_8,
			want: CipherSuiteInfo{
				ID: TLS_PSK_DHE_WITH_AES_128_CCM_8, Name: "TLS_PSK_DHE_WITH_AES_128_CCM_8",
				MinVersion: VersionTLS12, MaxVersion: VersionTLS12,
				Auth: CipherAuthPSK, Negotiable: true, AEAD: true,
			},
		},
		{
			id: TLS_PSK_DHE_WITH_AES_256_CCM_8,
			want: CipherSuiteInfo{
				ID: TLS_PSK_DHE_WITH_AES_256_CCM_8, Name: "TLS_PSK_DHE_WITH_AES_256_CCM_8",
				MinVersion: VersionTLS12, MaxVersion: VersionTLS12,
				Auth: CipherAuthPSK, Negotiable: true, AEAD: true,
			},
		},
		{
			id: TLS_RSA_PSK_WITH_AES_128_GCM_SHA256,
			want: CipherSuiteInfo{
				ID: TLS_RSA_PSK_WITH_AES_128_GCM_SHA256, Name: "TLS_RSA_PSK_WITH_AES_128_GCM_SHA256",
				MinVersion: VersionTLS12, MaxVersion: VersionTLS12,
				Auth: CipherAuthRSAPSK, Negotiable: true, AEAD: true,
			},
		},
		{
			id: TLS_SRP_SHA_RSA_WITH_AES_128_CBC_SHA,
			want: CipherSuiteInfo{
				ID: TLS_SRP_SHA_RSA_WITH_AES_128_CBC_SHA, Name: "TLS_SRP_SHA_RSA_WITH_AES_128_CBC_SHA",
				MinVersion: VersionTLS10, MaxVersion: VersionTLS12,
				Auth: CipherAuthSRP, Negotiable: true,
			},
		},
		{
			id: TLS_DH_anon_WITH_AES_128_GCM_SHA256,
			want: CipherSuiteInfo{
				ID: TLS_DH_anon_WITH_AES_128_GCM_SHA256, Name: "TLS_DH_anon_WITH_AES_128_GCM_SHA256",
				MinVersion: VersionTLS12, MaxVersion: VersionTLS12,
				Auth: CipherAuthAnon, Negotiable: true, AEAD: true,
			},
		},
		{
			id: TLS_ECDH_anon_WITH_NULL_SHA,
			want: CipherSuiteInfo{
				ID: TLS_ECDH_anon_WITH_NULL_SHA, Name: "TLS_ECDH_anon_WITH_NULL_SHA",
				MinVersion: VersionTLS10, MaxVersion: VersionTLS12,
				Auth: CipherAuthAnon, Negotiable: true, NullCipher: true,
			},
		},
		{
			id: TLS_GOSTR341001_WITH_28147_CNT_IMIT,
			want: CipherSuiteInfo{
				ID: TLS_GOSTR341001_WITH_28147_CNT_IMIT, Name: "TLS_GOSTR341001_WITH_28147_CNT_IMIT",
				MinVersion: VersionTLS10, MaxVersion: VersionTLS12,
				Auth: CipherAuthGOST, Negotiable: true,
			},
		},
		{
			id: TLS_GOSTR341112_256_WITH_KUZNYECHIK_CTR_OMAC,
			want: CipherSuiteInfo{
				ID: TLS_GOSTR341112_256_WITH_KUZNYECHIK_CTR_OMAC, Name: "TLS_GOSTR341112_256_WITH_KUZNYECHIK_CTR_OMAC",
				MinVersion: VersionTLS12, MaxVersion: VersionTLS12,
				Auth: CipherAuthGOST, Negotiable: true,
			},
		},
		{
			id: TLS_GOSTR341112_256_WITH_KUZNYECHIK_CTR_OMAC_OLD,
			want: CipherSuiteInfo{
				ID: TLS_GOSTR341112_256_WITH_KUZNYECHIK_CTR_OMAC_OLD, Name: "TLS_GOSTR341112_256_WITH_KUZNYECHIK_CTR_OMAC_OLD",
				MinVersion: VersionTLS12, MaxVersion: VersionTLS12,
				Auth: CipherAuthGOST, Negotiable: true,
			},
		},
		{
			id: TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_L,
			want: CipherSuiteInfo{
				ID: TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_L, Name: "TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_L",
				MinVersion: VersionTLS13, MaxVersion: VersionTLS13,
				Auth: CipherAuthTLS13, Negotiable: true, AEAD: true,
			},
		},
		{
			id: TLS_ECCPWD_WITH_AES_128_GCM_SHA256,
			want: CipherSuiteInfo{
				ID: TLS_ECCPWD_WITH_AES_128_GCM_SHA256, Name: "TLS_ECCPWD_WITH_AES_128_GCM_SHA256",
				MinVersion: VersionTLS12, MaxVersion: VersionTLS13,
				Auth: CipherAuthECCPWD, Negotiable: true, AEAD: true,
			},
		},
		{
			id: TLS_SHA256_SHA256,
			want: CipherSuiteInfo{
				ID: TLS_SHA256_SHA256, Name: "TLS_SHA256_SHA256",
				MinVersion: VersionTLS13, MaxVersion: VersionTLS13,
				Auth: CipherAuthTLS13, Negotiable: true, NullCipher: true, AEAD: false,
			},
		},
		{
			id: TLS_SHA384_SHA384,
			want: CipherSuiteInfo{
				ID: TLS_SHA384_SHA384, Name: "TLS_SHA384_SHA384",
				MinVersion: VersionTLS13, MaxVersion: VersionTLS13,
				Auth: CipherAuthTLS13, Negotiable: true, NullCipher: true, AEAD: false,
			},
		},
		{
			id: TLS_SM4_GCM_SM3,
			want: CipherSuiteInfo{
				ID: TLS_SM4_GCM_SM3, Name: "TLS_SM4_GCM_SM3",
				MinVersion: VersionTLS13, MaxVersion: VersionTLS13,
				Auth: CipherAuthTLS13, Negotiable: true, AEAD: true,
			},
		},
		{
			id: TLS_ASCONAEAD128_SHA256,
			want: CipherSuiteInfo{
				ID: TLS_ASCONAEAD128_SHA256, Name: "TLS_ASCONAEAD128_SHA256",
				MinVersion: VersionTLS13, MaxVersion: VersionTLS13,
				Auth: CipherAuthTLS13, Negotiable: true, AEAD: true,
			},
		},
		{
			id: TLS_AEGIS_256_SHA512,
			want: CipherSuiteInfo{
				ID: TLS_AEGIS_256_SHA512, Name: "TLS_AEGIS_256_SHA512",
				MinVersion: VersionTLS13, MaxVersion: VersionTLS13,
				Auth: CipherAuthTLS13, Negotiable: true, AEAD: true,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.want.Name, func(t *testing.T) {
			got, ok := CipherInfo(tc.id)
			if !ok {
				t.Fatalf("missing metadata for 0x%04x", tc.id)
			}
			if got != tc.want {
				t.Fatalf("CipherInfo(0x%04x) = %+v, want %+v", tc.id, got, tc.want)
			}
		})
	}
}

func TestCiphersForProtocol(t *testing.T) {
	if got := CiphersForProtocol(VersionSSL20); len(got) != 0 {
		t.Fatalf("CiphersForProtocol(SSL20) = %x, want empty", got)
	}
	if got := CiphersForProtocol(0); len(got) != 0 {
		t.Fatalf("CiphersForProtocol(0) = %x, want empty", got)
	}

	versions := []uint16{VersionSSL30, VersionTLS10, VersionTLS11, VersionTLS12, VersionTLS13}
	for _, ver := range versions {
		ciphers := CiphersForProtocol(ver)
		if len(ciphers) == 0 {
			t.Fatalf("CiphersForProtocol(%#x) returned empty slice", ver)
		}

		if !slices.IsSorted(ciphers) {
			t.Fatalf("CiphersForProtocol(%#x) is not sorted ascending", ver)
		}

		for _, id := range ciphers {
			if id == TLS_NULL_WITH_NULL_NULL || id == TLS_EMPTY_RENEGOTIATION_INFO_SCSV || id == TLS_FALLBACK_SCSV {
				t.Errorf("CiphersForProtocol(%#x) unexpectedly included non-negotiable 0x%04x", ver, id)
			}
			info, ok := CipherInfo(id)
			if !ok || !info.SupportsProtocol(ver) {
				t.Errorf("CiphersForProtocol(%#x) returned invalid cipher 0x%04x", ver, id)
			}
		}
	}

	ssl30 := CiphersForProtocol(VersionSSL30)
	// 27 RFC 6101 SSL 3.0 suites + 6 EXPORT1024 suites + TLS_DHE_DSS_WITH_RC4_128_SHA.
	if len(ssl30) != 34 {
		t.Errorf("len(CiphersForProtocol(VersionSSL30)) = %d, want 34", len(ssl30))
	}
	notSSL30 := []uint16{
		TLS_RSA_WITH_AES_128_CBC_SHA,
		TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
		TLS_RSA_WITH_CAMELLIA_128_CBC_SHA,
		TLS_RSA_WITH_SEED_CBC_SHA,
		TLS_PSK_WITH_RC4_128_SHA,
		TLS_SRP_SHA_RSA_WITH_AES_128_CBC_SHA,
		TLS_KRB5_WITH_DES_CBC_SHA,
	}
	for _, id := range notSSL30 {
		if slices.Contains(ssl30, id) {
			t.Errorf("CiphersForProtocol(VersionSSL30) unexpectedly included TLS 1.0+ suite 0x%04x (%s)", id, CipherToName[id])
		}
	}

	tls13 := CiphersForProtocol(VersionTLS13)
	// 21 TLS 1.3-only suites + 4 ECCPWD suites usable in TLS 1.2 & TLS 1.3.
	if len(tls13) != 25 {
		t.Errorf("len(CiphersForProtocol(VersionTLS13)) = %d, want 25", len(tls13))
	}
}

func TestClassifyUnknownCipherIsNonNegotiable(t *testing.T) {
	unknownKX := classifyCipher(0xfffe, "TLS_UNKNOWN_KX_WITH_AES_128_GCM_SHA256")
	if unknownKX.Negotiable || unknownKX.Auth != "" || unknownKX.MinVersion != 0 || unknownKX.MaxVersion != 0 {
		t.Fatalf("unknown KX suite should be non-negotiable with empty auth and zero bounds, got %+v", unknownKX)
	}

	noWith := classifyCipher(0xfffd, "TLS_UNRECOGNIZED_NO_WITH")
	if noWith.Negotiable || noWith.Auth != "" || noWith.MinVersion != 0 || noWith.MaxVersion != 0 {
		t.Fatalf("suite without _WITH_ should be non-negotiable with empty auth and zero bounds, got %+v", noWith)
	}
}

func TestFilterCiphersAndFilterCipherList(t *testing.T) {
	allWithNonNeg := FilterCiphers(CipherFilter{IncludeNonNegotiable: true})
	if len(allWithNonNeg) != len(CipherToName) {
		t.Fatalf("len(allWithNonNeg) = %d, want %d", len(allWithNonNeg), len(CipherToName))
	}

	tls12WithNonNeg := FilterCiphers(CipherFilter{
		Protocol:             VersionTLS12,
		IncludeNonNegotiable: true,
	})
	for _, id := range []uint16{TLS_NULL_WITH_NULL_NULL, TLS_EMPTY_RENEGOTIATION_INFO_SCSV, TLS_FALLBACK_SCSV} {
		if !slices.Contains(tls12WithNonNeg, id) {
			t.Errorf("tls12WithNonNeg missing non-negotiable entry 0x%04x (%s)", id, CipherToName[id])
		}
	}
	if slices.Contains(tls12WithNonNeg, TLS_AES_128_GCM_SHA256) {
		t.Errorf("tls12WithNonNeg unexpectedly included TLS 1.3-only suite TLS_AES_128_GCM_SHA256")
	}

	tls12WithNonNegNoNull := FilterCiphers(CipherFilter{
		Protocol:             VersionTLS12,
		IncludeNonNegotiable: true,
		ExcludeNull:          true,
	})
	if slices.Contains(tls12WithNonNegNoNull, TLS_NULL_WITH_NULL_NULL) {
		t.Errorf("tls12WithNonNegNoNull unexpectedly included TLS_NULL_WITH_NULL_NULL")
	}
	for _, id := range []uint16{TLS_EMPTY_RENEGOTIATION_INFO_SCSV, TLS_FALLBACK_SCSV} {
		if !slices.Contains(tls12WithNonNegNoNull, id) {
			t.Errorf("tls12WithNonNegNoNull missing SCSV entry 0x%04x (%s)", id, CipherToName[id])
		}
	}

	tls13AEAD := FilterCiphers(CipherFilter{
		Protocol: VersionTLS13,
		Auth:     []CipherAuth{CipherAuthTLS13},
		AEADOnly: true,
	})
	if slices.Contains(tls13AEAD, TLS_SHA256_SHA256) || slices.Contains(tls13AEAD, TLS_ECCPWD_WITH_AES_128_GCM_SHA256) {
		t.Errorf("tls13AEAD contained unexpected cipher: %x", tls13AEAD)
	}
	if !slices.Contains(tls13AEAD, TLS_AES_128_GCM_SHA256) {
		t.Errorf("tls13AEAD missing TLS_AES_128_GCM_SHA256")
	}

	input := []uint16{
		TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		0xffff, // unknown
		TLS_RSA_EXPORT_WITH_RC4_40_MD5,
		TLS_RSA_WITH_NULL_SHA,
		TLS_PSK_WITH_AES_128_GCM_SHA256,
		TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,   // duplicate
		TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, // duplicate
	}

	got := FilterCipherList(input, CipherFilter{
		Protocol:      VersionTLS12,
		ExcludeAuth:   []CipherAuth{CipherAuthPSK},
		ExcludeExport: true,
		ExcludeNull:   true,
	})
	want := []uint16{
		TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
	}
	if !slices.Equal(got, want) {
		t.Fatalf("FilterCipherList() = %x, want %x", got, want)
	}
}

func TestGroupCiphersByAuth(t *testing.T) {
	input := []uint16{
		TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		TLS_RSA_WITH_AES_128_GCM_SHA256,
		TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, // duplicate
		TLS_PSK_WITH_AES_128_GCM_SHA256,
		TLS_RSA_PSK_WITH_AES_128_GCM_SHA256,
		TLS_AES_128_GCM_SHA256,
		TLS_AES_128_GCM_SHA256, // duplicate
		0xffff,                 // unknown, should be ignored
	}

	grouped := GroupCiphersByAuth(input)

	wantRSA := []uint16{TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, TLS_RSA_WITH_AES_128_GCM_SHA256}
	if !slices.Equal(grouped[CipherAuthRSA], wantRSA) {
		t.Errorf("RSA group = %x, want %x", grouped[CipherAuthRSA], wantRSA)
	}
	if !slices.Equal(grouped[CipherAuthECDSA], []uint16{TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}) {
		t.Errorf("ECDSA group = %x", grouped[CipherAuthECDSA])
	}
	if !slices.Equal(grouped[CipherAuthPSK], []uint16{TLS_PSK_WITH_AES_128_GCM_SHA256}) {
		t.Errorf("PSK group = %x", grouped[CipherAuthPSK])
	}
	if !slices.Equal(grouped[CipherAuthRSAPSK], []uint16{TLS_RSA_PSK_WITH_AES_128_GCM_SHA256}) {
		t.Errorf("RSA_PSK group = %x", grouped[CipherAuthRSAPSK])
	}
	if !slices.Equal(grouped[CipherAuthTLS13], []uint16{TLS_AES_128_GCM_SHA256}) {
		t.Errorf("TLS13 group = %x", grouped[CipherAuthTLS13])
	}
	if _, exists := grouped[""]; exists {
		t.Errorf("unknown cipher leaked into empty auth group")
	}
}
