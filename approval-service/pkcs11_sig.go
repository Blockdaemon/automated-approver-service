package main

import (
	"encoding/asn1"
	"fmt"
	"math/big"
)

// decodeECPoint accepts a raw uncompressed point or the DER OCTET STRING
// PKCS#11 stores in CKA_EC_POINT. Some tokens wrap that OCTET STRING twice.
func decodeECPoint(raw []byte) ([]byte, error) {
	if p, ok := rawP256Point(raw); ok {
		return p, nil
	}
	var inner []byte
	if _, err := asn1.Unmarshal(raw, &inner); err != nil {
		return nil, fmt.Errorf("pkcs11: EC point: %w", err)
	}
	if p, ok := rawP256Point(inner); ok {
		return p, nil
	}
	var nested []byte
	if _, err := asn1.Unmarshal(inner, &nested); err != nil {
		return nil, fmt.Errorf("pkcs11: EC point is not an uncompressed P-256 key")
	}
	if p, ok := rawP256Point(nested); ok {
		return p, nil
	}
	return nil, fmt.Errorf("pkcs11: EC point is not an uncompressed P-256 key")
}

func rawP256Point(b []byte) ([]byte, bool) {
	if len(b) == 65 && b[0] == 0x04 {
		return append([]byte(nil), b...), true
	}
	return nil, false
}

// ecdsaRawToASN1 converts the 64-byte r||s from CKM_ECDSA into the ASN.1
// signature Vault verifies.
func ecdsaRawToASN1(raw []byte) ([]byte, error) {
	if len(raw) != 64 {
		return nil, fmt.Errorf("pkcs11: ECDSA signature length %d, want 64", len(raw))
	}
	sig, err := asn1.Marshal(ECDSASignature{
		R: new(big.Int).SetBytes(raw[:32]),
		S: new(big.Int).SetBytes(raw[32:]),
	})
	if err != nil {
		return nil, fmt.Errorf("pkcs11: encode signature: %w", err)
	}
	return sig, nil
}
