package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/asn1"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDecodeECPoint(t *testing.T) {
	point := bytes.Repeat([]byte{0x11}, 65)
	point[0] = 0x04

	got, err := decodeECPoint(point)
	require.NoError(t, err)
	require.Equal(t, point, got)

	der, err := asn1.Marshal(point)
	require.NoError(t, err)
	got, err = decodeECPoint(der)
	require.NoError(t, err)
	require.Equal(t, point, got)

	der2, err := asn1.Marshal(der)
	require.NoError(t, err)
	got, err = decodeECPoint(der2)
	require.NoError(t, err)
	require.Equal(t, point, got)

	_, err = decodeECPoint([]byte{0x01, 0x02})
	require.Error(t, err)
}

func TestECDSARawToASN1(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	intent := []byte(`{"OperationID":"op-pkcs11"}`)
	sig, err := signIntent(key, intent)
	require.NoError(t, err)

	var parsed ECDSASignature
	_, err = asn1.Unmarshal(sig, &parsed)
	require.NoError(t, err)
	raw := append(padTo32Bytes(parsed.R.Bytes()), padTo32Bytes(parsed.S.Bytes())...)

	got, err := ecdsaRawToASN1(raw)
	require.NoError(t, err)
	require.NoError(t, verifySignature(intent, getPublicKey(key), got))

	_, err = ecdsaRawToASN1(raw[:63])
	require.Error(t, err)
}
