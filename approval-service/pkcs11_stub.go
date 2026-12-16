//go:build !pkcs11

package main

import "fmt"

func newPKCS11Signer(PKCS11Config) (intentSigner, error) {
	return nil, fmt.Errorf("pkcs11: rebuild with CGO_ENABLED=1 and -tags pkcs11")
}
