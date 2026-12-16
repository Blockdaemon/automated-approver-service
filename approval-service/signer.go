package main

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"strings"
)

// intentSigner produces the ASN.1 ECDSA signature Vault already verifies.
type intentSigner interface {
	Sign(intent []byte) ([]byte, error)
	PublicKey() []byte
	Close() error
}

type softwareSigner struct {
	key *ecdsa.PrivateKey
}

func (s softwareSigner) Sign(intent []byte) ([]byte, error) {
	return signIntent(s.key, intent)
}

func (s softwareSigner) PublicKey() []byte {
	return getPublicKey(s.key)
}

func (s softwareSigner) Close() error { return nil }

// PKCS11Config selects a P-256 private key that stays on a PKCS#11 token.
// Setting Library skips private_key. The cwp_ API key is unchanged.
type PKCS11Config struct {
	Library    string `yaml:"library"`
	Slot       uint   `yaml:"slot"`
	TokenLabel string `yaml:"token_label"`
	Pin        string `yaml:"pin"`
	PinFile    string `yaml:"pin_file"`
	KeyLabel   string `yaml:"key_label"`
	KeyID      string `yaml:"key_id"`
}

func (c PKCS11Config) enabled() bool {
	return strings.TrimSpace(c.Library) != ""
}

func (c PKCS11Config) validate() error {
	if !c.enabled() {
		return nil
	}
	if strings.TrimSpace(c.Pin) == "" && strings.TrimSpace(c.PinFile) == "" {
		return fmt.Errorf("pkcs11.pin or pkcs11.pin_file is required")
	}
	if strings.TrimSpace(c.KeyLabel) == "" && strings.TrimSpace(c.KeyID) == "" {
		return fmt.Errorf("pkcs11.key_label or pkcs11.key_id is required")
	}
	if strings.TrimSpace(c.KeyID) != "" {
		if _, err := hex.DecodeString(strings.TrimSpace(c.KeyID)); err != nil {
			return fmt.Errorf("pkcs11.key_id: %w", err)
		}
	}
	return nil
}

func openSigner(cfg ServerConfig) (intentSigner, error) {
	if cfg.PKCS11.enabled() {
		return newPKCS11Signer(cfg.PKCS11)
	}
	der, err := cfg.PrivateKeyDecoded()
	if err != nil {
		return nil, fmt.Errorf("failed to decode pk: %s", err)
	}
	key, err := x509.ParseECPrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("failed to parse pk: %s", err)
	}
	return softwareSigner{key: key}, nil
}
