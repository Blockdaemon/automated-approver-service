//go:build pkcs11

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"sync"

	"github.com/miekg/pkcs11"
)

// pkcs11Signer signs with a P-256 key that stays on the token.
// CKM_ECDSA returns raw r||s. Vault expects ASN.1, so Sign converts it.
type pkcs11Signer struct {
	mu      sync.Mutex
	ctx     *pkcs11.Ctx
	session pkcs11.SessionHandle
	key     pkcs11.ObjectHandle
	pub     []byte
}

func newPKCS11Signer(cfg PKCS11Config) (intentSigner, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	pin, err := cfg.pin()
	if err != nil {
		return nil, err
	}

	s := &pkcs11Signer{}
	s.ctx = pkcs11.New(cfg.Library)
	if s.ctx == nil {
		return nil, fmt.Errorf("pkcs11: load %s", cfg.Library)
	}
	if err := s.ctx.Initialize(); err != nil {
		s.ctx.Destroy()
		s.ctx = nil
		return nil, fmt.Errorf("pkcs11: initialize: %w", err)
	}
	if err := s.open(cfg, pin); err != nil {
		_ = s.Close()
		return nil, err
	}
	return s, nil
}

func (c PKCS11Config) pin() (string, error) {
	if strings.TrimSpace(c.PinFile) != "" {
		b, err := os.ReadFile(c.PinFile)
		if err != nil {
			return "", fmt.Errorf("pkcs11: pin file: %w", err)
		}
		pin := strings.TrimSpace(string(b))
		if pin == "" {
			return "", fmt.Errorf("pkcs11: pin file is empty")
		}
		return pin, nil
	}
	if strings.TrimSpace(c.Pin) == "" {
		return "", fmt.Errorf("pkcs11.pin or pkcs11.pin_file is required")
	}
	return c.Pin, nil
}

func (s *pkcs11Signer) open(cfg PKCS11Config, pin string) error {
	slot, err := s.findSlot(cfg)
	if err != nil {
		return err
	}
	session, err := s.ctx.OpenSession(slot, pkcs11.CKF_SERIAL_SESSION|pkcs11.CKF_RW_SESSION)
	if err != nil {
		return fmt.Errorf("pkcs11: open session: %w", err)
	}
	s.session = session
	if err := s.ctx.Login(session, pkcs11.CKU_USER, pin); err != nil {
		return fmt.Errorf("pkcs11: login: %w", err)
	}

	match, err := cfg.matchAttrs()
	if err != nil {
		return err
	}
	key, err := s.findOne(pkcs11.CKO_PRIVATE_KEY, match)
	if err != nil {
		return err
	}
	s.key = key

	point, err := s.ecPoint(key)
	if err != nil {
		pub, pubErr := s.findOne(pkcs11.CKO_PUBLIC_KEY, match)
		if pubErr != nil {
			return err
		}
		point, err = s.ecPoint(pub)
		if err != nil {
			return err
		}
	}
	if _, err := x963PublicKeyToECDSAPublicKey(point); err != nil {
		return fmt.Errorf("pkcs11: %w", err)
	}
	s.pub = point
	return nil
}

func (c PKCS11Config) matchAttrs() ([]*pkcs11.Attribute, error) {
	var attrs []*pkcs11.Attribute
	if label := strings.TrimSpace(c.KeyLabel); label != "" {
		attrs = append(attrs, pkcs11.NewAttribute(pkcs11.CKA_LABEL, label))
	}
	if idHex := strings.TrimSpace(c.KeyID); idHex != "" {
		id, err := hex.DecodeString(idHex)
		if err != nil {
			return nil, fmt.Errorf("pkcs11.key_id: %w", err)
		}
		attrs = append(attrs, pkcs11.NewAttribute(pkcs11.CKA_ID, id))
	}
	if len(attrs) == 0 {
		return nil, fmt.Errorf("pkcs11.key_label or pkcs11.key_id is required")
	}
	return attrs, nil
}

func (s *pkcs11Signer) findSlot(cfg PKCS11Config) (uint, error) {
	slots, err := s.ctx.GetSlotList(true)
	if err != nil {
		return 0, fmt.Errorf("pkcs11: slots: %w", err)
	}
	if len(slots) == 0 {
		return 0, fmt.Errorf("pkcs11: no token present")
	}
	if cfg.TokenLabel != "" {
		for _, slot := range slots {
			info, err := s.ctx.GetTokenInfo(slot)
			if err != nil {
				continue
			}
			if strings.TrimSpace(info.Label) == cfg.TokenLabel {
				return slot, nil
			}
		}
		return 0, fmt.Errorf("pkcs11: token %q not found", cfg.TokenLabel)
	}
	for _, slot := range slots {
		if slot == cfg.Slot {
			return slot, nil
		}
	}
	return 0, fmt.Errorf("pkcs11: slot %d not found", cfg.Slot)
}

func (s *pkcs11Signer) findOne(class uint, match []*pkcs11.Attribute) (pkcs11.ObjectHandle, error) {
	tmpl := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, class),
		pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, pkcs11.CKK_EC),
	}
	tmpl = append(tmpl, match...)
	if err := s.ctx.FindObjectsInit(s.session, tmpl); err != nil {
		return 0, fmt.Errorf("pkcs11: find key: %w", err)
	}
	defer s.ctx.FindObjectsFinal(s.session)

	objs, _, err := s.ctx.FindObjects(s.session, 2)
	if err != nil {
		return 0, fmt.Errorf("pkcs11: find key: %w", err)
	}
	if len(objs) == 0 {
		return 0, fmt.Errorf("pkcs11: key not found")
	}
	if len(objs) > 1 {
		return 0, fmt.Errorf("pkcs11: %d keys match", len(objs))
	}
	return objs[0], nil
}

func (s *pkcs11Signer) ecPoint(obj pkcs11.ObjectHandle) ([]byte, error) {
	attrs, err := s.ctx.GetAttributeValue(s.session, obj, []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_EC_POINT, nil),
	})
	if err != nil {
		return nil, fmt.Errorf("pkcs11: EC point: %w", err)
	}
	if len(attrs) != 1 || len(attrs[0].Value) == 0 {
		return nil, fmt.Errorf("pkcs11: EC point is empty")
	}
	return decodeECPoint(attrs[0].Value)
}

func (s *pkcs11Signer) Sign(intent []byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ctx == nil {
		return nil, fmt.Errorf("pkcs11: signer is closed")
	}
	mech := []*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_ECDSA, nil)}
	if err := s.ctx.SignInit(s.session, mech, s.key); err != nil {
		return nil, fmt.Errorf("pkcs11: sign init: %w", err)
	}
	sum := sha256.Sum256(intent)
	raw, err := s.ctx.Sign(s.session, sum[:])
	if err != nil {
		return nil, fmt.Errorf("pkcs11: sign: %w", err)
	}
	return ecdsaRawToASN1(raw)
}

func (s *pkcs11Signer) PublicKey() []byte { return s.pub }

func (s *pkcs11Signer) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ctx == nil {
		return nil
	}
	if s.session != 0 {
		_ = s.ctx.Logout(s.session)
		_ = s.ctx.CloseSession(s.session)
		s.session = 0
	}
	_ = s.ctx.Finalize()
	s.ctx.Destroy()
	s.ctx = nil
	return nil
}
