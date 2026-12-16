//go:build pkcs11

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/miekg/pkcs11"
	"github.com/stretchr/testify/require"
)

func TestPKCS11SoftHSMSign(t *testing.T) {
	lib := softhsmLibrary()
	if lib == "" || !commandExists("softhsm2-util") {
		if os.Getenv("SOFTHSM_TEST") == "1" {
			t.Fatal("SoftHSM2 and softhsm2-util are required")
		}
		t.Skip("SoftHSM2 not installed")
	}

	dir := t.TempDir()
	tokens := filepath.Join(dir, "tokens")
	require.NoError(t, os.MkdirAll(tokens, 0o700))
	conf := filepath.Join(dir, "softhsm2.conf")
	require.NoError(t, os.WriteFile(conf, []byte(
		"directories.tokendir = "+tokens+"\nobjectstore.backend = file\nlog.level = ERROR\n",
	), 0o600))
	t.Setenv("SOFTHSM2_CONF", conf)

	const (
		token = "approver-test"
		pin   = "1234"
		label = "approver-p256"
	)
	runCmd(t, "softhsm2-util", "--init-token", "--free", "--label", token, "--pin", pin, "--so-pin", "0000")
	generateSoftHSMP256(t, lib, token, pin, label)

	signer, err := newPKCS11Signer(PKCS11Config{
		Library:    lib,
		TokenLabel: token,
		Pin:        pin,
		KeyLabel:   label,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = signer.Close() })

	intent := []byte(`{"OperationID":"op-softhsm"}`)
	sig, err := signer.Sign(intent)
	require.NoError(t, err)
	require.NoError(t, verifySignature(intent, signer.PublicKey(), sig))
}

func generateSoftHSMP256(t *testing.T, lib, token, pin, label string) {
	t.Helper()
	ctx := pkcs11.New(lib)
	require.NotNil(t, ctx)
	require.NoError(t, ctx.Initialize())
	defer func() {
		_ = ctx.Finalize()
		ctx.Destroy()
	}()

	slots, err := ctx.GetSlotList(true)
	require.NoError(t, err)
	var slot uint
	found := false
	for _, candidate := range slots {
		info, infoErr := ctx.GetTokenInfo(candidate)
		if infoErr != nil {
			continue
		}
		if strings.TrimSpace(info.Label) == token {
			slot = candidate
			found = true
			break
		}
	}
	require.True(t, found, "token %s", token)

	session, err := ctx.OpenSession(slot, pkcs11.CKF_SERIAL_SESSION|pkcs11.CKF_RW_SESSION)
	require.NoError(t, err)
	defer ctx.CloseSession(session)
	require.NoError(t, ctx.Login(session, pkcs11.CKU_USER, pin))
	defer ctx.Logout(session)

	// prime256v1 / secp256r1
	ecParams := []byte{0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07}
	public := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
		pkcs11.NewAttribute(pkcs11.CKA_VERIFY, true),
		pkcs11.NewAttribute(pkcs11.CKA_EC_PARAMS, ecParams),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, label),
	}
	private := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
		pkcs11.NewAttribute(pkcs11.CKA_PRIVATE, true),
		pkcs11.NewAttribute(pkcs11.CKA_SENSITIVE, true),
		pkcs11.NewAttribute(pkcs11.CKA_SIGN, true),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, label),
	}
	_, _, err = ctx.GenerateKeyPair(session, []*pkcs11.Mechanism{
		pkcs11.NewMechanism(pkcs11.CKM_EC_KEY_PAIR_GEN, nil),
	}, public, private)
	require.NoError(t, err)
}

func softhsmLibrary() string {
	for _, path := range []string{
		"/usr/lib/softhsm/libsofthsm2.so",
		"/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
		"/usr/lib/aarch64-linux-gnu/softhsm/libsofthsm2.so",
		"/opt/homebrew/lib/softhsm/libsofthsm2.so",
		"/usr/local/lib/softhsm/libsofthsm2.so",
	} {
		if st, err := os.Stat(path); err == nil && !st.IsDir() {
			return path
		}
	}
	return ""
}

func commandExists(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

func runCmd(t *testing.T, name string, args ...string) {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %v\n%s", name, err, out)
	}
}
