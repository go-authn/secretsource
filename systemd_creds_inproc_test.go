//go:build unix

package secretsource

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"strings"
	"testing"

	"github.com/go-authn/sdcreds"
)

// testHostKey is a fixed test host secret; the machine's own is never read.
var testHostKey = sdcreds.StaticHostKey(bytes.Repeat([]byte("test-host-secret"), 8))

func sealHost(t *testing.T, plain []byte, name string, key sdcreds.HostKeySource) []byte {
	t.Helper()
	blob, err := sdcreds.Encrypt(plain, sdcreds.EncryptOptions{Key: sdcreds.IDHost, HostKey: key, Name: name})
	if err != nil {
		t.Fatal(err)
	}
	return blob
}

func noBinary(t *testing.T) {
	t.Helper()
	runCreds = func(context.Context, []string) ([]byte, string, error) {
		t.Fatal("systemd-creds must not run when sdcreds opens the credential")
		return nil, "", nil
	}
}

// A host-key credential, binary and base64 armoured, root and non-root, opens
// in-process, byte for byte, and the binary is never started.
func TestCredsInProcessHostKey(t *testing.T) {
	for _, uid := range []int{0, 1000} {
		for _, armoured := range []bool{false, true} {
			_, store := credEnv(t)
			geteuidSet(uid)
			noBinary(t)
			want := binaryPayload()
			blob := sealHost(t, want, "smtp-password", testHostKey)
			body := string(blob)
			if armoured {
				body = sdcreds.Armor(blob, sdcreds.ArmorWidth)
			}
			writeCred(t, store, "smtp-password", body, 0o600)
			s, err := Open(context.Background(), "systemd-creds:smtp-password")
			if err != nil || !bytes.Equal(s.Bytes(), want) {
				t.Fatalf("uid %d armoured %v: %v", uid, armoured, err)
			}
			_ = s.Close()
		}
	}
}

func geteuidSet(uid int) { geteuid = func() int { return uid } }

func TestCredsInProcessNameFromFileSuffix(t *testing.T) {
	_, store := credEnv(t)
	noBinary(t)
	writeCred(t, store, "pw.cred", string(sealHost(t, []byte("v"), "pw", testHostKey)), 0o600)
	s, err := Open(context.Background(), "systemd-creds:pw")
	if err != nil || string(s.Bytes()) != "v" {
		t.Fatal(err)
	}
}

// Verdicts the binary would only repeat are returned without starting it, and
// no message holds the secret.
func TestCredsInProcessVerdictsWithoutBinary(t *testing.T) {
	secret := "TOPSECRET-bytes"
	other := sdcreds.StaticHostKey(bytes.Repeat([]byte("another-host-key"), 8))
	for _, c := range []struct {
		label, name string
		blob        []byte
		want        string
	}{
		{"wrong host key", "pw", sealHost(t, []byte(secret), "pw", other), "did not authenticate"},
		{"name mismatch", "pw", sealHost(t, []byte(secret), "elsewhere", testHostKey), "does not match"},
		{"too large", "pw", sealHost(t, bytes.Repeat([]byte("a"), MaxSize+1), "pw", testHostKey), "longer than"},
	} {
		_, store := credEnv(t)
		noBinary(t)
		writeCred(t, store, c.name, string(c.blob), 0o600)
		_, err := Open(context.Background(), "systemd-creds:"+c.name)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", c.label, err)
			continue
		}
		if strings.Contains(err.Error(), secret) {
			t.Errorf("%s: the message holds the secret", c.label)
		}
		if c.label == "wrong host key" && !errors.Is(err, ErrUnavailable) {
			t.Errorf("%s: %v", c.label, err)
		}
		if c.label == "too large" && !errors.Is(err, ErrTooLarge) {
			t.Errorf("%s: %v", c.label, err)
		}
	}
}

// tpm2Blob is the header of a host+tpm2 credential (cu.h): sdcreds recognises
// the key type and refuses it.
func tpm2Blob() []byte {
	id := []byte{0x93, 0xa8, 0x94, 0x09, 0x48, 0x74, 0x44, 0x90, 0x90, 0xca, 0xf2, 0xfc, 0x93, 0xca, 0xb5, 0x53}
	return append(id, make([]byte, 96)...)
}

// A TPM2-sealed credential falls back to the binary, with the same argv as ever.
func TestCredsTPM2FallsBackToBinary(t *testing.T) {
	_, store := credEnv(t)
	geteuidSet(0)
	writeCred(t, store, "pw", string(tpm2Blob()), 0o600)
	var got []string
	runCreds = func(_ context.Context, args []string) ([]byte, string, error) {
		got = args
		return []byte("from-binary"), "", nil
	}
	s, err := Open(context.Background(), "systemd-creds:pw")
	if err != nil || string(s.Bytes()) != "from-binary" {
		t.Fatal(err)
	}
	if len(got) != 4 || got[0] != "decrypt" || got[1] != "--name=pw" || got[3] != "-" {
		t.Fatalf("argv %v", got)
	}
}

// A TPM2-sealed credential on a host without the binary names the reason.
func TestCredsTPM2WithoutBinaryNamesTheReason(t *testing.T) {
	_, store := credEnv(t)
	geteuidSet(0)
	writeCred(t, store, "pw", string(tpm2Blob()), 0o600)
	runCreds = func(context.Context, []string) ([]byte, string, error) {
		return nil, "", &fs.PathError{Op: "fork/exec", Path: "/usr/bin/systemd-creds", Err: fs.ErrNotExist}
	}
	_, err := Open(context.Background(), "systemd-creds:pw")
	if !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "TPM2") || !strings.Contains(err.Error(), "needs the systemd-creds binary, which is not installed") {
		t.Fatal(err)
	}
}

// A null-key credential is left to the binary, whatever $SYSTEMD_FIRST_BOOT says.
func TestCredsNullKeyFallsBackToBinary(t *testing.T) {
	_, store := credEnv(t)
	geteuidSet(0)
	t.Setenv("SYSTEMD_FIRST_BOOT", "1")
	blob, err := sdcreds.Encrypt([]byte("x"), sdcreds.EncryptOptions{Key: sdcreds.IDNull, Name: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	writeCred(t, store, "pw", string(blob), 0o600)
	calls := 0
	runCreds = func(context.Context, []string) ([]byte, string, error) {
		calls++
		return []byte("v"), "", nil
	}
	s, err := Open(context.Background(), "systemd-creds:pw")
	if err != nil || string(s.Bytes()) != "v" || calls != 1 {
		t.Fatal(err, calls)
	}
}

// A user-scoped credential is not opened in system scope: it falls back.
func TestCredsScopedFallsBackToBinary(t *testing.T) {
	_, store := credEnv(t)
	geteuidSet(1000)
	blob, err := sdcreds.Encrypt([]byte("x"), sdcreds.EncryptOptions{
		Key: sdcreds.IDHostScoped, HostKey: testHostKey, Name: "pw",
		Scope: &sdcreds.Scope{UID: 1000, Username: "u", MachineID: [16]byte{1}},
	})
	if err != nil {
		t.Fatal(err)
	}
	writeCred(t, store, "pw", string(blob), 0o600)
	calls := 0
	runCreds = func(context.Context, []string) ([]byte, string, error) {
		calls++
		return []byte("v"), "", nil
	}
	s, err := Open(context.Background(), "systemd-creds:pw")
	if err != nil || string(s.Bytes()) != "v" || calls != 1 {
		t.Fatal(err, calls)
	}
}

// An unreadable host key (the usual case for a non-root caller) is not a
// verdict: the binary gets its turn.
func TestCredsHostKeyUnreadableFallsBack(t *testing.T) {
	_, store := credEnv(t)
	geteuidSet(0)
	hostKeySource = func() sdcreds.HostKeySource { return sdcreds.HostKeyFile{Path: store + "/absent"} }
	writeCred(t, store, "pw", string(sealHost(t, []byte("x"), "pw", testHostKey)), 0o600)
	runCreds = func(context.Context, []string) ([]byte, string, error) { return []byte("v"), "", nil }
	s, err := Open(context.Background(), "systemd-creds:pw")
	if err != nil || string(s.Bytes()) != "v" {
		t.Fatal(err)
	}
}

// The default host key source reads the fixed system path, never a path taken
// from the environment.
func TestHostKeySourceIsFixed(t *testing.T) {
	t.Setenv(sdcreds.HostSecretEnv, "/tmp/elsewhere")
	hk, ok := hostKeySource().(sdcreds.HostKeyFile)
	if !ok || hk.Path != sdcreds.DefaultHostSecretPath {
		t.Fatalf("%#v", hostKeySource())
	}
}

func TestReadCredFileRefusals(t *testing.T) {
	dir := t.TempDir()
	if _, err := readCredFile(dir); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("a directory: %v", err)
	}
	boom := errors.New("boom")
	oldStat, oldRead := statFile, readAll
	defer func() { statFile, readAll = oldStat, oldRead }()
	writeCred(t, dir, "ok", "x", 0o600)
	// A usable FileInfo beside the error: only the guard can refuse it.
	statFile = func(f *os.File) (os.FileInfo, error) { st, _ := f.Stat(); return st, boom }
	if _, err := readCredFile(dir + "/ok"); !errors.Is(err, boom) {
		t.Fatalf("fstat error: %v", err)
	}
	statFile = oldStat
	readAll = func(io.Reader) ([]byte, error) { return nil, boom }
	if _, err := readCredFile(dir + "/ok"); !errors.Is(err, boom) {
		t.Fatalf("read error: %v", err)
	}
	readAll = oldRead
	if _, err := readCredFile(dir + "/absent"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a missing file: %v", err)
	}
	if out, reason, err := decryptInProcess(context.Background(), dir+"/absent", "x"); out != nil || err != nil || !strings.Contains(reason, "could not be read") {
		t.Fatalf("%q %v", reason, err)
	}
	writeCred(t, dir, "big", strings.Repeat("a", maxCredFile+1), 0o600)
	if _, err := readCredFile(dir + "/big"); err == nil {
		t.Fatal("an oversized file was read")
	}
}

// FuzzInProcessCred feeds arbitrary file bytes to the in-process path: it must
// neither panic nor return plaintext for bytes that are not a credential sealed
// with the test key.
func FuzzInProcessCred(f *testing.F) {
	f.Add([]byte("ct"))
	f.Add(tpm2Blob())
	f.Add([]byte("AAAA\nBBBB\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		old := hostKeySource
		hostKeySource = func() sdcreds.HostKeySource { return testHostKey }
		defer func() { hostKeySource = old }()
		dir := t.TempDir()
		p := dir + "/pw"
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		out, reason, err := decryptInProcess(context.Background(), p, "pw")
		if out != nil && (err != nil || reason != "") {
			t.Fatal("plaintext with an error")
		}
		if err != nil && reason != "" {
			t.Fatal("verdict and fallback together")
		}
	})
}
