//go:build unix

package secretsource

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/go-authn/sdcreds"
)

// fakeTPM is a TPM2Unsealer that records what it was asked and answers err.
type fakeTPM struct {
	err   error
	calls int
	got   *sdcreds.TPM2Params
}

func (f *fakeTPM) Unseal(p *sdcreds.TPM2Params) ([]byte, error) {
	f.calls++
	f.got = p
	return nil, f.err
}

var idHostTPM2 = sdcreds.KeyID{0x93, 0xa8, 0x94, 0x09, 0x48, 0x74, 0x44, 0x90, 0x90, 0xca, 0xf2, 0xfc, 0x93, 0xca, 0xb5, 0x53}

func pad8(b []byte) []byte {
	for len(b)%8 != 0 {
		b = append(b, 0)
	}
	return b
}

// wellFormedTPM2 lays out a host+tpm2 credential as systemd does (header, IV,
// TPM2 header with blob and policy digest, metadata, tag). The ciphertext is not
// real: only the TPM2 step is exercised.
func wellFormedTPM2() []byte {
	b := append([]byte(nil), idHostTPM2[:]...)
	for _, v := range []uint32{32, 1, 12, 16} {
		b = binary.LittleEndian.AppendUint32(b, v)
	}
	b = pad8(append(b, make([]byte, 12)...))
	b = binary.LittleEndian.AppendUint64(b, 0x81)
	b = binary.LittleEndian.AppendUint16(b, 0x000B)
	b = binary.LittleEndian.AppendUint16(b, 1)
	b = binary.LittleEndian.AppendUint32(b, 4)
	b = binary.LittleEndian.AppendUint32(b, 32)
	b = pad8(append(append(b, []byte("blob")...), make([]byte, 32)...))
	return append(b, make([]byte, 24+16)...)
}

// A TPM2 credential is handed to the TPM2 unsealer, in-process.
func TestCredsTPM2ReachesTheUnsealer(t *testing.T) {
	_, store := credEnv(t)
	geteuidSet(0)
	writeCred(t, store, "pw", string(wellFormedTPM2()), 0o600)
	f := &fakeTPM{err: sdcreds.ErrPCRChanged}
	tpm2Unsealer = f
	_, err := Open(context.Background(), "systemd-creds:pw")
	if f.calls != 1 || f.got == nil || f.got.PCRMask != 0x81 || string(f.got.Blob) != "blob" {
		t.Fatalf("unsealer calls=%d got=%+v", f.calls, f.got)
	}
	if !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "PCR state changed") {
		t.Fatalf("got %v", err)
	}
}

// A changed PCR state or a foreign TPM key is a verdict: the binary is not run.
func TestCredsTPM2VerdictsSkipTheBinary(t *testing.T) {
	for _, terr := range []error{sdcreds.ErrPCRChanged, sdcreds.ErrTPM2Key} {
		t.Run(fmt.Sprint(terr), func(t *testing.T) {
			_, store := credEnv(t) // runCreds fails the test if it runs
			geteuidSet(0)
			writeCred(t, store, "pw", string(wellFormedTPM2()), 0o600)
			tpm2Unsealer = &fakeTPM{err: terr}
			if _, err := Open(context.Background(), "systemd-creds:pw"); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

// With no TPM reachable in-process, the binary (other TCTIs) is still asked.
func TestCredsTPM2NoDeviceFallsBackToBinary(t *testing.T) {
	_, store := credEnv(t)
	geteuidSet(0)
	writeCred(t, store, "pw", string(wellFormedTPM2()), 0o600)
	f := &fakeTPM{err: fmt.Errorf("%w: no device", sdcreds.ErrTPM2Unavailable)}
	tpm2Unsealer = f
	runCreds = func(context.Context, []string) ([]byte, string, error) {
		return []byte("from-binary"), "", nil
	}
	s, err := Open(context.Background(), "systemd-creds:pw")
	if err != nil || string(s.Bytes()) != "from-binary" || f.calls != 1 {
		t.Fatalf("err=%v calls=%d", err, f.calls)
	}
}

// A mode sdcreds still refuses (PIN, public key, pcrlock) falls back to the binary.
func TestCredsTPM2UnsupportedModeFallsBackToBinary(t *testing.T) {
	_, store := credEnv(t)
	geteuidSet(0)
	b := wellFormedTPM2()
	copy(b, []byte{0xfa, 0xf7, 0xeb, 0x93, 0x41, 0xe3, 0x41, 0x2c, 0xa1, 0xa4, 0x36, 0xf9, 0x5a, 0x29, 0x36, 0x2f}) // tpm2+public-key
	writeCred(t, store, "pw", string(b), 0o600)
	f := &fakeTPM{err: errors.New("must not be asked")}
	tpm2Unsealer = f
	runCreds = func(context.Context, []string) ([]byte, string, error) {
		return []byte("from-binary"), "", nil
	}
	s, err := Open(context.Background(), "systemd-creds:pw")
	if err != nil || string(s.Bytes()) != "from-binary" || f.calls != 0 {
		t.Fatalf("err=%v calls=%d", err, f.calls)
	}
}

// blockingTPM never answers until released: a stuck TPM device.
type blockingTPM struct{ release chan struct{} }

func (b blockingTPM) Unseal(*sdcreds.TPM2Params) ([]byte, error) {
	<-b.release
	return []byte("late-secret"), nil
}

// A stuck TPM does not hold Open past its context, and the binary is not run.
func TestCredsTPM2StuckDeviceHonoursContext(t *testing.T) {
	_, store := credEnv(t)
	geteuidSet(0)
	writeCred(t, store, "pw", string(wellFormedTPM2()), 0o600)
	b := blockingTPM{make(chan struct{})}
	defer close(b.release)
	tpm2Unsealer = b
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := Open(ctx, "systemd-creds:pw"); done <- err }()
	select {
	case err := <-done:
		if !errors.Is(err, ErrUnavailable) || !errors.Is(err, context.DeadlineExceeded) && !strings.Contains(err.Error(), "deadline") {
			t.Fatalf("got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Open ignored its context")
	}
}

// An already-cancelled context never reaches the TPM.
func TestCredsTPM2CancelledContextSkipsTheTPM(t *testing.T) {
	_, store := credEnv(t)
	geteuidSet(0)
	writeCred(t, store, "pw", string(wellFormedTPM2()), 0o600)
	asked := make(chan struct{}, 1)
	tpm2Unsealer = askedTPM{asked}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Open(ctx, "systemd-creds:pw"); err == nil {
		t.Fatal("a cancelled context opened the credential")
	}
	select {
	case <-asked:
		t.Fatal("the TPM was asked with a cancelled context")
	case <-time.After(200 * time.Millisecond):
	}
}

// askedTPM signals every call.
type askedTPM struct{ ch chan struct{} }

func (a askedTPM) Unseal(*sdcreds.TPM2Params) ([]byte, error) {
	a.ch <- struct{}{}
	return nil, sdcreds.ErrPCRChanged
}

// ctxUnsealer with a done context returns its error and never calls the TPM.
func TestCtxUnsealerDoneContextSkipsTheTPM(t *testing.T) {
	asked := make(chan struct{}, 1)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	b, err := ctxUnsealer{ctx, askedTPM{asked}}.Unseal(&sdcreds.TPM2Params{})
	if b != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("got %q, %v", b, err)
	}
	select {
	case <-asked:
		t.Fatal("the TPM was asked with a cancelled context")
	case <-time.After(200 * time.Millisecond):
	}
}
