package secretsource

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/go-authn/sdcreds"
	"github.com/go-authn/sdcreds/tpm2unseal"
)

// hostKeySource yields the host secret for in-process decryption. The path is
// fixed: HostKeyFile{} alone would honour $SYSTEMD_CREDENTIAL_SECRET, which the
// systemd-creds child never sees (it runs with an empty environment) and which a
// caller must not be able to redirect. A seam for the tests.
var hostKeySource = func() sdcreds.HostKeySource {
	return sdcreds.HostKeyFile{Path: sdcreds.DefaultHostSecretPath}
}

// tpm2Unsealer opens the TPM for tpm2 and host+tpm2 credentials, in pure Go:
// the kernel resource manager /dev/tpmrm0, the same device systemd-creds
// uses by default. A seam for the tests.
var tpm2Unsealer sdcreds.TPM2Unsealer = tpm2unseal.New("")

// ctxUnsealer bounds an unseal by ctx: a TPM read has no deadline, so a stuck
// device must not hold Open past its context. The abandoned unseal finishes (or
// fails) in its own goroutine and its secret is wiped there.
type ctxUnsealer struct {
	ctx context.Context
	u   sdcreds.TPM2Unsealer
}

func (c ctxUnsealer) Unseal(p *sdcreds.TPM2Params) ([]byte, error) {
	if err := c.ctx.Err(); err != nil {
		return nil, err
	}
	type result struct {
		b   []byte
		err error
	}
	ch := make(chan result, 1)
	go func() {
		b, err := c.u.Unseal(p)
		ch <- result{b, err}
	}()
	select {
	case r := <-ch:
		return r.b, r.err
	case <-c.ctx.Done():
		go func() {
			if r := <-ch; r.b != nil {
				clear(r.b)
			}
		}()
		return nil, c.ctx.Err()
	}
}

var errNullToBinary = errors.New("null-key credential: left to systemd-creds")

// Seams for the tests: a failing fstat or read cannot be provoked on a file.
var (
	statFile = func(f *os.File) (os.FileInfo, error) { return f.Stat() }
	readAll  = io.ReadAll
)

// maxCredFile bounds the bytes read from a credstore file: the armoured form of
// the largest credential sdcreds accepts, with generous room for line breaks.
const maxCredFile = sdcreds.EncryptedMax*2 + 4096

// decryptInProcess opens the credstore file at path with sdcreds, in pure Go.
// It handles host-key credentials in system scope. It returns exactly one of:
//   - the plaintext;
//   - fallback != "": the reason sdcreds cannot decide (no TPM reachable
//     in-process, a mode it does not open, the null key, a user scope, an
//     unreadable host key, an unknown format), so the caller may ask the
//     systemd-creds binary;
//   - err != nil with fallback == "": a verdict the binary would only repeat
//     (wrong key or tampered data, name mismatch, expired, null key refused,
//     too large, PCR state changed, a TPM key of another TPM, ctx done).
//
// TPM2 credentials (tpm2, host+tpm2, pinned SRK) are unsealed through
// tpm2Unsealer, bounded by ctx. Scoped credentials are not opened here: no scope
// is passed, so they fall back to the binary.
//
// No message holds secret bytes: sdcreds errors name only formats, ids and the
// embedded credential name.
func decryptInProcess(ctx context.Context, path, name string) (plain []byte, fallback string, err error) {
	raw, rerr := readCredFile(path)
	if rerr != nil {
		return nil, fmt.Sprintf("the file could not be read in-process (%v)", rerr), nil
	}
	if blob, uerr := sdcreds.Unarmor(raw); uerr == nil && len(blob) > 0 {
		raw = blob // base64 text, as `systemd-creds encrypt` writes it
	}
	out, _, derr := sdcreds.Decrypt(raw, sdcreds.DecryptOptions{
		HostKey: hostKeySource(),
		TPM2:    ctxUnsealer{ctx, tpm2Unsealer},
		Name:    &name,
		// The null-key policy reads $SYSTEMD_FIRST_BOOT, which the binary
		// (empty environment) never sees: let the binary decide.
		NullPolicy: func() error { return errNullToBinary },
	})
	if derr == nil {
		if len(out) > MaxSize {
			clear(out)
			return nil, "", fmt.Errorf("%w: credential %q is longer than %d bytes", ErrTooLarge, name, MaxSize)
		}
		return out, "", nil
	}
	var um *sdcreds.UnsupportedModeError
	switch {
	case errors.Is(derr, errNullToBinary):
		return nil, "sealed with the null key, whose boot policy only the binary applies", nil
	case errors.Is(derr, context.Canceled), errors.Is(derr, context.DeadlineExceeded):
		return nil, "", fmt.Errorf("%w: credential %s: %v", ErrUnavailable, path, derr)
	case errors.Is(derr, sdcreds.ErrAuth):
		return nil, "", fmt.Errorf("%w: credential %s did not authenticate with this host's or TPM's key: it was sealed on another machine, with another host key or TPM, or the file was altered; the credential may need re-sealing: run `systemd-creds encrypt` again from a copy of the secret", ErrUnavailable, path)
	case errors.Is(derr, sdcreds.ErrNameMismatch), errors.Is(derr, sdcreds.ErrExpired), errors.Is(derr, sdcreds.ErrNullRefused), errors.Is(derr, sdcreds.ErrTooLarge),
		errors.Is(derr, sdcreds.ErrPCRChanged), errors.Is(derr, sdcreds.ErrTPM2Key):
		// A changed PCR state or a key of another TPM: the binary would only repeat it.
		return nil, "", fmt.Errorf("%w: credential %s: %v", ErrUnavailable, path, derr)
	case errors.Is(derr, sdcreds.ErrTPM2Unavailable):
		return nil, "sealed with TPM2, and no TPM could be opened in-process", nil
	case errors.As(derr, &um) && um.Known:
		return nil, fmt.Sprintf("sealed with a mode sdcreds does not open (%v)", um), nil
	case errors.Is(derr, sdcreds.ErrScope):
		return nil, "scoped to a user, which sdcreds cannot open without that user's context", nil
	}
	return nil, fmt.Sprintf("sdcreds could not open it (%v)", derr), nil
}

// readCredFile reads a regular file of at most maxCredFile bytes.
func readCredFile(path string) ([]byte, error) {
	f, err := openNoFollow(path) // no link, and a FIFO swapped in cannot block
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := statFile(f)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	b, err := readAll(io.LimitReader(f, maxCredFile+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxCredFile {
		return nil, errors.New("file too large")
	}
	return b, nil
}
