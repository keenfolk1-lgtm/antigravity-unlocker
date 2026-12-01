package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"
)

var (
	ErrUpdateBadSHA256    = errors.New("update binary SHA-256 mismatch")
	ErrUpdateBadSignature = errors.New("update binary ECDSA P-256 signature verification failed")
	ErrUpdateHealthFailed = errors.New("updated binary healthcheck failed within rollback window")
)

// SelfUpdateOptions configures verified binary replacement and 5-second rollback protection.
type SelfUpdateOptions struct {
	CurrentExePath string
	NewExePath     string
	ExpectedSHA256 string
	SignatureRaw   []byte
	PubKeyB64      string
	HealthcheckFn  func(ctx context.Context, binaryPath string) error
	RollbackGrace  time.Duration
}

// SelfUpdateResult describes the outcome of ApplyUpdateWithHealthcheckRollback.
type SelfUpdateResult struct {
	Applied    bool   `json:"applied"`
	RolledBack bool   `json:"rolled_back"`
	SHA256     string `json:"sha256"`
	OldBackup  string `json:"old_backup,omitempty"`
}

// ComputeFileSHA256 returns the lowercase hex SHA-256 digest of filePath.
func ComputeFileSHA256(filePath string) (string, [32]byte, error) {
	var zero [32]byte
	f, err := os.Open(filePath)
	if err != nil {
		return "", zero, err
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", zero, err
	}
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return hex.EncodeToString(sum[:]), sum, nil
}

// VerifySignedUpdateBinary verifies both the expected SHA-256 digest and an ECDSA-P256 signature
// (64-byte IEEE P1363 R||S or ASN.1 DER) over the raw 32-byte SHA-256 digest of binaryPath.
func VerifySignedUpdateBinary(binaryPath, expectedSHA256Hex string, sigRaw []byte, pubKeyB64 string) (string, error) {
	wantHex := strings.ToLower(strings.TrimSpace(expectedSHA256Hex))
	if len(wantHex) != 64 {
		return "", fmt.Errorf("%w: expected 64 hex chars, got %d", ErrUpdateBadSHA256, len(wantHex))
	}
	gotHex, digest, err := ComputeFileSHA256(binaryPath)
	if err != nil {
		return "", err
	}
	if gotHex != wantHex {
		return gotHex, fmt.Errorf("%w: got %s want %s", ErrUpdateBadSHA256, gotHex, wantHex)
	}

	pubStr := strings.TrimSpace(pubKeyB64)
	if pubStr == "" {
		pubStr = DefaultManifestPubKeyB64
	}
	pubBlob, err := base64.StdEncoding.DecodeString(pubStr)
	if err != nil {
		return gotHex, fmt.Errorf("decode update public key: %w", err)
	}
	pubKey, err := DecodeCNGECDSA256PublicKey(pubBlob)
	if err != nil {
		return gotHex, err
	}

	if len(sigRaw) == 64 {
		r := new(big.Int).SetBytes(sigRaw[:32])
		s := new(big.Int).SetBytes(sigRaw[32:64])
		if r.Sign() > 0 && s.Sign() > 0 && ecdsa.Verify(pubKey, digest[:], r, s) {
			return gotHex, nil
		}
		return gotHex, ErrUpdateBadSignature
	}
	if len(sigRaw) > 0 && ecdsa.VerifyASN1(pubKey, digest[:], sigRaw) {
		return gotHex, nil
	}
	return gotHex, ErrUpdateBadSignature
}

// ApplyUpdateWithHealthcheckRollback verifies NewExePath, swaps CurrentExePath -> .old,
// installs NewExePath, and runs HealthcheckFn bounded by RollbackGrace (default 5s),
// automatically restoring .old on failure or timeout.
func ApplyUpdateWithHealthcheckRollback(opts SelfUpdateOptions) (SelfUpdateResult, error) {
	var res SelfUpdateResult
	cur := strings.TrimSpace(opts.CurrentExePath)
	staged := strings.TrimSpace(opts.NewExePath)
	if cur == "" || staged == "" {
		return res, errors.New("CurrentExePath and NewExePath are required")
	}
	sumHex, err := VerifySignedUpdateBinary(staged, opts.ExpectedSHA256, opts.SignatureRaw, opts.PubKeyB64)
	res.SHA256 = sumHex
	if err != nil {
		return res, err
	}

	oldPath := cur + ".old"
	_ = os.Remove(oldPath)
	if _, statErr := os.Stat(cur); statErr == nil {
		if err := os.Rename(cur, oldPath); err != nil {
			return res, fmt.Errorf("move current binary to .old: %w", err)
		}
		res.OldBackup = oldPath
	}

	if err := moveOrCopyFile(staged, cur); err != nil {
		if res.OldBackup != "" {
			_ = os.Rename(res.OldBackup, cur)
			res.RolledBack = true
		}
		return res, fmt.Errorf("install staged binary: %w", err)
	}

	grace := opts.RollbackGrace
	if grace <= 0 {
		grace = 5 * time.Second
	}
	if opts.HealthcheckFn != nil {
		ctx, cancel := context.WithTimeout(context.Background(), grace)
		defer cancel()
		errCh := make(chan error, 1)
		go func() {
			errCh <- opts.HealthcheckFn(ctx, cur)
		}()
		var hcErr error
		select {
		case hcErr = <-errCh:
		case <-ctx.Done():
			hcErr = ctx.Err()
		}
		if hcErr != nil {
			failedPath := cur + ".failed"
			_ = os.Remove(failedPath)
			if rErr := os.Rename(cur, failedPath); rErr != nil {
				_ = os.Remove(cur)
			}
			if res.OldBackup != "" {
				if restErr := os.Rename(res.OldBackup, cur); restErr == nil {
					res.RolledBack = true
				}
			}
			_ = os.Remove(failedPath)
			return res, fmt.Errorf("%w: %v", ErrUpdateHealthFailed, hcErr)
		}
	}

	res.Applied = true
	if res.OldBackup != "" {
		_ = os.Remove(res.OldBackup)
	}
	return res, nil
}

// CleanupStaleOldBinary removes leftover .old / .failed update artifacts next to exePath.
func CleanupStaleOldBinary(exePath string) {
	clean := strings.TrimSpace(exePath)
	if clean == "" {
		return
	}
	_ = os.Remove(clean + ".old")
	_ = os.Remove(clean + ".failed")
}

func moveOrCopyFile(src, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0755); err != nil {
		return err
	}
	if err := os.Rename(src, dst); err == nil {
		return nil
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	info, _ := in.Stat()
	mode := os.FileMode(0755)
	if info != nil && info.Mode() != 0 {
		mode = info.Mode()
	}
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	_ = os.Remove(src)
	return nil
}
