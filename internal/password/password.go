// Package password hashes passwords with salted Argon2id and checks new ones.
package password

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

const (
	memoryKiB = 64 * 1024
	passes    = 3
	threads   = 1
	saltLen   = 16
	keyLen    = 32

	MinLength = 15
	MaxLength = 128
)

//go:embed common.txt
var commonList string

var common = func() map[string]bool {
	m := map[string]bool{}
	for _, l := range strings.Fields(commonList) {
		m[l] = true
	}
	return m
}()

// At most two hashes run at once, which caps memory at about 128 MiB.
var slots = make(chan struct{}, 2)

func derive(ctx context.Context, pw string, salt []byte, t, m uint32, p uint8, n uint32) ([]byte, error) {
	select {
	case slots <- struct{}{}:
		defer func() { <-slots }()
		return argon2.IDKey([]byte(pw), salt, t, m, p, n), nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Hash returns a self-describing Argon2id hash with a fresh random salt.
func Hash(ctx context.Context, pw string) (string, error) {
	salt := make([]byte, saltLen)
	rand.Read(salt)
	key, err := derive(ctx, pw, salt, passes, memoryKiB, threads, keyLen)
	if err != nil {
		return "", err
	}
	b64 := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, memoryKiB, passes, threads,
		b64.EncodeToString(salt), b64.EncodeToString(key)), nil
}

// Verify compares pw with an encoded hash in constant time.
func Verify(ctx context.Context, pw, encoded string) (bool, error) {
	errFormat := errors.New("malformed password hash")
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" || parts[2] != fmt.Sprintf("v=%d", argon2.Version) {
		return false, errFormat
	}
	var m, t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil || t == 0 || p == 0 {
		return false, errFormat
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(parts[4])
	want, err2 := base64.RawStdEncoding.DecodeString(parts[5])
	if err1 != nil || err2 != nil || len(want) == 0 {
		return false, errFormat
	}
	got, err := derive(ctx, pw, salt, t, m, p, uint32(len(want)))
	if err != nil {
		return false, err
	}
	return subtle.ConstantTimeCompare(got, want) == 1, nil
}

// Check reports why pw is not acceptable as a new password.
func Check(username, pw string) error {
	n := utf8.RuneCountInString(pw)
	switch {
	case !utf8.ValidString(pw):
		return errors.New("The password contains invalid characters.")
	case n < MinLength:
		return fmt.Errorf("Use at least %d characters. A few unrelated words work well.", MinLength)
	case n > MaxLength:
		return fmt.Errorf("Use at most %d characters.", MaxLength)
	}
	low := strings.ToLower(pw)
	distinct := map[rune]bool{}
	for _, r := range low {
		distinct[r] = true
	}
	if common[low] || common[strings.TrimRight(low, "0123456789!?.*#$ ")] || len(distinct) < 6 || repeats(low) {
		return errors.New("This password is too common or repetitive. Choose something less predictable.")
	}
	if rest := strings.ReplaceAll(low, strings.ToLower(username), ""); rest != low && utf8.RuneCountInString(rest) < 10 {
		return errors.New("The password is too similar to the username.")
	}
	return nil
}

// repeats reports whether s is a short block written over and over.
func repeats(s string) bool {
	for n := 1; n <= len(s)/2; n++ {
		if strings.HasPrefix(strings.Repeat(s[:n], len(s)/n+1), s) {
			return true
		}
	}
	return false
}

// Temporary returns a random 100-bit password that is easy to type.
func Temporary() string {
	t := strings.ToLower(rand.Text())
	return t[0:5] + "-" + t[5:10] + "-" + t[10:15] + "-" + t[15:20]
}
