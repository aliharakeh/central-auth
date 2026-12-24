package password

import (
	"context"
	"strings"
	"testing"
)

func TestHashAndVerify(t *testing.T) {
	ctx := context.Background()
	a, err := Hash(ctx, "correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := Hash(ctx, "correct horse battery")
	if a == b {
		t.Error("salt is not random")
	}
	if !strings.HasPrefix(a, "$argon2id$v=19$m=65536,t=3,p=1$") {
		t.Errorf("unexpected format %s", a)
	}
	if ok, err := Verify(ctx, "correct horse battery", a); !ok || err != nil {
		t.Error("right password refused", err)
	}
	if ok, _ := Verify(ctx, "correct horse batterY", a); ok {
		t.Error("wrong password accepted")
	}
	for _, bad := range []string{"", "x", "$argon2id$v=19$m=65536,t=0,p=1$YQ$YQ", "$argon2id$v=19$m=8,t=1,p=1$YQ$"} {
		if ok, err := Verify(ctx, "", bad); ok || err == nil {
			t.Errorf("malformed hash %q not refused", bad)
		}
	}
}

func TestCheck(t *testing.T) {
	for _, bad := range []string{"short", "passwordpassword", "aaaaaaaaaaaaaaaaaaaa", "abcdefgabcdefgabcdefg", "1234567890123456",
		"margaret-smith-2026", strings.Repeat("long pass ", 20), "bad\xffutf8 bad utf8 bad"} {
		if Check("margaret-smith", bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	for _, good := range []string{"violet tractor lemon sky", "épée-château-dix-neuf", Temporary()} {
		if err := Check("margaret-smith", good); err != nil {
			t.Errorf("%q refused: %v", good, err)
		}
	}
}
