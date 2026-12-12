package auth

import (
	"slices"
	"testing"

	"github.com/google/uuid"
)

func TestPermissionsFor(t *testing.T) {
	got := PermissionsFor([]Role{RoleOutletManager, RoleOutletAttendant})
	if !slices.Contains(got, PermStaffRead) || slices.Contains(got, PermStaffManage) {
		t.Fatalf("unexpected outlet manager permissions: %v", got)
	}
	if !slices.IsSorted(got) {
		t.Fatalf("not sorted: %v", got)
	}
	owner := PermissionsFor([]Role{RoleOwner})
	if !slices.Contains(owner, PermAllLocations) {
		t.Fatalf("owner must see all locations")
	}
	for _, r := range AllRoles {
		if r != RoleOwner && slices.Contains(PermissionsFor([]Role{r}), PermAllLocations) {
			t.Errorf("%s must not see all locations", r)
		}
	}
}

func TestPrincipalLocationScope(t *testing.T) {
	a, b := uuid.New(), uuid.New()
	p := &Principal{
		Roles:       []Role{RoleOutletAttendant},
		Permissions: PermissionsFor([]Role{RoleOutletAttendant}),
		Locations:   []LocationAccess{{ID: a, IsPrimary: true}},
	}
	if !p.CanAccessLocation(a) || p.CanAccessLocation(b) {
		t.Fatal("attendant must only access assigned outlet")
	}
	if d := p.DefaultLocation(); d == nil || d.ID != a {
		t.Fatal("default location should be the primary one")
	}
	owner := &Principal{Permissions: PermissionsFor([]Role{RoleOwner})}
	if !owner.CanAccessLocation(b) {
		t.Fatal("owner should access every location")
	}
}

func TestPasswordPolicyAndHashing(t *testing.T) {
	for _, bad := range []string{"short1", "onlyletterslong", "1234567890123", string(make([]byte, 80))} {
		if ValidatePassword(bad) == nil {
			t.Errorf("expected %q to be rejected", bad)
		}
	}
	if err := ValidatePassword("Laundry2026!"); err != nil {
		t.Fatal(err)
	}
	h := PasswordHasher{Cost: 10}
	hash, err := h.Hash("Laundry2026!")
	if err != nil {
		t.Fatal(err)
	}
	if !h.Verify(hash, "Laundry2026!") || h.Verify(hash, "laundry2026!") {
		t.Fatal("verify mismatch")
	}
}

func TestSessionToken(t *testing.T) {
	tok, hash, err := NewSessionToken()
	if err != nil {
		t.Fatal(err)
	}
	if !LooksLikeToken(tok) {
		t.Fatalf("bad token shape %q", tok)
	}
	if string(HashToken(tok)) != string(hash) {
		t.Fatal("hash mismatch")
	}
	tok2, _, _ := NewSessionToken()
	if tok == tok2 {
		t.Fatal("tokens must be unique")
	}
}
