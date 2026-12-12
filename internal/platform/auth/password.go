package auth

import (
	"errors"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"
)

// PasswordHasher wraps golang.org/x/crypto/bcrypt (a maintained
// implementation, per spec 6.2).
type PasswordHasher struct{ Cost int }

func (h PasswordHasher) Hash(password string) (string, error) {
	cost := h.Cost
	if cost == 0 {
		cost = bcrypt.DefaultCost
	}
	b, err := bcrypt.GenerateFromPassword([]byte(password), cost)
	return string(b), err
}

// Verify reports whether password matches hash.
func (h PasswordHasher) Verify(hash, password string) bool {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}

// dummyHash is compared against when a login email does not exist so that
// response timing does not reveal which emails are registered.
var dummyHash, _ = bcrypt.GenerateFromPassword([]byte("laundryos-timing-equaliser"), bcrypt.DefaultCost)

func (h PasswordHasher) VerifyDummy(password string) {
	_ = bcrypt.CompareHashAndPassword(dummyHash, []byte(password))
}

const (
	MinPasswordLength = 10
	MaxPasswordLength = 72 // bcrypt input limit in bytes
)

// ValidatePassword applies the password policy: 10 to 72 bytes, at least one
// letter and one digit.
func ValidatePassword(pw string) error {
	if utf8.RuneCountInString(pw) < MinPasswordLength {
		return errors.New("must be at least 10 characters")
	}
	if len(pw) > MaxPasswordLength {
		return errors.New("must be at most 72 bytes")
	}
	var letter, digit bool
	for _, r := range pw {
		switch {
		case unicode.IsLetter(r):
			letter = true
		case unicode.IsDigit(r):
			digit = true
		}
	}
	if !letter || !digit {
		return errors.New("must contain at least one letter and one digit")
	}
	return nil
}
