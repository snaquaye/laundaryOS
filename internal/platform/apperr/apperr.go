// Package apperr defines transport-independent application errors. Use cases
// return these; the HTTP layer maps them to RFC 9457 Problem Details.
package apperr

import (
	"errors"
	"fmt"
)

type Kind int

const (
	KindInternal Kind = iota
	KindValidation
	KindUnauthorized
	KindForbidden
	KindNotFound
	KindConflict
	KindTooManyRequests
)

// Error is an application error with a kind, a stable machine code and a
// human-readable detail. Code is exposed as the problem "type" suffix.
type Error struct {
	Kind   Kind
	Code   string
	Detail string
	Fields map[string]string // field -> message, for validation errors
	Err    error             // wrapped cause, never shown to clients
}

func (e *Error) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("%s: %s: %v", e.Code, e.Detail, e.Err)
	}
	return e.Code + ": " + e.Detail
}

func (e *Error) Unwrap() error { return e.Err }

func newErr(k Kind, code, detail string) *Error { return &Error{Kind: k, Code: code, Detail: detail} }

func Validation(detail string, fields map[string]string) *Error {
	e := newErr(KindValidation, "validation-error", detail)
	e.Fields = fields
	return e
}
func Unauthorized(code, detail string) *Error { return newErr(KindUnauthorized, code, detail) }
func Forbidden(code, detail string) *Error    { return newErr(KindForbidden, code, detail) }
func NotFound(entity string) *Error {
	return newErr(KindNotFound, "not-found", entity+" not found")
}
func Conflict(code, detail string) *Error { return newErr(KindConflict, code, detail) }

// As extracts an *Error from err.
func As(err error) (*Error, bool) {
	var e *Error
	ok := errors.As(err, &e)
	return e, ok
}

// FieldErrors accumulates validation messages.
type FieldErrors map[string]string

func (f FieldErrors) Add(field, msg string) {
	if _, exists := f[field]; !exists {
		f[field] = msg
	}
}

// Err returns a validation error if any field failed, else nil.
func (f FieldErrors) Err() error {
	if len(f) == 0 {
		return nil
	}
	return Validation("One or more fields are invalid.", f)
}
