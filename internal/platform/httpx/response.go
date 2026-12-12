// Package httpx contains the Fiber transport conventions shared by every
// module: success envelopes, RFC 9457 problem details, pagination parsing,
// request decoding and middleware.
package httpx

import (
	"strconv"
	"strings"

	"github.com/gofiber/fiber/v3"
	"github.com/google/uuid"

	"github.com/snaquaye/laundaryOS/internal/platform/apperr"
)

// Envelope is the success body: {"data": ..., "message": "..."}.
type Envelope struct {
	Data    any    `json:"data"`
	Message string `json:"message,omitempty"`
	Meta    *Meta  `json:"meta,omitempty"`
}

// Meta carries pagination details for list responses.
type Meta struct {
	Page       int   `json:"page"`
	PageSize   int   `json:"pageSize"`
	TotalItems int64 `json:"totalItems"`
	TotalPages int64 `json:"totalPages"`
}

func OK(c fiber.Ctx, data any, message string) error {
	return c.Status(fiber.StatusOK).JSON(Envelope{Data: data, Message: message})
}

func Created(c fiber.Ctx, data any, message string) error {
	return c.Status(fiber.StatusCreated).JSON(Envelope{Data: data, Message: message})
}

func List(c fiber.Ctx, items any, p Page, total int64) error {
	pages := int64(0)
	if p.Size > 0 {
		pages = (total + int64(p.Size) - 1) / int64(p.Size)
	}
	return c.Status(fiber.StatusOK).JSON(Envelope{
		Data: items,
		Meta: &Meta{Page: p.Number, PageSize: p.Size, TotalItems: total, TotalPages: pages},
	})
}

// Page is the parsed pagination/sorting query (spec 7.1).
type Page struct {
	Number        int
	Size          int
	Search        string
	SortBy        string
	SortDirection string // asc | desc
}

func (p Page) Offset() int { return (p.Number - 1) * p.Size }

const (
	DefaultPageSize = 20
	MaxPageSize     = 100
)

// ParsePage reads page, pageSize, search, sortBy, sortDirection.
// allowedSort lists the sortBy values the endpoint supports; the first is the default.
func ParsePage(c fiber.Ctx, allowedSort ...string) (Page, error) {
	fe := apperr.FieldErrors{}
	p := Page{Number: 1, Size: DefaultPageSize, SortDirection: "asc"}
	if v := c.Query("page"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			fe.Add("page", "must be a positive integer")
		}
		p.Number = n
	}
	if v := c.Query("pageSize"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > MaxPageSize {
			fe.Add("pageSize", "must be between 1 and 100")
		}
		p.Size = n
	}
	p.Search = strings.TrimSpace(c.Query("search"))
	if len(p.Search) > 100 {
		fe.Add("search", "must be at most 100 characters")
	}
	if len(allowedSort) > 0 {
		p.SortBy = allowedSort[0]
	}
	if v := c.Query("sortBy"); v != "" {
		ok := false
		for _, s := range allowedSort {
			if s == v {
				ok = true
			}
		}
		if !ok {
			fe.Add("sortBy", "must be one of: "+strings.Join(allowedSort, ", "))
		}
		p.SortBy = v
	}
	if v := strings.ToLower(c.Query("sortDirection")); v != "" {
		if v != "asc" && v != "desc" {
			fe.Add("sortDirection", "must be asc or desc")
		}
		p.SortDirection = v
	}
	return p, fe.Err()
}

// PathUUID parses a UUID path parameter.
func PathUUID(c fiber.Ctx, name string) (uuid.UUID, error) {
	id, err := uuid.Parse(c.Params(name))
	if err != nil {
		return uuid.Nil, apperr.Validation("Invalid identifier.", map[string]string{name: "must be a UUID"})
	}
	return id, nil
}

// Decode parses a JSON body into out, rejecting malformed JSON and unknown fields.
func Decode(c fiber.Ctx, out any) error {
	if !strings.HasPrefix(strings.ToLower(c.Get(fiber.HeaderContentType)), fiber.MIMEApplicationJSON) {
		return apperr.Validation("Request body must be application/json.", nil)
	}
	if err := decodeStrict(c.Body(), out); err != nil {
		return apperr.Validation("Malformed JSON body: "+err.Error(), nil)
	}
	return nil
}
