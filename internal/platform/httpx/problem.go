package httpx

import (
	"errors"
	"log/slog"
	"net/http"

	"github.com/gofiber/fiber/v3"

	"github.com/snaquaye/laundaryOS/internal/platform/apperr"
)

// ProblemTypeBase prefixes problem "type" URIs. They are identifiers, not
// necessarily resolvable URLs.
const ProblemTypeBase = "https://laundryos.app/problems/"

// Problem is an RFC 9457 problem details body.
type Problem struct {
	Type      string            `json:"type"`
	Title     string            `json:"title"`
	Status    int               `json:"status"`
	Detail    string            `json:"detail,omitempty"`
	Instance  string            `json:"instance,omitempty"`
	RequestID string            `json:"requestId,omitempty"`
	Errors    map[string]string `json:"errors,omitempty"`
}

var kindStatus = map[apperr.Kind]int{
	apperr.KindValidation:      fiber.StatusUnprocessableEntity,
	apperr.KindUnauthorized:    fiber.StatusUnauthorized,
	apperr.KindForbidden:       fiber.StatusForbidden,
	apperr.KindNotFound:        fiber.StatusNotFound,
	apperr.KindConflict:        fiber.StatusConflict,
	apperr.KindTooManyRequests: fiber.StatusTooManyRequests,
}

// ErrorHandler converts any returned error into a problem response.
func ErrorHandler(logger *slog.Logger) fiber.ErrorHandler {
	return func(c fiber.Ctx, err error) error {
		p := Problem{Instance: c.Path(), RequestID: RequestID(c)}

		var fe *fiber.Error
		switch ae, ok := apperr.As(err); {
		case ok && ae.Kind != apperr.KindInternal:
			p.Status = kindStatus[ae.Kind]
			p.Type = ProblemTypeBase + ae.Code
			p.Title = statusTitle(p.Status)
			p.Detail = ae.Detail
			p.Errors = ae.Fields
		case errors.As(err, &fe):
			p.Status = fe.Code
			p.Type = "about:blank"
			p.Title = statusTitle(fe.Code)
			if fe.Code < 500 {
				p.Detail = fe.Message
			}
		default:
			p.Status = fiber.StatusInternalServerError
			p.Type = "about:blank"
			p.Title = statusTitle(p.Status)
			p.Detail = "An unexpected error occurred."
		}
		if p.Status >= 500 {
			logger.ErrorContext(c.Context(), "request failed",
				"request_id", p.RequestID, "method", c.Method(), "path", c.Path(), "error", err.Error())
		}
		c.Set(fiber.HeaderContentType, "application/problem+json")
		return c.Status(p.Status).JSON(p, "application/problem+json")
	}
}

func statusTitle(code int) string {
	if t := http.StatusText(code); t != "" {
		return t
	}
	return "Error"
}
