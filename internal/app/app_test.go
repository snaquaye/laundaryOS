package app_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/snaquaye/laundaryOS/internal/app"
	"github.com/snaquaye/laundaryOS/internal/platform/config"
	"github.com/snaquaye/laundaryOS/internal/testutil"
)

const ownerPassword = "OwnerPass2026"

type harness struct {
	t   *testing.T
	app *app.App
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	db := testutil.DB(t)
	testutil.Truncate(t, db, "audit_logs", "auth_sessions", "location_users", "user_roles", "users", "locations")
	cfg := config.Config{
		Env: "test", BodyLimitBytes: 1 << 20, RequestTimeout: 10 * time.Second,
		SessionIdleTimeout: time.Hour, SessionMaxAge: 12 * time.Hour, LoginRateLimit: 1000, BcryptCost: 4,
	}
	a := app.New(cfg, db, slog.New(slog.NewTextHandler(io.Discard, nil)))
	created, err := a.Staff.BootstrapOwner(context.Background(), "Owner One", "owner@laundry.test", ownerPassword)
	if err != nil || !created {
		t.Fatalf("bootstrap: %v %v", created, err)
	}
	return &harness{t: t, app: a}
}

type resp struct {
	Status int
	Body   map[string]any
	Raw    []byte
}

func (r resp) data() map[string]any {
	d, _ := r.Body["data"].(map[string]any)
	return d
}

func (r resp) list() []any {
	d, _ := r.Body["data"].([]any)
	return d
}

func (h *harness) do(method, path, token string, body any, headers ...string) resp {
	h.t.Helper()
	var rdr io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rdr = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, path, rdr)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	res, err := h.app.Fiber.Test(req)
	if err != nil {
		h.t.Fatalf("%s %s: %v", method, path, err)
	}
	raw, _ := io.ReadAll(res.Body)
	out := resp{Status: res.StatusCode, Raw: raw}
	_ = json.Unmarshal(raw, &out.Body)
	return out
}

func (h *harness) expect(r resp, status int) resp {
	h.t.Helper()
	if r.Status != status {
		h.t.Fatalf("want status %d, got %d: %s", status, r.Status, r.Raw)
	}
	return r
}

func (h *harness) login(email, password string) string {
	h.t.Helper()
	r := h.expect(h.do(http.MethodPost, "/api/v1/auth/login", "", map[string]any{"email": email, "password": password}), 200)
	return r.data()["accessToken"].(string)
}

// loginReady signs in and replaces the temporary password.
func (h *harness) loginReady(email, temp, final string) string {
	h.t.Helper()
	tok := h.login(email, temp)
	h.expect(h.do(http.MethodPost, "/api/v1/auth/change-password", tok,
		map[string]any{"currentPassword": temp, "newPassword": final}), 200)
	return tok
}

func (h *harness) createLocation(tok, name, code, typ string) string {
	h.t.Helper()
	r := h.expect(h.do(http.MethodPost, "/api/v1/locations", tok, map[string]any{"name": name, "code": code, "type": typ}), 201)
	return r.data()["id"].(string)
}

func (h *harness) createStaff(tok, name, email string, roles []string, locs []string) string {
	h.t.Helper()
	r := h.expect(h.do(http.MethodPost, "/api/v1/staff", tok, map[string]any{
		"fullName": name, "email": email, "temporaryPassword": "TempPass1234", "roles": roles, "locationIds": locs,
	}), 201)
	return r.data()["id"].(string)
}

func TestHealthAndReadiness(t *testing.T) {
	h := newHarness(t)
	h.expect(h.do(http.MethodGet, "/healthz", "", nil), 200)
	r := h.expect(h.do(http.MethodGet, "/readyz", "", nil), 200)
	if r.Body["status"] != "ok" {
		t.Fatalf("readyz: %s", r.Raw)
	}
	h.expect(h.do(http.MethodGet, "/api/v1/openapi.yaml", "", nil), 200)
}

func TestLoginAndTemporaryPasswordFlow(t *testing.T) {
	h := newHarness(t)

	// Wrong password and unknown email give the same generic 401 problem.
	for _, body := range []map[string]any{
		{"email": "owner@laundry.test", "password": "nope"},
		{"email": "ghost@laundry.test", "password": "nope"},
	} {
		r := h.expect(h.do(http.MethodPost, "/api/v1/auth/login", "", body), 401)
		if r.Body["type"] != "https://laundryos.app/problems/invalid-credentials" || r.Body["status"] != float64(401) {
			t.Fatalf("unexpected problem: %s", r.Raw)
		}
	}

	// Email is case-insensitive.
	tok := h.login("OWNER@laundry.test", ownerPassword)
	me := h.expect(h.do(http.MethodGet, "/api/v1/auth/me", tok, nil), 200).data()
	if me["mustChangePassword"] != true || me["allLocations"] != true {
		t.Fatalf("me: %v", me)
	}

	// A temporary password blocks everything but me/logout/change-password.
	r := h.expect(h.do(http.MethodGet, "/api/v1/staff", tok, nil), 403)
	if r.Body["type"] != "https://laundryos.app/problems/password-change-required" {
		t.Fatalf("unexpected problem: %s", r.Raw)
	}

	h.expect(h.do(http.MethodPost, "/api/v1/auth/change-password", tok,
		map[string]any{"currentPassword": ownerPassword, "newPassword": "short"}), 422)
	h.expect(h.do(http.MethodPost, "/api/v1/auth/change-password", tok,
		map[string]any{"currentPassword": ownerPassword, "newPassword": "NewOwnerPass2026"}), 200)
	h.expect(h.do(http.MethodGet, "/api/v1/staff", tok, nil), 200)

	// Logout revokes the token.
	h.expect(h.do(http.MethodPost, "/api/v1/auth/logout", tok, nil), 200)
	h.expect(h.do(http.MethodGet, "/api/v1/auth/me", tok, nil), 401)
	h.expect(h.do(http.MethodGet, "/api/v1/auth/me", "", nil), 401)
	h.expect(h.do(http.MethodGet, "/api/v1/auth/me", "los_garbage", nil), 401)

	h.login("owner@laundry.test", "NewOwnerPass2026")
}

func TestLocationAuthorization(t *testing.T) {
	h := newHarness(t)
	owner := h.loginReady("owner@laundry.test", ownerPassword, "OwnerPass2027")

	o1 := h.createLocation(owner, "Outlet One", "OUT1", "Outlet")
	o2 := h.createLocation(owner, "Outlet Two", "OUT2", "Outlet")
	fac := h.createLocation(owner, "Central Factory", "FAC", "Factory")

	h.expect(h.do(http.MethodPost, "/api/v1/locations", owner, map[string]any{"name": "Dup", "code": "out1", "type": "Outlet"}), 409)
	r := h.expect(h.do(http.MethodPost, "/api/v1/locations", owner, map[string]any{"name": "", "code": "bad code", "type": "Shop"}), 422)
	if errs, _ := r.Body["errors"].(map[string]any); len(errs) != 3 {
		t.Fatalf("expected 3 field errors: %s", r.Raw)
	}

	// Role/location compatibility is enforced.
	h.expect(h.do(http.MethodPost, "/api/v1/staff", owner, map[string]any{
		"fullName": "Wrong", "email": "wrong@laundry.test", "temporaryPassword": "TempPass1234",
		"roles": []string{"FactoryAttendant"}, "locationIds": []string{o1},
	}), 422)

	h.createStaff(owner, "Ada Attendant", "ada@laundry.test", []string{"OutletAttendant"}, []string{o1})
	h.createStaff(owner, "Mo Manager", "mo@laundry.test", []string{"OutletManager"}, []string{o1})
	h.createStaff(owner, "Bola Other", "bola@laundry.test", []string{"OutletAttendant"}, []string{o2})
	h.createStaff(owner, "Femi Factory", "femi@laundry.test", []string{"FactoryManager"}, []string{fac})
	h.expect(h.do(http.MethodPost, "/api/v1/staff", owner, map[string]any{
		"fullName": "Dup", "email": "ADA@laundry.test", "temporaryPassword": "TempPass1234",
		"roles": []string{"OutletAttendant"}, "locationIds": []string{o1},
	}), 409)

	ada := h.loginReady("ada@laundry.test", "TempPass1234", "AdaPass2026x")
	me := h.expect(h.do(http.MethodGet, "/api/v1/auth/me", ada, nil), 200).data()
	if al, _ := me["activeLocation"].(map[string]any); al == nil || al["id"] != o1 {
		t.Fatalf("attendant active location should default to OUT1: %v", me)
	}

	// Attendant only sees their outlet.
	list := h.expect(h.do(http.MethodGet, "/api/v1/locations", ada, nil), 200)
	if len(list.list()) != 1 || list.Body["meta"].(map[string]any)["totalItems"] != float64(1) {
		t.Fatalf("attendant should see one location: %s", list.Raw)
	}
	h.expect(h.do(http.MethodGet, "/api/v1/locations/"+o1, ada, nil), 200)
	h.expect(h.do(http.MethodGet, "/api/v1/locations/"+o2, ada, nil), 403)

	// Choosing another outlet's context is rejected; their own is accepted.
	h.expect(h.do(http.MethodGet, "/api/v1/auth/me", ada, nil, "X-Location-Id", o2), 403)
	h.expect(h.do(http.MethodGet, "/api/v1/auth/me", ada, nil, "X-Location-Id", o1), 200)
	h.expect(h.do(http.MethodGet, "/api/v1/auth/me", ada, nil, "X-Location-Id", "not-a-uuid"), 422)

	// Attendants cannot read staff, create locations or read audit.
	h.expect(h.do(http.MethodGet, "/api/v1/staff", ada, nil), 403)
	h.expect(h.do(http.MethodPost, "/api/v1/locations", ada, map[string]any{"name": "X", "code": "X1", "type": "Outlet"}), 403)
	h.expect(h.do(http.MethodGet, "/api/v1/audit-logs", ada, nil), 403)

	// Outlet manager sees only staff sharing their outlet.
	mo := h.loginReady("mo@laundry.test", "TempPass1234", "MoPass2026xx")
	staffList := h.expect(h.do(http.MethodGet, "/api/v1/staff?sortBy=email", mo, nil), 200).list()
	if len(staffList) != 2 {
		t.Fatalf("manager should see 2 staff at OUT1, got %d", len(staffList))
	}
	for _, s := range staffList {
		email := s.(map[string]any)["email"]
		if email != "ada@laundry.test" && email != "mo@laundry.test" {
			t.Fatalf("manager saw staff outside their outlet: %v", email)
		}
	}
	// Managers cannot manage staff in Milestone 1.
	h.expect(h.do(http.MethodPost, "/api/v1/staff", mo, map[string]any{
		"fullName": "X", "email": "x@laundry.test", "temporaryPassword": "TempPass1234",
		"roles": []string{"OutletAttendant"}, "locationIds": []string{o1},
	}), 403)

	// Owner can act in any active location.
	h.expect(h.do(http.MethodGet, "/api/v1/auth/me", owner, nil, "X-Location-Id", o2), 200)
	h.expect(h.do(http.MethodGet, "/api/v1/locations/"+fac, owner, nil), 200)

	// Deactivated locations drop out of a user's access.
	h.expect(h.do(http.MethodPatch, "/api/v1/locations/"+o1, owner, map[string]any{"isActive": false}), 422)
	h.expect(h.do(http.MethodPatch, "/api/v1/locations/"+o1, owner, map[string]any{"isActive": false, "reason": "Closed for renovation"}), 200)
	h.expect(h.do(http.MethodGet, "/api/v1/auth/me", ada, nil, "X-Location-Id", o1), 403)
}

func TestStaffLifecycleAndAudit(t *testing.T) {
	h := newHarness(t)
	owner := h.loginReady("owner@laundry.test", ownerPassword, "OwnerPass2027")
	o1 := h.createLocation(owner, "Outlet One", "OUT1", "Outlet")
	adaID := h.createStaff(owner, "Ada Attendant", "ada@laundry.test", []string{"OutletAttendant"}, []string{o1})
	ada := h.loginReady("ada@laundry.test", "TempPass1234", "AdaPass2026x")

	// Last-owner and self protections.
	me := h.expect(h.do(http.MethodGet, "/api/v1/auth/me", owner, nil), 200).data()
	ownerID := me["id"].(string)
	h.expect(h.do(http.MethodPost, "/api/v1/staff/"+ownerID+"/deactivate", owner, map[string]any{"reason": "test"}), 409)
	h.expect(h.do(http.MethodPut, "/api/v1/staff/"+ownerID+"/roles", owner, map[string]any{"roles": []string{"OutletManager"}}), 422)
	h.expect(h.do(http.MethodPut, "/api/v1/staff/"+ownerID+"/locations", owner, map[string]any{"locationIds": []string{o1}}), 200)
	h.expect(h.do(http.MethodPut, "/api/v1/staff/"+ownerID+"/roles", owner, map[string]any{"roles": []string{"OutletManager"}}), 409)

	// Deactivation requires a reason, revokes sessions and blocks login.
	h.expect(h.do(http.MethodPost, "/api/v1/staff/"+adaID+"/deactivate", owner, map[string]any{}), 422)
	st := h.expect(h.do(http.MethodPost, "/api/v1/staff/"+adaID+"/deactivate", owner, map[string]any{"reason": "Left the company"}), 200).data()
	if st["isActive"] != false {
		t.Fatalf("expected inactive: %v", st)
	}
	h.expect(h.do(http.MethodGet, "/api/v1/auth/me", ada, nil), 401)
	h.expect(h.do(http.MethodPost, "/api/v1/auth/login", "", map[string]any{"email": "ada@laundry.test", "password": "AdaPass2026x"}), 401)

	// Reactivate and reset password.
	h.expect(h.do(http.MethodPost, "/api/v1/staff/"+adaID+"/activate", owner, map[string]any{"reason": "Rehired"}), 200)
	h.expect(h.do(http.MethodPost, "/api/v1/staff/"+adaID+"/reset-password", owner, map[string]any{"temporaryPassword": "ResetPass2026"}), 200)
	ada = h.login("ada@laundry.test", "ResetPass2026")
	if h.expect(h.do(http.MethodGet, "/api/v1/auth/me", ada, nil), 200).data()["mustChangePassword"] != true {
		t.Fatal("reset must force a password change")
	}

	// Profile update and role change.
	up := h.expect(h.do(http.MethodPatch, "/api/v1/staff/"+adaID, owner, map[string]any{"fullName": "Ada A.", "phoneNumber": "+2348000000000"}), 200).data()
	if up["fullName"] != "Ada A." {
		t.Fatalf("update failed: %v", up)
	}
	roles := h.expect(h.do(http.MethodPut, "/api/v1/staff/"+adaID+"/roles", owner, map[string]any{"roles": []string{"OutletManager", "OutletAttendant"}}), 200).data()
	if rs := roles["roles"].([]any); len(rs) != 2 {
		t.Fatalf("roles: %v", roles)
	}
	h.expect(h.do(http.MethodPost, "/api/v1/staff", owner, map[string]any{"unknownField": true}), 422)

	// Audit trail records actor, entity and reason.
	logs := h.expect(h.do(http.MethodGet, "/api/v1/audit-logs?entityType=user&entityId="+adaID, owner, nil), 200).list()
	var found bool
	for _, l := range logs {
		e := l.(map[string]any)
		if e["action"] == "staff.deactivated" {
			found = true
			if e["reason"] != "Left the company" || e["userId"] != ownerID {
				t.Fatalf("audit entry incomplete: %v", e)
			}
		}
	}
	if !found {
		t.Fatalf("staff.deactivated not audited: %v", logs)
	}

	// Audit rows are append-only at the database level.
	if _, err := h.app.DB.ExecContext(context.Background(), `UPDATE audit_logs SET reason = 'tampered'`); err == nil {
		t.Fatal("audit_logs update should be rejected")
	}
}

func TestProblemDetailsShape(t *testing.T) {
	h := newHarness(t)
	r := h.expect(h.do(http.MethodGet, "/api/v1/nope", "", nil), 401)
	if r.Body["title"] != "Unauthorized" {
		t.Fatalf("%s", r.Raw)
	}
	r = h.expect(h.do(http.MethodGet, "/nope", "", nil), 404)
	if r.Body["type"] != "about:blank" || r.Body["status"] != float64(404) {
		t.Fatalf("%s", r.Raw)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewBufferString("{"))
	req.Header.Set("Content-Type", "application/json")
	res, _ := h.app.Fiber.Test(req)
	if res.StatusCode != 422 || res.Header.Get("Content-Type") != "application/problem+json" {
		t.Fatalf("malformed JSON should give a 422 problem, got %d %s", res.StatusCode, res.Header.Get("Content-Type"))
	}
}
