// Package audit records who changed what (spec 6.2 audit_logs, BR-20).
// Entries are written through the request's transaction when one is active,
// so an audit row is committed if and only if the change it describes is.
package audit

import (
	"context"
	"encoding/json"
	"time"

	"github.com/google/uuid"
	"liteorm.org"
	"liteorm.org/query"

	"github.com/snaquaye/laundaryOS/internal/platform/auth"
	"github.com/snaquaye/laundaryOS/internal/platform/database"
)

// Entry describes one auditable action.
type Entry struct {
	Action     string // e.g. "staff.deactivated"
	EntityType string // e.g. "user"
	EntityID   *uuid.UUID
	Old        any
	New        any
	Reason     string
	// LocationID overrides the principal's active location when the action
	// concerns a specific location.
	LocationID *uuid.UUID
	// ActorID is used when there is no principal in ctx (e.g. login).
	ActorID *uuid.UUID
}

// Recorder writes audit entries.
type Recorder interface {
	Record(ctx context.Context, e Entry) error
}

type row struct {
	ID         uuid.UUID       `db:"id" orm:"id,pk"`
	UserID     *uuid.UUID      `db:"user_id"`
	LocationID *uuid.UUID      `db:"location_id"`
	Action     string          `db:"action"`
	EntityType string          `db:"entity_type"`
	EntityID   *uuid.UUID      `db:"entity_id"`
	OldValues  json.RawMessage `db:"old_values"`
	NewValues  json.RawMessage `db:"new_values"`
	Reason     *string         `db:"reason"`
	RequestID  *string         `db:"request_id"`
	IPAddress  *string         `db:"ip_address"`
	CreatedAt  time.Time       `db:"created_at"`
}

func (row) TableName() string { return "audit_logs" }

// Store is the PostgreSQL implementation of Recorder and the audit reader.
type Store struct{ DB *liteorm.DB }

func (s *Store) Record(ctx context.Context, e Entry) error {
	r := row{
		ID:         uuid.Must(uuid.NewV7()),
		Action:     e.Action,
		EntityType: e.EntityType,
		EntityID:   e.EntityID,
		LocationID: e.LocationID,
		UserID:     e.ActorID,
		CreatedAt:  time.Now().UTC(),
	}
	if p := auth.FromContext(ctx); p != nil {
		if r.UserID == nil {
			r.UserID = &p.UserID
		}
		if r.LocationID == nil && p.ActiveLocation != nil {
			id := p.ActiveLocation.ID
			r.LocationID = &id
		}
		if p.RequestID != "" {
			r.RequestID = &p.RequestID
		}
		if p.ClientIP != "" {
			r.IPAddress = &p.ClientIP
		}
	}
	if e.Reason != "" {
		r.Reason = &e.Reason
	}
	var err error
	if r.OldValues, err = marshal(e.Old); err != nil {
		return err
	}
	if r.NewValues, err = marshal(e.New); err != nil {
		return err
	}
	return query.NewRepo[row](database.Session(ctx, s.DB)).Insert(ctx, &r)
}

func marshal(v any) (json.RawMessage, error) {
	if v == nil {
		return nil, nil
	}
	return json.Marshal(v)
}

// LogEntry is the read model exposed by the API.
type LogEntry struct {
	ID         uuid.UUID       `json:"id"`
	UserID     *uuid.UUID      `json:"userId"`
	LocationID *uuid.UUID      `json:"locationId"`
	Action     string          `json:"action"`
	EntityType string          `json:"entityType"`
	EntityID   *uuid.UUID      `json:"entityId"`
	OldValues  json.RawMessage `json:"oldValues"`
	NewValues  json.RawMessage `json:"newValues"`
	Reason     *string         `json:"reason"`
	RequestID  *string         `json:"requestId"`
	CreatedAt  time.Time       `json:"createdAt"`
}

// Filter narrows audit queries.
type Filter struct {
	EntityType string
	EntityID   *uuid.UUID
	UserID     *uuid.UUID
	Limit      int
	Offset     int
}

// List returns audit entries newest first and the total match count.
func (s *Store) List(ctx context.Context, f Filter) ([]LogEntry, int64, error) {
	q := query.Select[row](database.Session(ctx, s.DB))
	if f.EntityType != "" {
		q = q.Filter(query.Col[string]("entity_type").Eq(f.EntityType))
	}
	if f.EntityID != nil {
		q = q.Filter(query.Col[uuid.UUID]("entity_id").Eq(*f.EntityID))
	}
	if f.UserID != nil {
		q = q.Filter(query.Col[uuid.UUID]("user_id").Eq(*f.UserID))
	}
	total, err := q.Count(ctx)
	if err != nil {
		return nil, 0, err
	}
	rows, err := q.OrderBy("created_at DESC", "id DESC").Limit(f.Limit).Offset(f.Offset).All(ctx)
	if err != nil {
		return nil, 0, err
	}
	out := make([]LogEntry, 0, len(rows))
	for _, r := range rows {
		out = append(out, LogEntry{
			ID: r.ID, UserID: r.UserID, LocationID: r.LocationID, Action: r.Action,
			EntityType: r.EntityType, EntityID: r.EntityID, OldValues: r.OldValues,
			NewValues: r.NewValues, Reason: r.Reason, RequestID: r.RequestID, CreatedAt: r.CreatedAt,
		})
	}
	return out, total, nil
}
