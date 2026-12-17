package zitadel

import (
	"context"
	"fmt"
	"time"

	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	adminpb "github.com/zitadel/zitadel-go/v3/pkg/client/zitadel/admin"
)

// OIDC session event types the refresh token index reads.
const (
	OIDCSessionAdded         = "oidc_session.added"
	RefreshTokenAdded        = "oidc_session.refresh_token.added"
	RefreshTokenRenewed      = "oidc_session.refresh_token.renewed"
	RefreshTokenRevoked      = "oidc_session.refresh_token.revoked"
	oidcSessionAggregateType = "oidc_session"
)

// OIDCSessionEvent is one oidc_session event, with only the payload fields
// the refresh token index uses.
type OIDCSessionEvent struct {
	Type          string
	OIDCSessionID string
	CreatedAt     time.Time
	// SessionID is the sign-in session, set on oidc_session.added.
	SessionID string
	// Lifetime is the refresh token's absolute lifetime, set on
	// refresh_token.added.
	Lifetime time.Duration
	// IdleLifetime is how long the refresh token lasts without use, set on
	// refresh_token.added and refresh_token.renewed.
	IdleLifetime time.Duration
}

// ListOIDCSessionEvents returns up to limit oidc_session events created
// strictly after from, oldest first. Events written by one command share a
// creation date. Reading events needs the events.read permission.
func (c *SDKClient) ListOIDCSessionEvents(ctx context.Context, from time.Time, limit uint32) ([]OIDCSessionEvent, error) {
	r, err := c.admin.ListEvents(ctx, &adminpb.ListEventsRequest{
		AggregateTypes:     []string{oidcSessionAggregateType},
		EventTypes:         []string{OIDCSessionAdded, RefreshTokenAdded, RefreshTokenRenewed, RefreshTokenRevoked},
		Asc:                true,
		Limit:              limit,
		CreationDateFilter: &adminpb.ListEventsRequest_From{From: timestamppb.New(from)},
	})
	if err != nil {
		return nil, fmt.Errorf("list oidc_session events from %s: %w", from.Format(time.RFC3339Nano), err)
	}
	out := make([]OIDCSessionEvent, 0, len(r.GetEvents()))
	for _, e := range r.GetEvents() {
		out = append(out, oidcSessionEventFrom(e.GetType().GetType(), e.GetAggregate().GetId(), e.GetCreationDate(), e.GetPayload()))
	}
	return out, nil
}

func oidcSessionEventFrom(typ, aggregateID string, created *timestamppb.Timestamp, payload *structpb.Struct) OIDCSessionEvent {
	ev := OIDCSessionEvent{Type: typ, OIDCSessionID: aggregateID, CreatedAt: toTime(created)}
	fields := payload.GetFields()
	ev.SessionID = fields["sessionID"].GetStringValue()
	// Zitadel stores a time.Duration as nanoseconds. The payload arrives as a
	// float64, which holds whole nanoseconds exactly up to about 104 days.
	ev.Lifetime = time.Duration(fields["lifetime"].GetNumberValue())
	ev.IdleLifetime = time.Duration(fields["idleLifetime"].GetNumberValue())
	return ev
}
