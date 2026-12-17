package zitadel

import (
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestOIDCSessionEventFrom(t *testing.T) {
	at := time.Date(2026, 12, 17, 9, 41, 6, 123456000, time.UTC)
	tests := []struct {
		name    string
		typ     string
		payload map[string]any
		want    OIDCSessionEvent
	}{
		{
			name:    "added carries the sign-in session",
			typ:     OIDCSessionAdded,
			payload: map[string]any{"sessionID": "404338397616808808", "clientID": "c-1"},
			want:    OIDCSessionEvent{Type: OIDCSessionAdded, OIDCSessionID: "V2_1", CreatedAt: at, SessionID: "404338397616808808"},
		},
		{
			name:    "refresh token added carries both lifetimes in nanoseconds",
			typ:     RefreshTokenAdded,
			payload: map[string]any{"id": "rt-1", "lifetime": float64(720 * time.Hour), "idleLifetime": float64(336 * time.Hour)},
			want:    OIDCSessionEvent{Type: RefreshTokenAdded, OIDCSessionID: "V2_1", CreatedAt: at, Lifetime: 720 * time.Hour, IdleLifetime: 336 * time.Hour},
		},
		{
			name:    "revoked has no payload",
			typ:     RefreshTokenRevoked,
			payload: nil,
			want:    OIDCSessionEvent{Type: RefreshTokenRevoked, OIDCSessionID: "V2_1", CreatedAt: at},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var p *structpb.Struct
			if tt.payload != nil {
				var err error
				if p, err = structpb.NewStruct(tt.payload); err != nil {
					t.Fatal(err)
				}
			}
			if got := oidcSessionEventFrom(tt.typ, "V2_1", timestamppb.New(at), p); got != tt.want {
				t.Fatalf("oidcSessionEventFrom() = %+v, want %+v", got, tt.want)
			}
		})
	}
}
