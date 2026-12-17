package zitadel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	adminpb "github.com/zitadel/zitadel-go/v3/pkg/client/zitadel/admin"
	eventpb "github.com/zitadel/zitadel-go/v3/pkg/client/zitadel/event"
	objectv1 "github.com/zitadel/zitadel-go/v3/pkg/client/zitadel/object"
	sessionv2 "github.com/zitadel/zitadel-go/v3/pkg/client/zitadel/session/v2"
	userv2 "github.com/zitadel/zitadel-go/v3/pkg/client/zitadel/user/v2"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// fakeUserService stubs the gRPC UserServiceClient. Only the methods under
// test are implemented; any other call panics via the embedded nil interface.
type fakeUserService struct {
	userv2.UserServiceClient
	getUserByID  func(ctx context.Context, in *userv2.GetUserByIDRequest, opts ...grpc.CallOption) (*userv2.GetUserByIDResponse, error)
	listUsers    func(ctx context.Context, in *userv2.ListUsersRequest, opts ...grpc.CallOption) (*userv2.ListUsersResponse, error)
	listPasskeys func(ctx context.Context, in *userv2.ListPasskeysRequest, opts ...grpc.CallOption) (*userv2.ListPasskeysResponse, error)

	createPasskeyRegistrationLink func(ctx context.Context, in *userv2.CreatePasskeyRegistrationLinkRequest, opts ...grpc.CallOption) (*userv2.CreatePasskeyRegistrationLinkResponse, error)
	listAuthMethodTypes           func(ctx context.Context, in *userv2.ListAuthenticationMethodTypesRequest, opts ...grpc.CallOption) (*userv2.ListAuthenticationMethodTypesResponse, error)
}

func (f *fakeUserService) GetUserByID(ctx context.Context, in *userv2.GetUserByIDRequest, opts ...grpc.CallOption) (*userv2.GetUserByIDResponse, error) {
	return f.getUserByID(ctx, in, opts...)
}

func (f *fakeUserService) ListUsers(ctx context.Context, in *userv2.ListUsersRequest, opts ...grpc.CallOption) (*userv2.ListUsersResponse, error) {
	return f.listUsers(ctx, in, opts...)
}

func (f *fakeUserService) ListPasskeys(ctx context.Context, in *userv2.ListPasskeysRequest, opts ...grpc.CallOption) (*userv2.ListPasskeysResponse, error) {
	return f.listPasskeys(ctx, in, opts...)
}

func (f *fakeUserService) CreatePasskeyRegistrationLink(ctx context.Context, in *userv2.CreatePasskeyRegistrationLinkRequest, opts ...grpc.CallOption) (*userv2.CreatePasskeyRegistrationLinkResponse, error) {
	return f.createPasskeyRegistrationLink(ctx, in, opts...)
}

func (f *fakeUserService) ListAuthenticationMethodTypes(ctx context.Context, in *userv2.ListAuthenticationMethodTypesRequest, opts ...grpc.CallOption) (*userv2.ListAuthenticationMethodTypesResponse, error) {
	return f.listAuthMethodTypes(ctx, in, opts...)
}

func humanUser(id, username, email, given, family string, state userv2.UserState) *userv2.User {
	return &userv2.User{
		UserId:             id,
		Username:           username,
		PreferredLoginName: username,
		State:              state,
		Type: &userv2.User_Human{Human: &userv2.HumanUser{
			Profile: &userv2.HumanProfile{GivenName: given, FamilyName: family},
			Email:   &userv2.HumanEmail{Email: email},
		}},
	}
}

// humanUserWithEmail builds a human user whose email carries an explicit
// verification flag; the shared humanUser helper leaves IsVerified at zero.
func humanUserWithEmail(id, username, email string, verified bool) *userv2.User {
	return &userv2.User{
		UserId:             id,
		Username:           username,
		PreferredLoginName: username,
		State:              userv2.UserState_USER_STATE_ACTIVE,
		Type: &userv2.User_Human{Human: &userv2.HumanUser{
			Email: &userv2.HumanEmail{Email: email, IsVerified: verified},
		}},
	}
}

func TestGetUserByID(t *testing.T) {
	// The verified/unverified split is the point: provisioning seeds milo's initial
	// EmailVerification from this call, so an unmapped flag would read as Unverified.
	tests := []struct {
		name string
		user *userv2.User
		want User
	}{
		{
			name: "human with verified email",
			user: humanUserWithEmail("u1", "alice", "alice@example.com", true),
			want: User{ID: "u1", Username: "alice", Email: "alice@example.com", State: "USER_STATE_ACTIVE", IsEmailVerified: true},
		},
		{
			name: "human with unverified email",
			user: humanUserWithEmail("u2", "bob", "bob@example.com", false),
			want: User{ID: "u2", Username: "bob", Email: "bob@example.com", State: "USER_STATE_ACTIVE", IsEmailVerified: false},
		},
		{
			name: "machine user has no email and is never verified",
			user: &userv2.User{
				UserId: "m1", Username: "robot", PreferredLoginName: "robot",
				State: userv2.UserState_USER_STATE_ACTIVE,
				Type:  &userv2.User_Machine{Machine: &userv2.MachineUser{}},
			},
			want: User{ID: "m1", Username: "robot", State: "USER_STATE_ACTIVE", IsMachine: true},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Arrange
			var gotReq *userv2.GetUserByIDRequest
			c := &SDKClient{user: &fakeUserService{
				getUserByID: func(_ context.Context, in *userv2.GetUserByIDRequest, _ ...grpc.CallOption) (*userv2.GetUserByIDResponse, error) {
					gotReq = in
					return &userv2.GetUserByIDResponse{User: tt.user}, nil
				},
			}}

			// Act
			got, err := c.GetUserByID(context.Background(), tt.want.ID)

			// Assert
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got == nil {
				t.Fatalf("expected a user, got nil")
			}
			if *got != tt.want {
				t.Errorf("user = %+v, want %+v", *got, tt.want)
			}
			if gotReq.GetUserId() != tt.want.ID {
				t.Errorf("requested user id = %q, want %q", gotReq.GetUserId(), tt.want.ID)
			}
		})
	}

	t.Run("not found returns no user and no error", func(t *testing.T) {
		// Arrange
		c := &SDKClient{user: &fakeUserService{
			getUserByID: func(_ context.Context, _ *userv2.GetUserByIDRequest, _ ...grpc.CallOption) (*userv2.GetUserByIDResponse, error) {
				return nil, status.Error(codes.NotFound, "user not found")
			},
		}}

		// Act
		got, err := c.GetUserByID(context.Background(), "missing")

		// Assert
		if err != nil {
			t.Fatalf("NotFound must be swallowed, got error: %v", err)
		}
		if got != nil {
			t.Fatalf("expected nil user, got %+v", got)
		}
	})
}

func TestListHumanUsers(t *testing.T) {
	t.Run("maps human users and requests server-side human filter", func(t *testing.T) {
		// Arrange
		var gotReq *userv2.ListUsersRequest
		c := &SDKClient{user: &fakeUserService{
			listUsers: func(_ context.Context, in *userv2.ListUsersRequest, _ ...grpc.CallOption) (*userv2.ListUsersResponse, error) {
				gotReq = in
				return &userv2.ListUsersResponse{Result: []*userv2.User{
					humanUser("u1", "alice", "alice@example.com", "Alice", "Doe", userv2.UserState_USER_STATE_ACTIVE),
					humanUser("u2", "bob", "bob@example.com", "Bob", "Roe", userv2.UserState_USER_STATE_INACTIVE),
				}}, nil
			},
		}}

		// Act
		users, raw, err := c.ListHumanUsers(context.Background(), 40, 20)

		// Assert
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(users) != 2 {
			t.Fatalf("expected 2 users, got %d", len(users))
		}
		if raw != 2 {
			t.Fatalf("expected raw page count 2, got %d", raw)
		}
		want := User{ID: "u1", Username: "alice", Email: "alice@example.com", State: "USER_STATE_ACTIVE", GivenName: "Alice", FamilyName: "Doe"}
		if users[0] != want {
			t.Errorf("user[0] = %+v, want %+v", users[0], want)
		}
		if users[1].State != "USER_STATE_INACTIVE" {
			t.Errorf("user[1].State = %q, want USER_STATE_INACTIVE (state must not filter results)", users[1].State)
		}

		if gotReq.GetQuery().GetOffset() != 40 || gotReq.GetQuery().GetLimit() != 20 || !gotReq.GetQuery().GetAsc() {
			t.Errorf("pagination query = %+v, want offset=40 limit=20 asc=true", gotReq.GetQuery())
		}
		if len(gotReq.GetQueries()) != 1 {
			t.Fatalf("expected exactly 1 search query (type filter), got %d", len(gotReq.GetQueries()))
		}
		tq := gotReq.GetQueries()[0].GetTypeQuery()
		if tq == nil || tq.GetType() != userv2.Type_TYPE_HUMAN {
			t.Errorf("search query = %+v, want TypeQuery TYPE_HUMAN", gotReq.GetQueries()[0])
		}
	})

	t.Run("defensively skips non-human results", func(t *testing.T) {
		// Arrange
		c := &SDKClient{user: &fakeUserService{
			listUsers: func(_ context.Context, _ *userv2.ListUsersRequest, _ ...grpc.CallOption) (*userv2.ListUsersResponse, error) {
				return &userv2.ListUsersResponse{Result: []*userv2.User{
					{UserId: "m1", Username: "robot", State: userv2.UserState_USER_STATE_ACTIVE,
						Type: &userv2.User_Machine{Machine: &userv2.MachineUser{}}},
					humanUser("u1", "alice", "alice@example.com", "Alice", "Doe", userv2.UserState_USER_STATE_ACTIVE),
				}}, nil
			},
		}}

		// Act
		users, raw, err := c.ListHumanUsers(context.Background(), 0, 10)

		// Assert
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(users) != 1 || users[0].ID != "u1" {
			t.Fatalf("expected only the human user u1, got %+v", users)
		}
		if raw != 2 {
			t.Fatalf("raw must count the full server page including skipped rows: want 2, got %d", raw)
		}
	})

	t.Run("propagates API errors", func(t *testing.T) {
		// Arrange
		boom := errors.New("boom")
		c := &SDKClient{user: &fakeUserService{
			listUsers: func(_ context.Context, _ *userv2.ListUsersRequest, _ ...grpc.CallOption) (*userv2.ListUsersResponse, error) {
				return nil, boom
			},
		}}

		// Act
		_, _, err := c.ListHumanUsers(context.Background(), 0, 10)

		// Assert
		if !errors.Is(err, boom) {
			t.Fatalf("expected wrapped boom error, got %v", err)
		}
	})
}

func TestListPasskeys(t *testing.T) {
	t.Run("maps passkeys with raw AuthFactorState strings", func(t *testing.T) {
		// Arrange
		var gotReq *userv2.ListPasskeysRequest
		c := &SDKClient{user: &fakeUserService{
			listPasskeys: func(_ context.Context, in *userv2.ListPasskeysRequest, _ ...grpc.CallOption) (*userv2.ListPasskeysResponse, error) {
				gotReq = in
				return &userv2.ListPasskeysResponse{Result: []*userv2.Passkey{
					{Id: "pk-1", Name: "MacBook Touch ID", State: userv2.AuthFactorState_AUTH_FACTOR_STATE_READY},
					{Id: "pk-2", Name: "Old YubiKey", State: userv2.AuthFactorState_AUTH_FACTOR_STATE_NOT_READY},
				}}, nil
			},
		}}

		// Act
		passkeys, err := c.ListPasskeys(context.Background(), "user-1")

		// Assert
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := []Passkey{
			{ID: "pk-1", Name: "MacBook Touch ID", State: "AUTH_FACTOR_STATE_READY"},
			{ID: "pk-2", Name: "Old YubiKey", State: "AUTH_FACTOR_STATE_NOT_READY"},
		}
		if len(passkeys) != len(want) || passkeys[0] != want[0] || passkeys[1] != want[1] {
			t.Errorf("ListPasskeys() = %+v, want %+v", passkeys, want)
		}
		if gotReq.GetUserId() != "user-1" {
			t.Errorf("request UserId = %q, want %q", gotReq.GetUserId(), "user-1")
		}
	})

	t.Run("empty result returns empty slice, not nil", func(t *testing.T) {
		c := &SDKClient{user: &fakeUserService{
			listPasskeys: func(context.Context, *userv2.ListPasskeysRequest, ...grpc.CallOption) (*userv2.ListPasskeysResponse, error) {
				return &userv2.ListPasskeysResponse{}, nil
			},
		}}
		passkeys, err := c.ListPasskeys(context.Background(), "user-1")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if passkeys == nil || len(passkeys) != 0 {
			t.Errorf("ListPasskeys() = %#v, want empty non-nil slice", passkeys)
		}
	})

	t.Run("propagates API errors", func(t *testing.T) {
		boom := errors.New("boom")
		c := &SDKClient{user: &fakeUserService{
			listPasskeys: func(context.Context, *userv2.ListPasskeysRequest, ...grpc.CallOption) (*userv2.ListPasskeysResponse, error) {
				return nil, boom
			},
		}}
		_, err := c.ListPasskeys(context.Background(), "user-1")
		if !errors.Is(err, boom) {
			t.Fatalf("expected wrapped boom error, got %v", err)
		}
	})
}

func TestMapZitadelSessionPasskeyVerified(t *testing.T) {
	c := &SDKClient{}
	tests := []struct {
		name    string
		factors *sessionv2.Factors
		want    bool
	}{
		{"nil factors", nil, false},
		{"no webAuthN factor", &sessionv2.Factors{}, false},
		{"webAuthN present but not user-verified", &sessionv2.Factors{WebAuthN: &sessionv2.WebAuthNFactor{UserVerified: false}}, false},
		{"webAuthN user-verified (passkey)", &sessionv2.Factors{WebAuthN: &sessionv2.WebAuthNFactor{UserVerified: true}}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := c.mapZitadelSession(&sessionv2.Session{Factors: tt.factors})
			if s.PasskeyVerified != tt.want {
				t.Errorf("PasskeyVerified = %v, want %v", s.PasskeyVerified, tt.want)
			}
		})
	}
}

// A-PR1. Zitadel transports metadata values as bytes; the domain type exposes a
// decoded string, because every caller so far wants to json.Unmarshal it — the
// passkey:<tokenID>:created convention auth-ui writes at enrollment.
func TestUserMetadata_DecodesValueForJSONUnmarshal(t *testing.T) {
	m := UserMetadata{Key: "passkey:abc123:created", Value: `{"name":"iCloud Keychain"}`}

	var payload struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal([]byte(m.Value), &payload); err != nil {
		t.Fatalf("value must be JSON-decodable without further decoding: %v", err)
	}
	if payload.Name != "iCloud Keychain" {
		t.Fatalf("got %q, want %q", payload.Name, "iCloud Keychain")
	}
}

// Legacy entries hold a bare ISO date rather than JSON. The type must carry
// them without loss; it is the caller's job to fail the unmarshal and omit the
// passkey name (the passkey-removed design's fifth degradation path).
func TestUserMetadata_CarriesLegacyBareValue(t *testing.T) {
	m := UserMetadata{Key: "passkey:legacy:created", Value: "2026-01-02T15:04:05Z"}

	var payload struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal([]byte(m.Value), &payload); err == nil {
		t.Fatal("a bare ISO value must fail JSON unmarshal, so the caller omits the name")
	}
	if m.Value != "2026-01-02T15:04:05Z" {
		t.Fatalf("value must round-trip unmodified, got %q", m.Value)
	}
}

func TestCreatePasskeyRegistrationLink(t *testing.T) {
	t.Run("asks for the ReturnCode medium and returns the code pair", func(t *testing.T) {
		// Arrange
		var gotReq *userv2.CreatePasskeyRegistrationLinkRequest
		c := &SDKClient{user: &fakeUserService{
			createPasskeyRegistrationLink: func(_ context.Context, in *userv2.CreatePasskeyRegistrationLinkRequest, _ ...grpc.CallOption) (*userv2.CreatePasskeyRegistrationLinkResponse, error) {
				gotReq = in
				return &userv2.CreatePasskeyRegistrationLinkResponse{
					Code: &userv2.PasskeyRegistrationCode{Id: "code-id-1", Code: "K7QM2XD4"},
				}, nil
			},
		}}

		// Act
		codeID, code, err := c.CreatePasskeyRegistrationLink(context.Background(), "user-1")

		// Assert
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if codeID != "code-id-1" || code != "K7QM2XD4" {
			t.Errorf("CreatePasskeyRegistrationLink() = (%q, %q), want (%q, %q)", codeID, code, "code-id-1", "K7QM2XD4")
		}
		if gotReq.GetUserId() != "user-1" {
			t.Errorf("request UserId = %q, want %q", gotReq.GetUserId(), "user-1")
		}
		// The ReturnCode medium is what keeps the code out of Zitadel's SMTP: it
		// comes back to us and leaves through the Datum mail pipeline instead.
		if gotReq.GetReturnCode() == nil {
			t.Errorf("request medium = %#v, want the ReturnCode oneof", gotReq.GetMedium())
		}
		if gotReq.GetSendLink() != nil {
			t.Error("request set the SendLink medium; Zitadel SMTP must stay dark")
		}
	})

	t.Run("rejects a response with no code", func(t *testing.T) {
		c := &SDKClient{user: &fakeUserService{
			createPasskeyRegistrationLink: func(context.Context, *userv2.CreatePasskeyRegistrationLinkRequest, ...grpc.CallOption) (*userv2.CreatePasskeyRegistrationLinkResponse, error) {
				return &userv2.CreatePasskeyRegistrationLinkResponse{}, nil
			},
		}}
		if _, _, err := c.CreatePasskeyRegistrationLink(context.Background(), "user-1"); err == nil {
			t.Fatal("expected an error for an empty code, got nil")
		}
	})

	t.Run("propagates API errors", func(t *testing.T) {
		boom := errors.New("boom")
		c := &SDKClient{user: &fakeUserService{
			createPasskeyRegistrationLink: func(context.Context, *userv2.CreatePasskeyRegistrationLinkRequest, ...grpc.CallOption) (*userv2.CreatePasskeyRegistrationLinkResponse, error) {
				return nil, boom
			},
		}}
		_, _, err := c.CreatePasskeyRegistrationLink(context.Background(), "user-1")
		if !errors.Is(err, boom) {
			t.Fatalf("expected wrapped boom error, got %v", err)
		}
	})
}

func TestListAuthMethodTypes(t *testing.T) {
	t.Run("maps the enum to its raw names", func(t *testing.T) {
		// Arrange
		var gotReq *userv2.ListAuthenticationMethodTypesRequest
		c := &SDKClient{user: &fakeUserService{
			listAuthMethodTypes: func(_ context.Context, in *userv2.ListAuthenticationMethodTypesRequest, _ ...grpc.CallOption) (*userv2.ListAuthenticationMethodTypesResponse, error) {
				gotReq = in
				return &userv2.ListAuthenticationMethodTypesResponse{
					AuthMethodTypes: []userv2.AuthenticationMethodType{
						userv2.AuthenticationMethodType_AUTHENTICATION_METHOD_TYPE_PASSKEY,
					},
				}, nil
			},
		}}

		// Act
		types, err := c.ListAuthMethodTypes(context.Background(), "user-1")

		// Assert
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := []string{"AUTHENTICATION_METHOD_TYPE_PASSKEY"}
		if len(types) != len(want) || types[0] != want[0] {
			t.Errorf("ListAuthMethodTypes() = %+v, want %+v", types, want)
		}
		if gotReq.GetUserId() != "user-1" {
			t.Errorf("request UserId = %q, want %q", gotReq.GetUserId(), "user-1")
		}
	})

	t.Run("empty result returns empty slice, not nil", func(t *testing.T) {
		c := &SDKClient{user: &fakeUserService{
			listAuthMethodTypes: func(context.Context, *userv2.ListAuthenticationMethodTypesRequest, ...grpc.CallOption) (*userv2.ListAuthenticationMethodTypesResponse, error) {
				return &userv2.ListAuthenticationMethodTypesResponse{}, nil
			},
		}}
		types, err := c.ListAuthMethodTypes(context.Background(), "user-1")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if types == nil || len(types) != 0 {
			t.Errorf("ListAuthMethodTypes() = %#v, want empty non-nil slice", types)
		}
	})

	t.Run("propagates API errors", func(t *testing.T) {
		boom := errors.New("boom")
		c := &SDKClient{user: &fakeUserService{
			listAuthMethodTypes: func(context.Context, *userv2.ListAuthenticationMethodTypesRequest, ...grpc.CallOption) (*userv2.ListAuthenticationMethodTypesResponse, error) {
				return nil, boom
			},
		}}
		_, err := c.ListAuthMethodTypes(context.Background(), "user-1")
		if !errors.Is(err, boom) {
			t.Fatalf("expected wrapped boom error, got %v", err)
		}
	})
}

// fakeSessionService stubs the gRPC SessionServiceClient. Only ListSessions
// is implemented; any other call panics via the embedded nil interface.
type fakeSessionService struct {
	sessionv2.SessionServiceClient
	listSessions func(ctx context.Context, in *sessionv2.ListSessionsRequest, opts ...grpc.CallOption) (*sessionv2.ListSessionsResponse, error)
}

func (f *fakeSessionService) ListSessions(ctx context.Context, in *sessionv2.ListSessionsRequest, opts ...grpc.CallOption) (*sessionv2.ListSessionsResponse, error) {
	return f.listSessions(ctx, in, opts...)
}

func TestListSessionsPaginates(t *testing.T) {
	const total = 2*listSessionsPageSize + 7
	var requests []*sessionv2.ListSessionsRequest
	fake := &fakeSessionService{listSessions: func(_ context.Context, in *sessionv2.ListSessionsRequest, _ ...grpc.CallOption) (*sessionv2.ListSessionsResponse, error) {
		requests = append(requests, in)
		var page []*sessionv2.Session
		for i := in.GetQuery().GetOffset(); i < in.GetQuery().GetOffset()+uint64(in.GetQuery().GetLimit()) && i < total; i++ {
			page = append(page, &sessionv2.Session{Id: fmt.Sprintf("s-%d", i)})
		}
		return &sessionv2.ListSessionsResponse{Sessions: page}, nil
	}}
	c := &SDKClient{sess: fake}

	got, err := c.ListSessions(context.Background(), "u-1", ListSessionsOptions{})
	if err != nil {
		t.Fatalf("ListSessions() error: %v", err)
	}
	if len(got) != total {
		t.Fatalf("got %d sessions, want %d", len(got), total)
	}
	if len(requests) != 3 {
		t.Fatalf("got %d requests, want 3", len(requests))
	}
	for i, req := range requests {
		q := req.GetQuery()
		if q.GetOffset() != uint64(i*listSessionsPageSize) || q.GetLimit() != listSessionsPageSize || q.GetAsc() {
			t.Errorf("request %d query = %+v, want offset=%d limit=%d desc", i, q, i*listSessionsPageSize, listSessionsPageSize)
		}
		if req.GetSortingColumn() != sessionv2.SessionFieldName_SESSION_FIELD_NAME_CREATION_DATE {
			t.Errorf("request %d sorting column = %v, want creation date", i, req.GetSortingColumn())
		}
		if len(req.GetQueries()) != 1 {
			t.Errorf("request %d has %d queries, want only the user query", i, len(req.GetQueries()))
		}
		if uid := req.GetQueries()[0].GetUserIdQuery().GetId(); uid != "u-1" {
			t.Errorf("request %d user query = %q, want u-1", i, uid)
		}
	}
	if got[0].ID != "s-0" || got[total-1].ID != fmt.Sprintf("s-%d", total-1) {
		t.Errorf("unexpected order: first=%q last=%q", got[0].ID, got[total-1].ID)
	}
}

func TestListSessionsExactPageMakesOneMoreCall(t *testing.T) {
	calls := 0
	fake := &fakeSessionService{listSessions: func(_ context.Context, in *sessionv2.ListSessionsRequest, _ ...grpc.CallOption) (*sessionv2.ListSessionsResponse, error) {
		calls++
		if in.GetQuery().GetOffset() > 0 {
			return &sessionv2.ListSessionsResponse{}, nil
		}
		page := make([]*sessionv2.Session, listSessionsPageSize)
		for i := range page {
			page[i] = &sessionv2.Session{Id: fmt.Sprintf("s-%d", i)}
		}
		return &sessionv2.ListSessionsResponse{Sessions: page}, nil
	}}
	got, err := (&SDKClient{sess: fake}).ListSessions(context.Background(), "u-1", ListSessionsOptions{})
	if err != nil {
		t.Fatalf("ListSessions() error: %v", err)
	}
	if len(got) != listSessionsPageSize || calls != 2 {
		t.Fatalf("got %d sessions in %d calls, want %d in 2", len(got), calls, listSessionsPageSize)
	}
}

func TestListSessionsCreatedSinceAddsCreationDateQuery(t *testing.T) {
	since := time.Date(2026, 12, 2, 9, 30, 0, 0, time.UTC)
	var requests []*sessionv2.ListSessionsRequest
	fake := &fakeSessionService{listSessions: func(_ context.Context, in *sessionv2.ListSessionsRequest, _ ...grpc.CallOption) (*sessionv2.ListSessionsResponse, error) {
		requests = append(requests, in)
		if in.GetQuery().GetOffset() > 0 {
			return &sessionv2.ListSessionsResponse{Sessions: []*sessionv2.Session{{Id: "last"}}}, nil
		}
		page := make([]*sessionv2.Session, listSessionsPageSize)
		for i := range page {
			page[i] = &sessionv2.Session{Id: fmt.Sprintf("s-%d", i)}
		}
		return &sessionv2.ListSessionsResponse{Sessions: page}, nil
	}}

	got, err := (&SDKClient{sess: fake}).ListSessions(context.Background(), "u-1", ListSessionsOptions{CreatedSince: since})
	if err != nil {
		t.Fatalf("ListSessions() error: %v", err)
	}
	if len(got) != listSessionsPageSize+1 || len(requests) != 2 {
		t.Fatalf("got %d sessions in %d requests, want %d in 2", len(got), len(requests), listSessionsPageSize+1)
	}
	for i, req := range requests {
		qs := req.GetQueries()
		if len(qs) != 2 {
			t.Fatalf("request %d has %d queries, want user and creation date", i, len(qs))
		}
		if uid := qs[0].GetUserIdQuery().GetId(); uid != "u-1" {
			t.Errorf("request %d user query = %q, want u-1", i, uid)
		}
		cq := qs[1].GetCreationDateQuery()
		if cq == nil {
			t.Fatalf("request %d second query = %v, want a creation date query", i, qs[1])
		}
		if !cq.GetCreationDate().AsTime().Equal(since) {
			t.Errorf("request %d creation date = %v, want %v", i, cq.GetCreationDate().AsTime(), since)
		}
		if cq.GetMethod() != objectv1.TimestampQueryMethod_TIMESTAMP_QUERY_METHOD_GREATER_OR_EQUALS {
			t.Errorf("request %d method = %v, want GREATER_OR_EQUALS", i, cq.GetMethod())
		}
	}
}

func TestListSessionsPropagatesError(t *testing.T) {
	fake := &fakeSessionService{listSessions: func(context.Context, *sessionv2.ListSessionsRequest, ...grpc.CallOption) (*sessionv2.ListSessionsResponse, error) {
		return nil, status.Error(codes.Unavailable, "down")
	}}
	if _, err := (&SDKClient{sess: fake}).ListSessions(context.Background(), "u-1", ListSessionsOptions{}); status.Code(err) != codes.Unavailable {
		t.Fatalf("err = %v, want Unavailable", err)
	}
}

func TestMapZitadelSessionExpiration(t *testing.T) {
	exp := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	c := &SDKClient{}
	if got := c.mapZitadelSession(&sessionv2.Session{Id: "a", ExpirationDate: timestamppb.New(exp)}); got.ExpiresAt == nil || !got.ExpiresAt.Equal(exp) {
		t.Errorf("ExpiresAt = %v, want %v", got.ExpiresAt, exp)
	}
	if got := c.mapZitadelSession(&sessionv2.Session{Id: "b"}); got.ExpiresAt != nil {
		t.Errorf("ExpiresAt = %v, want nil", got.ExpiresAt)
	}
}

func TestMapZitadelSessionUnauthenticated(t *testing.T) {
	c := &SDKClient{}
	at := timestamppb.New(time.Date(2026, 12, 16, 22, 22, 9, 0, time.UTC))
	tests := []struct {
		name    string
		factors *sessionv2.Factors
		want    bool
	}{
		{"nil factors", nil, true},
		{"user factor only", &sessionv2.Factors{User: &sessionv2.UserFactor{Id: "u1", VerifiedAt: at}}, true},
		{"password checked", &sessionv2.Factors{Password: &sessionv2.PasswordFactor{VerifiedAt: at}}, false},
		{"passkey checked", &sessionv2.Factors{WebAuthN: &sessionv2.WebAuthNFactor{VerifiedAt: at}}, false},
		{"identity provider checked", &sessionv2.Factors{Intent: &sessionv2.IntentFactor{VerifiedAt: at}}, false},
		{"TOTP checked", &sessionv2.Factors{Totp: &sessionv2.TOTPFactor{VerifiedAt: at}}, false},
		{"SMS code checked", &sessionv2.Factors{OtpSms: &sessionv2.OTPFactor{VerifiedAt: at}}, false},
		{"email code checked", &sessionv2.Factors{OtpEmail: &sessionv2.OTPFactor{VerifiedAt: at}}, false},
		{"recovery code checked", &sessionv2.Factors{RecoveryCode: &sessionv2.RecoveryCodeFactor{VerifiedAt: at}}, false},
		{"passkey challenge armed but not answered", &sessionv2.Factors{WebAuthN: &sessionv2.WebAuthNFactor{}}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := c.mapZitadelSession(&sessionv2.Session{Factors: tt.factors})
			if s.Unauthenticated != tt.want {
				t.Errorf("Unauthenticated = %v, want %v", s.Unauthenticated, tt.want)
			}
		})
	}
}

// Walks every factor the Zitadel client knows, so a factor added by a later
// client version fails here until anyCheckVerified checks it too.
func TestAnyCheckVerifiedCoversEveryFactor(t *testing.T) {
	// The user factor only names the account; it is not a sign-in check.
	const notASignInCheck = "user"
	at := timestamppb.New(time.Date(2026, 12, 16, 22, 22, 9, 0, time.UTC))

	fields := (&sessionv2.Factors{}).ProtoReflect().Descriptor().Fields()
	for i := 0; i < fields.Len(); i++ {
		field := fields.Get(i)
		name := string(field.Name())
		if name == notASignInCheck {
			continue
		}
		t.Run(name, func(t *testing.T) {
			if field.Message() == nil {
				t.Fatalf("factor %q is not a message; update anyCheckVerified and this test", name)
			}
			verifiedAt := field.Message().Fields().ByName("verified_at")
			if verifiedAt == nil {
				t.Fatalf("factor %q has no verified_at; update anyCheckVerified and this test", name)
			}

			factors := &sessionv2.Factors{}
			msg := factors.ProtoReflect()
			factor := msg.NewField(field).Message()
			factor.Set(verifiedAt, protoreflect.ValueOfMessage(at.ProtoReflect()))
			msg.Set(field, protoreflect.ValueOfMessage(factor))

			if !anyCheckVerified(factors) {
				t.Errorf("anyCheckVerified ignores a verified %q factor", name)
			}
		})
	}
}

// fakeAdminService answers ListEvents and records the last request.
type fakeAdminService struct {
	adminpb.AdminServiceClient
	listEvents func(ctx context.Context, in *adminpb.ListEventsRequest, opts ...grpc.CallOption) (*adminpb.ListEventsResponse, error)
	last       *adminpb.ListEventsRequest
}

func (f *fakeAdminService) ListEvents(ctx context.Context, in *adminpb.ListEventsRequest, opts ...grpc.CallOption) (*adminpb.ListEventsResponse, error) {
	f.last = in
	return f.listEvents(ctx, in, opts...)
}

func addedEvent(t *testing.T, payload map[string]any) *eventpb.Event {
	t.Helper()
	p, err := structpb.NewStruct(payload)
	if err != nil {
		t.Fatalf("payload: %v", err)
	}
	return &eventpb.Event{Payload: p}
}

func TestLoginSessionIDOfOIDCSession(t *testing.T) {
	tests := []struct {
		name    string
		events  []*eventpb.Event
		err     error
		want    string
		wantErr bool
	}{
		{name: "sign-in session", events: []*eventpb.Event{addedEvent(t, map[string]any{"sessionID": "368399", "userID": "u1"})}, want: "368399"},
		{name: "no sign-in session", events: []*eventpb.Event{addedEvent(t, map[string]any{"userID": "u1"})}, want: ""},
		{name: "no added event", events: nil, wantErr: true},
		{name: "event without payload", events: []*eventpb.Event{{}}, wantErr: true},
		{name: "call fails", err: status.Error(codes.PermissionDenied, "No matching permissions found"), wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			admin := &fakeAdminService{listEvents: func(context.Context, *adminpb.ListEventsRequest, ...grpc.CallOption) (*adminpb.ListEventsResponse, error) {
				if tt.err != nil {
					return nil, tt.err
				}
				return &adminpb.ListEventsResponse{Events: tt.events}, nil
			}}
			c := &SDKClient{admin: admin}
			got, err := c.LoginSessionIDOfOIDCSession(context.Background(), "V2_368400")
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
			req := admin.last
			if req.GetAggregateId() != "V2_368400" ||
				len(req.GetAggregateTypes()) != 1 || req.GetAggregateTypes()[0] != "oidc_session" ||
				len(req.GetEventTypes()) != 1 || req.GetEventTypes()[0] != "oidc_session.added" {
				t.Errorf("request = %v; want the oidc_session.added event of V2_368400", req)
			}
		})
	}
}

func TestSessionTerminated(t *testing.T) {
	tests := []struct {
		name    string
		events  []*eventpb.Event
		err     error
		want    bool
		wantErr bool
	}{
		{name: "terminated", events: []*eventpb.Event{{}}, want: true},
		{name: "never terminated", events: nil, want: false},
		{name: "call fails", err: status.Error(codes.PermissionDenied, "No matching permissions found"), wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			admin := &fakeAdminService{listEvents: func(context.Context, *adminpb.ListEventsRequest, ...grpc.CallOption) (*adminpb.ListEventsResponse, error) {
				if tt.err != nil {
					return nil, tt.err
				}
				return &adminpb.ListEventsResponse{Events: tt.events}, nil
			}}
			c := &SDKClient{admin: admin}
			got, err := c.SessionTerminated(context.Background(), "368399")
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if got != tt.want {
				t.Errorf("got %v, want %v", got, tt.want)
			}
			req := admin.last
			if req.GetAggregateId() != "368399" ||
				len(req.GetAggregateTypes()) != 1 || req.GetAggregateTypes()[0] != "session" ||
				len(req.GetEventTypes()) != 1 || req.GetEventTypes()[0] != "session.terminated" {
				t.Errorf("request = %v; want the session.terminated event of 368399", req)
			}
		})
	}
}
