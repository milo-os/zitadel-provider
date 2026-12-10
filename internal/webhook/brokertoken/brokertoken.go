// Package brokertoken verifies the access tokens a workload token broker
// signs for a ServiceAccount (RFC 9068, signed with ML-DSA-65, RFC 9964), and
// returns the identity they name.
//
// The authentication webhook routes a token here by its issuer alone, and a
// token with the broker's issuer that fails any check here is refused: it never
// falls through to introspection.
package brokertoken

import (
	"bytes"
	"crypto"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

// algorithm is the one signature algorithm accepted.
const algorithm = jose.SignatureAlgorithm("ML-DSA-65")

// clockSkew is how far "iat" may be ahead of this clock.
const clockSkew = 30 * time.Second

// Config configures a Verifier.
type Config struct {
	// Issuer is the broker's issuer, the exact "iss" of its tokens.
	Issuer string
	// Audience is the API's audience in the broker's tokens.
	Audience string
	// KeysFile is a JSON Web Key Set of the broker's public keys, delivered out
	// of band (a mounted ConfigMap). It's read again when it changes.
	KeysFile string
	// MaxLifetime caps "exp" minus "iat".
	MaxLifetime time.Duration
	// Now is the clock; time.Now when nil.
	Now func() time.Time
}

// Identity is what a broker token names.
type Identity struct {
	// Username and UID are the ServiceAccount's, as the API sees it today.
	Username string
	UID      string
	// TokenID is the token's "jti", which joins the API's audit to the broker's
	// record.
	TokenID string
	// WorkloadIssuer and WorkloadSubject are the workload acting ("act").
	WorkloadIssuer  string
	WorkloadSubject string
	// Rule is the broker's rule that matched.
	Rule string
}

// Verifier verifies broker tokens against the keys in Config.KeysFile.
type Verifier struct {
	cfg Config

	mu      sync.Mutex
	keys    map[string]jose.JSONWebKey
	modTime time.Time
	size    int64
	loadErr error
}

// New checks cfg and returns a Verifier.
func New(cfg Config) (*Verifier, error) {
	switch {
	case cfg.Issuer == "" || cfg.Audience == "" || cfg.KeysFile == "":
		return nil, errors.New("the broker's issuer, audience and keys file are required")
	case cfg.MaxLifetime <= 0:
		return nil, errors.New("the broker tokens' maximum lifetime must be positive")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Verifier{cfg: cfg}, nil
}

// Issuer returns the broker's issuer, which routes a token here.
func (v *Verifier) Issuer() string { return v.cfg.Issuer }

// UnverifiedIssuer returns a compact JWT's "iss" without checking anything,
// so a caller can route the token. ok is false for anything else.
func UnverifiedIssuer(raw string) (iss string, ok bool) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return "", false
	}
	payload, err := decodeSegment(parts[1])
	if err != nil {
		return "", false
	}
	var claims struct {
		Issuer string `json:"iss"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil || claims.Issuer == "" {
		return "", false
	}
	return claims.Issuer, true
}

type claims struct {
	Issuer    string          `json:"iss"`
	Subject   string          `json:"sub"`
	Audience  json.RawMessage `json:"aud"`
	Expiry    *int64          `json:"exp"`
	IssuedAt  *int64          `json:"iat"`
	NotBefore *int64          `json:"nbf"`
	TokenID   string          `json:"jti"`
	Username  string          `json:"username"`
	Rule      string          `json:"rule"`
	Groups    json.RawMessage `json:"groups"`
	Actor     *struct {
		Issuer  string `json:"iss"`
		Subject string `json:"sub"`
	} `json:"act"`
}

// Verify checks a broker token and returns the identity it names. Every
// failure is an error; nothing about the token is trusted before it passes.
func (v *Verifier) Verify(raw string) (Identity, error) {
	keys, err := v.load()
	if err != nil {
		return Identity{}, fmt.Errorf("the broker's keys: %w", err)
	}
	jws, err := jose.ParseSignedCompact(raw, []jose.SignatureAlgorithm{algorithm})
	if err != nil {
		return Identity{}, errors.New("not a broker token")
	}
	if len(jws.Signatures) != 1 {
		return Identity{}, errors.New("not one signature")
	}
	header := jws.Signatures[0].Header
	if typ, _ := header.ExtraHeaders[jose.HeaderType].(string); !accessTokenType(typ) {
		return Identity{}, errors.New("not an access token (typ)")
	}
	key, ok := keys[header.KeyID]
	if !ok {
		return Identity{}, errors.New("unknown key")
	}
	payload, err := jws.Verify(key.Key)
	if err != nil {
		return Identity{}, errors.New("bad signature")
	}

	var c claims
	dec := json.NewDecoder(bytes.NewReader(payload))
	if err := dec.Decode(&c); err != nil {
		return Identity{}, errors.New("malformed claims")
	}
	now := v.cfg.Now()
	switch {
	case c.Issuer != v.cfg.Issuer:
		return Identity{}, errors.New("wrong issuer")
	case !audienceIs(c.Audience, v.cfg.Audience):
		return Identity{}, errors.New("wrong audience")
	case c.Expiry == nil || c.IssuedAt == nil || *c.IssuedAt <= 0 || *c.Expiry <= *c.IssuedAt:
		return Identity{}, errors.New("no exp or iat, or exp not after iat")
	case !now.Before(time.Unix(*c.Expiry, 0)):
		return Identity{}, errors.New("expired")
	case time.Unix(*c.IssuedAt, 0).After(now.Add(clockSkew)):
		return Identity{}, errors.New("issued in the future")
	case c.NotBefore != nil && time.Unix(*c.NotBefore, 0).After(now.Add(clockSkew)):
		return Identity{}, errors.New("not yet valid")
	case *c.Expiry-*c.IssuedAt > int64(v.cfg.MaxLifetime/time.Second):
		return Identity{}, errors.New("lifetime too long")
	case c.Subject == "":
		return Identity{}, errors.New("no subject")
	case c.Username == "" || strings.HasPrefix(c.Username, "system:"):
		return Identity{}, errors.New("no username, or a system username")
	case len(c.Groups) > 0 && !bytes.Equal(c.Groups, []byte("null")):
		return Identity{}, errors.New("broker tokens carry no groups")
	case c.TokenID == "":
		return Identity{}, errors.New("no jti")
	case c.Actor == nil || c.Actor.Issuer == "" || c.Actor.Subject == "":
		return Identity{}, errors.New("no actor")
	}
	return Identity{
		Username:        c.Username,
		UID:             c.Subject,
		TokenID:         c.TokenID,
		WorkloadIssuer:  c.Actor.Issuer,
		WorkloadSubject: c.Actor.Subject,
		Rule:            c.Rule,
	}, nil
}

// load returns the key set, reading the file again when it has changed. A
// missing or malformed file is an error, so broker tokens are refused.
func (v *Verifier) load() (map[string]jose.JSONWebKey, error) {
	info, err := os.Stat(v.cfg.KeysFile)
	if err != nil {
		return nil, err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.keys != nil && info.ModTime().Equal(v.modTime) && info.Size() == v.size {
		return v.keys, nil
	}
	if v.loadErr != nil && info.ModTime().Equal(v.modTime) && info.Size() == v.size {
		return nil, v.loadErr
	}
	data, err := os.ReadFile(v.cfg.KeysFile)
	if err != nil {
		return nil, err
	}
	v.modTime, v.size = info.ModTime(), info.Size()
	keys, err := parseKeySet(data)
	if err != nil {
		v.keys, v.loadErr = nil, err
		return nil, err
	}
	v.keys, v.loadErr = keys, nil
	return keys, nil
}

// parseKeySet keeps only public ML-DSA-65 keys with a "kid"; any other key, or
// a set with none, is an error.
func parseKeySet(data []byte) (map[string]jose.JSONWebKey, error) {
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(data, &set); err != nil {
		return nil, errors.New("not a key set")
	}
	keys := map[string]jose.JSONWebKey{}
	for _, raw := range set.Keys {
		var k jose.JSONWebKey
		if err := k.UnmarshalJSON(raw); err != nil {
			return nil, fmt.Errorf("a key doesn't parse: %w", err)
		}
		if !k.Valid() || !k.IsPublic() || k.KeyID == "" || k.Algorithm != string(algorithm) {
			return nil, errors.New("every key must be a public ML-DSA-65 key with a kid")
		}
		// The kid must be the key's own RFC 7638 thumbprint, so a planted key can't
		// borrow the broker's kid.
		thumb, err := k.Thumbprint(crypto.SHA256)
		if err != nil || k.KeyID != base64.RawURLEncoding.EncodeToString(thumb) {
			return nil, errors.New("a key's kid isn't its thumbprint")
		}
		if _, dup := keys[k.KeyID]; dup {
			return nil, errors.New("a kid appears twice")
		}
		keys[k.KeyID] = k
	}
	if len(keys) == 0 {
		return nil, errors.New("no keys")
	}
	return keys, nil
}

// accessTokenType reports whether typ is RFC 9068's, ignoring case and an
// "application/" prefix.
func accessTokenType(typ string) bool {
	return strings.EqualFold(strings.TrimPrefix(strings.ToLower(typ), "application/"), "at+jwt")
}

// audienceIs reports whether aud is exactly want, as a string or a one-element
// array.
func audienceIs(aud json.RawMessage, want string) bool {
	var one string
	if json.Unmarshal(aud, &one) == nil {
		return one == want
	}
	var many []string
	return json.Unmarshal(aud, &many) == nil && len(many) == 1 && many[0] == want
}

func decodeSegment(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(s)
}
