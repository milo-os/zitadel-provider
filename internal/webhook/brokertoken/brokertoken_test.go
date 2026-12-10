package brokertoken

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// vector is a token the broker's own minter and signer produced
// (testdata/broker-token-vector.json), so this package and the broker are
// checked against the same bytes.
type vector struct {
	Keys     json.RawMessage `json:"keys"`
	Token    string          `json:"token"`
	Issuer   string          `json:"issuer"`
	Audience string          `json:"audience"`
	Now      time.Time       `json:"now"`
}

func loadVector(t *testing.T) vector {
	t.Helper()
	data, err := os.ReadFile("testdata/broker-token-vector.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vector
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func writeKeys(t *testing.T, keys []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "keys.json")
	if err := os.WriteFile(path, keys, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func newVerifier(t *testing.T, cfg Config) *Verifier {
	t.Helper()
	v, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestTheBrokersOwnTokenVerifies(t *testing.T) {
	vec := loadVector(t)
	v := newVerifier(t, Config{Issuer: vec.Issuer, Audience: vec.Audience, KeysFile: writeKeys(t, vec.Keys),
		MaxLifetime: 10 * time.Minute, Now: func() time.Time { return vec.Now.Add(time.Minute) }})
	if iss, ok := UnverifiedIssuer(vec.Token); !ok || iss != vec.Issuer {
		t.Fatalf("routing: %q %v", iss, ok)
	}
	id, err := v.Verify(vec.Token)
	if err != nil {
		t.Fatal(err)
	}
	want := Identity{Username: "client-deployer", UID: "uid-sa-deployer", WorkloadIssuer: "https://ci.example",
		WorkloadSubject: "repo:acme/infra:environment:production", Rule: "deploy-from-ci"}
	if id.TokenID == "" {
		t.Fatal("no token ID")
	}
	id.TokenID = ""
	if id != want {
		t.Fatalf("got %+v", id)
	}
}

func TestTheBrokersOwnTokenIsRefusedOutsideItsConfiguration(t *testing.T) {
	vec := loadVector(t)
	keys := writeKeys(t, vec.Keys)
	at := func(d time.Duration) func() time.Time { return func() time.Time { return vec.Now.Add(d) } }
	for name, cfg := range map[string]Config{
		"another issuer":         {Issuer: "https://other.example", Audience: vec.Audience, KeysFile: keys, MaxLifetime: 10 * time.Minute, Now: at(time.Minute)},
		"another audience":       {Issuer: vec.Issuer, Audience: "https://other.example", KeysFile: keys, MaxLifetime: 10 * time.Minute, Now: at(time.Minute)},
		"expired":                {Issuer: vec.Issuer, Audience: vec.Audience, KeysFile: keys, MaxLifetime: 10 * time.Minute, Now: at(6 * time.Minute)},
		"a shorter lifetime cap": {Issuer: vec.Issuer, Audience: vec.Audience, KeysFile: keys, MaxLifetime: time.Minute, Now: at(time.Minute)},
		"no keys file":           {Issuer: vec.Issuer, Audience: vec.Audience, KeysFile: filepath.Join(t.TempDir(), "absent.json"), MaxLifetime: 10 * time.Minute, Now: at(time.Minute)},
		"a malformed keys file":  {Issuer: vec.Issuer, Audience: vec.Audience, KeysFile: writeKeys(t, []byte("{not json")), MaxLifetime: 10 * time.Minute, Now: at(time.Minute)},
		"another key":            {Issuer: vec.Issuer, Audience: vec.Audience, KeysFile: writeKeys(t, keysOnly(mldsaKeySet(t, newMLDSA(t)))), MaxLifetime: 10 * time.Minute, Now: at(time.Minute)},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := newVerifier(t, cfg).Verify(vec.Token); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	t.Run("a tampered signature", func(t *testing.T) {
		v := newVerifier(t, Config{Issuer: vec.Issuer, Audience: vec.Audience, KeysFile: keys, MaxLifetime: 10 * time.Minute, Now: at(time.Minute)})
		parts := strings.Split(vec.Token, ".")
		sig := []byte(parts[2])
		sig[10] ^= 1
		if _, err := v.Verify(parts[0] + "." + parts[1] + "." + string(sig)); err == nil {
			t.Fatal("accepted")
		}
	})
}

func newMLDSA(t *testing.T) *mldsa.PrivateKey {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// mldsaKeySet returns a key set holding key, with its thumbprint as its kid,
// as the broker publishes it, and that kid.
func mldsaKeySet(t *testing.T, key *mldsa.PrivateKey) ([]byte, string) {
	t.Helper()
	jwk := jose.JSONWebKey{Key: key.PublicKey(), Algorithm: string(algorithm), Use: "sig"}
	thumb, err := jwk.Thumbprint(crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	jwk.KeyID = base64.RawURLEncoding.EncodeToString(thumb)
	data, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{jwk}})
	if err != nil {
		t.Fatal(err)
	}
	return data, jwk.KeyID
}

func keysOnly(keys []byte, _ string) []byte { return keys }

// sign builds a compact JWS as the broker does, signing the signing input
// itself with an empty context.
func sign(t *testing.T, key *mldsa.PrivateKey, header, payload map[string]any) string {
	t.Helper()
	h, _ := json.Marshal(header)
	p, _ := json.Marshal(payload)
	input := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(p)
	sig, err := key.Sign(nil, []byte(input), nil)
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestEveryRuleOnTheClaimsIsEnforced(t *testing.T) {
	key := newMLDSA(t)
	now := time.Unix(1_800_000_000, 0)
	keys, kid := mldsaKeySet(t, key)
	v := newVerifier(t, Config{Issuer: "https://broker.example", Audience: "https://api.example",
		KeysFile: writeKeys(t, keys), MaxLifetime: 10 * time.Minute, Now: func() time.Time { return now }})
	good := func() (map[string]any, map[string]any) {
		return map[string]any{"alg": "ML-DSA-65", "kid": kid, "typ": "at+jwt"},
			map[string]any{"iss": "https://broker.example", "aud": "https://api.example", "sub": "uid-1", "username": "client-1",
				"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(), "jti": "j1", "client_id": "gw",
				"act": map[string]any{"iss": "https://ci.example", "sub": "job"}, "rule": "r"}
	}
	h, p := good()
	if _, err := v.Verify(sign(t, key, h, p)); err != nil {
		t.Fatalf("the good token: %v", err)
	}
	for name, change := range map[string]func(h, p map[string]any){
		"typ JWT":              func(h, _ map[string]any) { h["typ"] = "JWT" },
		"no typ":               func(h, _ map[string]any) { delete(h, "typ") },
		"unknown kid":          func(h, _ map[string]any) { h["kid"] = "k2" },
		"a system username":    func(_, p map[string]any) { p["username"] = "system:admin" },
		"no username":          func(_, p map[string]any) { delete(p, "username") },
		"no subject":           func(_, p map[string]any) { delete(p, "sub") },
		"groups":               func(_, p map[string]any) { p["groups"] = []string{"system:masters"} },
		"no jti":               func(_, p map[string]any) { delete(p, "jti") },
		"no actor":             func(_, p map[string]any) { delete(p, "act") },
		"no exp":               func(_, p map[string]any) { delete(p, "exp") },
		"issued in the future": func(_, p map[string]any) { p["iat"] = now.Add(time.Minute).Unix() },
		"two audiences":        func(_, p map[string]any) { p["aud"] = []string{"https://api.example", "https://other.example"} },
		"too long":             func(_, p map[string]any) { p["exp"] = now.Add(11 * time.Minute).Unix() },
		"an absurd exp":        func(_, p map[string]any) { p["exp"] = int64(math.MaxInt64) },
		"exp before iat":       func(_, p map[string]any) { p["exp"] = now.Add(-time.Minute).Unix() },
	} {
		t.Run(name, func(t *testing.T) {
			h, p := good()
			change(h, p)
			if _, err := v.Verify(sign(t, key, h, p)); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	t.Run("an audience array of one", func(t *testing.T) {
		h, p := good()
		p["aud"] = []string{"https://api.example"}
		if _, err := v.Verify(sign(t, key, h, p)); err != nil {
			t.Fatal(err)
		}
	})
}

func TestOnlyMLDSA65IsAccepted(t *testing.T) {
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys, _ := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &ec.PublicKey, KeyID: "k1", Algorithm: "ES256", Use: "sig"}}})
	if _, err := parseKeySet(keys); err == nil {
		t.Fatal("an ES256 key set was accepted")
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: ec}, (&jose.SignerOptions{}).WithType("at+jwt").WithHeader("kid", "k1"))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := jwt.Signed(signer).Claims(map[string]any{"iss": "https://broker.example"}).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	v := newVerifier(t, Config{Issuer: "https://broker.example", Audience: "a", KeysFile: writeKeys(t, keysOnly(mldsaKeySet(t, newMLDSA(t)))), MaxLifetime: time.Minute})
	if _, err := v.Verify(raw); err == nil {
		t.Fatal("an ES256 token was accepted")
	}
}

func TestRoutingNeedsACompactJWT(t *testing.T) {
	for _, raw := range []string{"", "opaque-token", "a.b", "a.b.c.d", "e30.e30.sig", "e30.eyJpc3MiOjF9.sig"} {
		if iss, ok := UnverifiedIssuer(raw); ok {
			t.Errorf("%q routed by %q", raw, iss)
		}
	}
}

func TestAKeysFileChangeIsPickedUp(t *testing.T) {
	vec := loadVector(t)
	path := writeKeys(t, keysOnly(mldsaKeySet(t, newMLDSA(t))))
	v := newVerifier(t, Config{Issuer: vec.Issuer, Audience: vec.Audience, KeysFile: path,
		MaxLifetime: 10 * time.Minute, Now: func() time.Time { return vec.Now.Add(time.Minute) }})
	if _, err := v.Verify(vec.Token); err == nil {
		t.Fatal("accepted with another key")
	}
	if err := os.WriteFile(path, vec.Keys, 0o600); err != nil {
		t.Fatal(err)
	}
	later := time.Now().Add(time.Second)
	if err := os.Chtimes(path, later, later); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(vec.Token); err != nil {
		t.Fatalf("after the keys changed: %v", err)
	}
}

// A planted key carrying another key's kid is refused: the kid must be the
// key's own thumbprint.
func TestAKeyMustCarryItsOwnThumbprintAsItsKid(t *testing.T) {
	vec := loadVector(t)
	var set struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.Unmarshal(vec.Keys, &set); err != nil {
		t.Fatal(err)
	}
	planted, _ := mldsaKeySet(t, newMLDSA(t))
	var plantedSet struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.Unmarshal(planted, &plantedSet); err != nil {
		t.Fatal(err)
	}
	plantedSet.Keys[0]["kid"] = set.Keys[0]["kid"] // borrow the broker's kid
	data, _ := json.Marshal(plantedSet)
	if _, err := parseKeySet(data); err == nil {
		t.Fatal("a key with a borrowed kid was accepted")
	}
	if _, err := parseKeySet(vec.Keys); err != nil {
		t.Fatalf("the broker's own key set: %v", err)
	}
}
