// Package keyset verifies the signing keys of workload identity issuers and publishes the usable ones in
// each issuer's status.
package keyset

import (
	"bytes"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

// RSA keys are usable from 2048 to 8192 bits.
const (
	minRSABits = 2048
	maxRSABits = 8192
)

var base64url = base64.RawURLEncoding.Strict()

// publicMembers are the members a published key keeps: what a verifier reads to check a signature.
var publicMembers = map[string]bool{"kty": true, "kid": true, "use": true, "alg": true, "crv": true,
	"x": true, "y": true, "n": true, "e": true}

// privateMembers are the JSON Web Key members that hold private key material (RFC 7518 section 6). They are
// matched in any letter case: a member such as "D" most likely holds private key material under a misspelled
// name, so its owner is told to rotate the key.
var privateMembers = map[string]bool{"d": true, "p": true, "q": true, "dp": true, "dq": true, "qi": true,
	"oth": true, "k": true}

// jwk holds the members a verifier reads. "alg" and "use" are pointers because an empty string is present,
// not absent: a verifier refuses it.
type jwk struct {
	Kty string  `json:"kty"`
	Kid string  `json:"kid"`
	Alg *string `json:"alg"`
	Crv string  `json:"crv"`
	X   string  `json:"x"`
	Y   string  `json:"y"`
	N   string  `json:"n"`
	E   string  `json:"e"`
	Use *string `json:"use"`
}

// errKeysMemberCase refuses a document with a member such as "Keys", which Go's JSON decoding would read as "keys".
var errKeysMemberCase = errors.New(`not a JSON Web Key Set: a member's name differs from "keys" only in letter case`)

// UsableKeys returns the keys of a JSON Web Key Set that a token verifier can use, as a compact key set
// in their original order, and a reason for each key it left out. A key is usable when it is an Ed25519
// key (EdDSA), a P-256 key on the curve (ES256), or an RSA key with an odd modulus of 2048 to 8192 bits and
// an exponent that is odd, at least 3 and fits in 31 bits (RS256); its "use" is "sig" or absent; its "alg", when present, names
// that algorithm; and it has a "kid" no other usable key has. A key that carries private key material is
// left out, so it is never published. Each kept key is published with its public members only, in their
// original order, and the checks read the key as published. Member names are matched exactly, as JSON Web
// Keys define them: a key with a member whose name differs from a JWK member only in letter case is left out.
// An error means the document is not a key set at all.
func UsableKeys(document string) (string, []string, error) {
	var members map[string]json.RawMessage
	if err := json.Unmarshal([]byte(document), &members); err != nil {
		return "", nil, fmt.Errorf("not a JSON Web Key Set: %w", err)
	}
	for name := range members {
		if name != "keys" && strings.EqualFold(name, "keys") {
			return "", nil, errKeysMemberCase
		}
	}
	var keys []json.RawMessage
	if raw, ok := members["keys"]; ok {
		if err := json.Unmarshal(raw, &keys); err != nil {
			return "", nil, fmt.Errorf("not a JSON Web Key Set: %w", err)
		}
	}
	kept := []json.RawMessage{}
	seen := map[string]bool{}
	var dropped []string
	for i, raw := range keys {
		public, reason := publicPart(raw)
		if reason != "" {
			// It is malformed or private, so nothing of its own is quoted, its kid included.
			dropped = append(dropped, fmt.Sprintf("key %d: %s", i, reason))
			continue
		}
		// Check the key as it is published.
		var key jwk
		if err := json.Unmarshal(public, &key); err != nil {
			dropped = append(dropped, fmt.Sprintf("key %d: a member has the wrong type", i))
			continue
		}
		if reason := unusable(key); reason != "" {
			dropped = append(dropped, fmt.Sprintf("key %d (kid %.64q): %s", i, key.Kid, reason))
			continue
		}
		if seen[key.Kid] {
			dropped = append(dropped, fmt.Sprintf("key %d (kid %.64q): kid is not unique", i, key.Kid))
			continue
		}
		seen[key.Kid] = true
		kept = append(kept, public)
	}
	out, err := json.Marshal(struct {
		Keys []json.RawMessage `json:"keys"`
	}{kept})
	if err != nil {
		return "", nil, err
	}
	return string(out), dropped, nil
}

// publicPart returns a key's public members, compact and in their original order, or a reason to leave the
// key out: it carries private key material, a member appears twice, or a member's name differs from a JWK
// member's only in letter case.
func publicPart(raw json.RawMessage) (json.RawMessage, string) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return nil, "not a JSON object"
	}
	var out bytes.Buffer
	out.WriteByte('{')
	names := map[string]bool{}
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return nil, "not a JSON object"
		}
		name, _ := token.(string)
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, "not a JSON object"
		}
		if names[name] {
			if !publicMembers[name] {
				// Any other name is the document's own text, which a server may have sent.
				return nil, "a member appears twice"
			}
			return nil, fmt.Sprintf("member %q appears twice", name)
		}
		names[name] = true
		if member, ok := privateMember(name); ok {
			return nil, fmt.Sprintf("it carries the private key member %q, so it is not published; "+
				"remove it from the key set and rotate the key", member)
		}
		if member, ok := caseVariant(name); ok {
			return nil, fmt.Sprintf("a member's name differs from the JWK member %q only in letter case", member)
		}
		if !publicMembers[name] || string(value) == "null" {
			continue
		}
		if out.Len() > 1 {
			out.WriteByte(',')
		}
		quoted, _ := json.Marshal(name)
		out.Write(quoted)
		out.WriteByte(':')
		if err := json.Compact(&out, value); err != nil {
			return nil, "not a JSON object"
		}
	}
	out.WriteByte('}')
	return out.Bytes(), ""
}

// caseVariant returns the public JWK member that name differs from only in letter case, as Go's JSON decoding
// would match it.
func caseVariant(name string) (string, bool) {
	for member := range publicMembers {
		if name != member && strings.EqualFold(name, member) {
			return member, true
		}
	}
	return "", false
}

// privateMember returns the private JWK member that name is, in any letter case.
func privateMember(name string) (string, bool) {
	for member := range privateMembers {
		if strings.EqualFold(name, member) {
			return member, true
		}
	}
	return "", false
}

// unusable says why a key cannot verify tokens, or returns "" when it can.
func unusable(key jwk) string {
	if key.Use != nil && *key.Use != "sig" {
		return `"use" is not "sig"`
	}
	if key.Kid == "" {
		return "no kid"
	}
	decoded := func(value string) []byte {
		b, err := base64url.DecodeString(value)
		if value == "" || err != nil || strings.ContainsAny(value, "\r\n") {
			return nil
		}
		return b
	}
	var algorithm string
	switch {
	case key.Kty == "OKP" && key.Crv == "Ed25519":
		if len(decoded(key.X)) != 32 {
			return "an Ed25519 key must be 32 bytes"
		}
		algorithm = "EdDSA"
	case key.Kty == "EC" && key.Crv == "P-256":
		x, y := decoded(key.X), decoded(key.Y)
		if len(x) != 32 || len(y) != 32 {
			return "a P-256 key's coordinates must be 32 bytes each"
		}
		if _, err := ecdh.P256().NewPublicKey(append(append([]byte{4}, x...), y...)); err != nil {
			return "a P-256 key's point is not on the curve"
		}
		algorithm = "ES256"
	case key.Kty == "RSA":
		e := decoded(key.E)
		if len(e) == 0 {
			return "an RSA key needs an exponent"
		}
		if exponent := new(big.Int).SetBytes(e); exponent.BitLen() > 31 || exponent.Cmp(big.NewInt(3)) < 0 || exponent.Bit(0) == 0 {
			return "an RSA key's exponent must be odd, at least 3, and fit in 31 bits"
		}
		modulus := new(big.Int).SetBytes(decoded(key.N))
		if bits := modulus.BitLen(); bits < minRSABits || bits > maxRSABits {
			return fmt.Sprintf("an RSA key must have %d to %d bits", minRSABits, maxRSABits)
		}
		if modulus.Bit(0) == 0 {
			// No RSA modulus is even, and a verifier refuses every signature under one.
			return "an RSA key's modulus must be odd"
		}
		algorithm = "RS256"
	default:
		return "only Ed25519, P-256 and RSA keys are supported"
	}
	if key.Alg != nil && *key.Alg != algorithm {
		return `"alg" does not match the key, which is ` + algorithm
	}
	return ""
}
