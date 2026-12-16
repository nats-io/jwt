/*
 * Copyright 2026 The NATS Authors
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package jwt

import (
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nkeys"

	v1jwt "github.com/nats-io/jwt/v2/v1compat"
)

// strictAlgs are the algorithms the strict JSON tests sign with.
var strictAlgs = []nkeys.Alg{nkeys.AlgEd25519, nkeys.AlgMLDSA44}

// strictKeys holds the keys of one algorithm for the strict JSON tests.
type strictKeys struct {
	alg     nkeys.Alg
	op      nkeys.KeyPair
	acc     nkeys.KeyPair
	opPub   string
	accPub  string
	userPub string
	skPub   string
	sk2Pub  string
	user2ID string
}

func newStrictKeys(t *testing.T, alg nkeys.Alg) strictKeys {
	t.Helper()
	op := newUpgradeKey(t, nkeys.PrefixByteOperator, alg)
	acc := newUpgradeKey(t, nkeys.PrefixByteAccount, alg)
	return strictKeys{
		alg:     alg,
		op:      op.kp,
		acc:     acc.kp,
		opPub:   op.pub,
		accPub:  acc.pub,
		userPub: newUpgradeKey(t, nkeys.PrefixByteUser, alg).pub,
		skPub:   newUpgradeKey(t, nkeys.PrefixByteAccount, alg).pub,
		sk2Pub:  newUpgradeKey(t, nkeys.PrefixByteAccount, alg).pub,
		user2ID: newUpgradeKey(t, nkeys.PrefixByteUser, alg).id,
	}
}

// forEachAlg runs f in a subtest named after each algorithm in strictAlgs,
// with new keys of that algorithm.
func forEachAlg(t *testing.T, f func(t *testing.T, k strictKeys)) {
	t.Helper()
	for _, alg := range strictAlgs {
		t.Run(alg.String(), func(t *testing.T) {
			f(t, newStrictKeys(t, alg))
		})
	}
}

// tokenJSON returns the header and payload JSON of token.
func tokenJSON(t *testing.T, token string) (string, string) {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("expected 3 chunks in %q", token)
	}
	h, err := decodeString(parts[0])
	AssertNoError(err, t)
	p, err := decodeString(parts[1])
	AssertNoError(err, t)
	return string(h), string(p)
}

// signJSON signs a v2 token whose header and payload are the given JSON
// texts, so a test can write member names and bytes encoding never writes.
func signJSON(t *testing.T, kp nkeys.KeyPair, header, payload string) string {
	t.Helper()
	toSign := encodeToString([]byte(header)) + "." + encodeToString([]byte(payload))
	sig, err := signJWTBytes(kp, []byte(toSign))
	AssertNoError(err, t)
	return toSign + "." + encodeToString(sig)
}

// signV1JSON signs a v1 token (legacy "ed25519" header, signature over the
// payload only) whose payload is the given JSON text.
func signV1JSON(t *testing.T, kp nkeys.KeyPair, payload string) string {
	t.Helper()
	h := encodeToString([]byte(`{"typ":"jwt","alg":"ed25519"}`))
	p := encodeToString([]byte(payload))
	sig, err := kp.Sign([]byte(p))
	AssertNoError(err, t)
	return h + "." + p + "." + encodeToString(sig)
}

// withMember adds member as the last member of the JSON object obj.
func withMember(t *testing.T, obj, member string) string {
	t.Helper()
	if !strings.HasSuffix(obj, "}") {
		t.Fatalf("not a JSON object: %s", obj)
	}
	return obj[:len(obj)-1] + "," + member + "}"
}

// withNatsMember adds member as the last member of the "nats" object, which
// encoding writes as the last member of a v2 payload.
func withNatsMember(t *testing.T, payload, member string) string {
	t.Helper()
	i := strings.LastIndex(payload, `"nats":{`)
	if i < 0 || !strings.HasSuffix(payload, "}}") || !json.Valid([]byte(payload[i+len(`"nats":`):len(payload)-1])) {
		t.Fatalf("payload does not end with the nats object: %s", payload)
	}
	return payload[:len(payload)-2] + "," + member + "}}"
}

// replaceOnce replaces the one occurrence of old in s with new.
func replaceOnce(t *testing.T, s, old, new string) string {
	t.Helper()
	if n := strings.Count(s, old); n != 1 {
		t.Fatalf("expected one %q in %s, found %d", old, s, n)
	}
	return strings.Replace(s, old, new, 1)
}

// strictDecoder is a public way to decode a token. issuerPub is the issuer's
// public key, for the decoders that take one.
type strictDecoder struct {
	name   string
	decode func(token, issuerPub string) (Claims, error)
}

// typedDecoders are the public decode functions that return claims of kind,
// for a token signed with alg. Only Ed25519 tokens are self-verifying.
func typedDecoders(alg nkeys.Alg, kind ClaimType) []strictDecoder {
	ds := []strictDecoder{
		{"ParseUnverified", func(token, _ string) (Claims, error) {
			ut, err := ParseUnverified(token)
			if err != nil {
				return nil, err
			}
			return ut.UnverifiedClaims(), nil
		}},
		{"DecodeWithKey", func(token, pub string) (Claims, error) {
			return DecodeWithKey(token, pub)
		}},
	}
	if alg.IsPostQuantum() {
		return ds
	}
	ds = append(ds, strictDecoder{"Decode", func(token, _ string) (Claims, error) {
		return Decode(token)
	}})
	switch kind {
	case UserClaim:
		ds = append(ds, strictDecoder{"DecodeUserClaims", func(token, _ string) (Claims, error) {
			return DecodeUserClaims(token)
		}})
	case AccountClaim:
		ds = append(ds, strictDecoder{"DecodeAccountClaims", func(token, _ string) (Claims, error) {
			return DecodeAccountClaims(token)
		}})
	case OperatorClaim:
		ds = append(ds, strictDecoder{"DecodeOperatorClaims", func(token, _ string) (Claims, error) {
			return DecodeOperatorClaims(token)
		}})
	case ActivationClaim:
		ds = append(ds, strictDecoder{"DecodeActivationClaims", func(token, _ string) (Claims, error) {
			return DecodeActivationClaims(token)
		}})
	case AuthorizationRequestClaim:
		ds = append(ds, strictDecoder{"DecodeAuthorizationRequestClaims", func(token, _ string) (Claims, error) {
			return DecodeAuthorizationRequestClaims(token)
		}})
	case AuthorizationResponseClaim:
		ds = append(ds, strictDecoder{"DecodeAuthorizationResponseClaims", func(token, _ string) (Claims, error) {
			return DecodeAuthorizationResponseClaims(token)
		}})
	}
	return ds
}

// genericDecoders are the public decode functions that return GenericClaims.
func genericDecoders(alg nkeys.Alg) []strictDecoder {
	ds := []strictDecoder{
		{"ParseGenericUnverified", func(token, _ string) (Claims, error) {
			ut, err := ParseGenericUnverified(token)
			if err != nil {
				return nil, err
			}
			return ut.UnverifiedClaims(), nil
		}},
		{"DecodeGenericWithKey", func(token, pub string) (Claims, error) {
			return DecodeGenericWithKey(token, pub)
		}},
	}
	if !alg.IsPostQuantum() {
		ds = append(ds, strictDecoder{"DecodeGeneric", func(token, _ string) (Claims, error) {
			return DecodeGeneric(token)
		}})
	}
	return ds
}

func allDecoders(alg nkeys.Alg, kind ClaimType) []strictDecoder {
	return append(typedDecoders(alg, kind), genericDecoders(alg)...)
}

// pubAllow returns the publish allow list of user claims decoded typed or
// generic, joined with commas.
func pubAllow(t *testing.T, c Claims) string {
	t.Helper()
	switch c := c.(type) {
	case *UserClaims:
		return strings.Join(c.Pub.Allow, ",")
	case *GenericClaims:
		pub, _ := c.Data["pub"].(map[string]interface{})
		allow, _ := pub["allow"].([]interface{})
		var s []string
		for _, a := range allow {
			s = append(s, fmt.Sprint(a))
		}
		return strings.Join(s, ",")
	}
	t.Fatalf("unexpected claims type %T", c)
	return ""
}

func subject(_ *testing.T, c Claims) string {
	return c.Claims().Subject
}

// userPayload encodes user claims that may publish to "public.>" and returns
// the token's header and payload JSON.
func userPayload(t *testing.T, k strictKeys) (string, string) {
	t.Helper()
	uc := NewUserClaims(k.userPub)
	uc.Pub.Allow.Add("public.>")
	return tokenJSON(t, encode(uc, k.acc, t))
}

// assertCaseVariantRefused checks that every decoder in ds refuses token with
// ErrCaseVariantMember.
func assertCaseVariantRefused(t *testing.T, ds []strictDecoder, token, issuerPub string) {
	t.Helper()
	for _, d := range ds {
		if _, err := d.decode(token, issuerPub); !errors.Is(err, ErrCaseVariantMember) {
			t.Fatalf("%s: got error %v, want %v", d.name, err, ErrCaseVariantMember)
		}
	}
}

// mustDecode decodes token with d and fails the test if d refuses it.
func mustDecode(t *testing.T, d strictDecoder, token, issuerPub string) Claims {
	t.Helper()
	c, err := d.decode(token, issuerPub)
	if err != nil {
		t.Fatalf("%s: %v", d.name, err)
	}
	return c
}

// assertRefused checks that every decoder in ds refuses token.
func assertRefused(t *testing.T, ds []strictDecoder, token, issuerPub string) {
	t.Helper()
	for _, d := range ds {
		if _, err := d.decode(token, issuerPub); err == nil {
			t.Fatalf("%s: expected the token to be refused", d.name)
		}
	}
}

func TestStrictJSONCaseVariantMembersRefused(t *testing.T) {
	forEachAlg(t, func(t *testing.T, k strictKeys) {
		header, payload := userPayload(t, k)

		cases := []struct {
			name    string
			payload string
			get     func(*testing.T, Claims) string
			v1      string // what encoding/json (v1) rules read
			generic string // what the GenericClaims decoders read, "" if they refuse the token too
		}{
			{"NATS after nats", withMember(t, payload, `"NATS":{"pub":{"allow":[">"]}}`), pubAllow, ">", ""},
			// GenericClaims keeps the nats object as a map, so it has no
			// known member names below "nats".
			{"PUB after pub", withNatsMember(t, payload, `"PUB":{"allow":[">"]}`), pubAllow, ">", "public.>"},
			{"SUB after sub", withMember(t, payload, fmt.Sprintf(`"SUB":%q`, k.user2ID)), subject, k.user2ID, ""},
			{"long s sub after sub", withMember(t, payload, fmt.Sprintf(`"%cub":%q`, 'ſ', k.user2ID)), subject, k.user2ID, ""},
			{"NAME without name", withMember(t, payload, `"NAME":"x"`), func(_ *testing.T, c Claims) string { return c.Claims().Name }, "x", ""},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var v1 UserClaims
				AssertNoError(json.Unmarshal([]byte(tc.payload), &v1), t)
				AssertEquals(tc.v1, tc.get(t, &v1), t)

				token := signJSON(t, k.acc, header, tc.payload)
				if tc.generic == "" {
					assertCaseVariantRefused(t, allDecoders(k.alg, UserClaim), token, k.accPub)
					return
				}
				assertCaseVariantRefused(t, typedDecoders(k.alg, UserClaim), token, k.accPub)
				for _, d := range genericDecoders(k.alg) {
					c := mustDecode(t, d, token, k.accPub)
					if got := tc.get(t, c); got != tc.generic {
						t.Fatalf("%s: got %q, want %q", d.name, got, tc.generic)
					}
				}
			})
		}
	})
}

// TestStrictJSONCaseVariantMembersWithoutEffect pins which case variants are
// accepted: only one that has no exactly matching member and whose value is
// the value the token holds without it. A variant next to the exactly
// matching member is refused even when both values are equal.
func TestStrictJSONCaseVariantMembersWithoutEffect(t *testing.T) {
	forEachAlg(t, func(t *testing.T, k strictKeys) {
		header, payload := userPayload(t, k)
		base, err := DecodeWithKey(signJSON(t, k.acc, header, payload), k.accPub)
		AssertNoError(err, t)

		for name, p := range map[string]string{
			"NAME empty without name": withMember(t, payload, `"NAME":""`),
			"EXP zero without exp":    withMember(t, payload, `"EXP":0`),
		} {
			token := signJSON(t, k.acc, header, p)
			for _, d := range allDecoders(k.alg, UserClaim) {
				c, err := d.decode(token, k.accPub)
				if err != nil {
					t.Fatalf("%s %s: %v", name, d.name, err)
				}
				AssertEquals(base.Claims().Subject, c.Claims().Subject, t)
				AssertEquals("", c.Claims().Name, t)
				AssertEquals(int64(0), c.Claims().Expires, t)
			}
		}

		token := signJSON(t, k.acc, header, withMember(t, payload, fmt.Sprintf(`"SUB":%q`, base.Claims().Subject)))
		assertCaseVariantRefused(t, allDecoders(k.alg, UserClaim), token, k.accPub)
	})
}

// TestStrictJSONCaseVariantMembersRefusedOtherClaims checks that operator,
// activation, authorization request and authorization response claims refuse
// case variants of member names, as user claims do.
func TestStrictJSONCaseVariantMembersRefusedOtherClaims(t *testing.T) {
	forEachAlg(t, func(t *testing.T, k strictKeys) {
		server := newUpgradeKey(t, nkeys.PrefixByteServer, k.alg)
		srv, srvPub, srvID := server.kp, server.pub, server.id
		srv2ID := newUpgradeKey(t, nkeys.PrefixByteServer, k.alg).id
		user2Pub := newUpgradeKey(t, nkeys.PrefixByteUser, k.alg).pub

		opHeader, op := tokenJSON(t, encode(NewOperatorClaims(k.opPub), k.op, t))

		act := NewActivationClaims(k.skPub)
		act.ImportSubject = "svc.a"
		act.ImportType = Service
		actHeader, activation := tokenJSON(t, encode(act, k.acc, t))

		req := NewAuthorizationRequestClaims(k.userPub)
		req.Server.Name = "srv"
		req.UserNkey = k.userPub
		reqHeader, request := tokenJSON(t, encode(req, srv, t))

		resp := NewAuthorizationResponseClaims(k.userPub)
		resp.Audience = srvID
		resp.Jwt = "jwt"
		respHeader, response := tokenJSON(t, encode(resp, k.acc, t))

		operatorOf := func(c Claims) *OperatorClaims { return c.(*OperatorClaims) }
		activationOf := func(c Claims) *ActivationClaims { return c.(*ActivationClaims) }
		requestOf := func(c Claims) *AuthorizationRequestClaims { return c.(*AuthorizationRequestClaims) }
		responseOf := func(c Claims) *AuthorizationResponseClaims { return c.(*AuthorizationResponseClaims) }

		cases := []struct {
			name      string
			kind      ClaimType
			header    string
			payload   string
			signer    nkeys.KeyPair
			issuerPub string
			v1Target  func() Claims
			get       func(Claims) string
			v1        string // what encoding/json (v1) rules read
		}{
			{"operator SUB after sub", OperatorClaim, opHeader, withMember(t, op, fmt.Sprintf(`"SUB":%q`, k.accPub)), k.op, k.opPub,
				func() Claims { return &OperatorClaims{} }, func(c Claims) string { return c.Claims().Subject }, k.accPub},
			{"operator SYSTEM_ACCOUNT", OperatorClaim, opHeader, withNatsMember(t, op, fmt.Sprintf(`"SYSTEM_ACCOUNT":%q`, k.accPub)), k.op, k.opPub,
				func() Claims { return &OperatorClaims{} }, func(c Claims) string { return operatorOf(c).SystemAccount }, k.accPub},
			{"operator STRICT_SIGNING_KEY_USAGE", OperatorClaim, opHeader, withNatsMember(t, op, `"STRICT_SIGNING_KEY_USAGE":true`), k.op, k.opPub,
				func() Claims { return &OperatorClaims{} }, func(c Claims) string { return fmt.Sprint(operatorOf(c).StrictSigningKeyUsage) }, "true"},
			{"activation SUBJECT", ActivationClaim, actHeader, withNatsMember(t, activation, `"SUBJECT":"evil.>"`), k.acc, k.accPub,
				func() Claims { return &ActivationClaims{} }, func(c Claims) string { return string(activationOf(c).ImportSubject) }, "evil.>"},
			{"activation KIND", ActivationClaim, actHeader, withNatsMember(t, activation, `"KIND":"stream"`), k.acc, k.accPub,
				func() Claims { return &ActivationClaims{} }, func(c Claims) string { return fmt.Sprint(activationOf(c).ImportType) }, fmt.Sprint(Stream)},
			{"authorization request USER_NKEY", AuthorizationRequestClaim, reqHeader, withNatsMember(t, request, fmt.Sprintf(`"USER_NKEY":%q`, user2Pub)), srv, srvPub,
				func() Claims { return &AuthorizationRequestClaims{} }, func(c Claims) string { return requestOf(c).UserNkey }, user2Pub},
			{"authorization response AUD after aud", AuthorizationResponseClaim, respHeader, withMember(t, response, fmt.Sprintf(`"AUD":%q`, srv2ID)), k.acc, k.accPub,
				func() Claims { return &AuthorizationResponseClaims{} }, func(c Claims) string { return c.Claims().Audience }, srv2ID},
			{"authorization response JWT", AuthorizationResponseClaim, respHeader, withNatsMember(t, response, `"JWT":"other"`), k.acc, k.accPub,
				func() Claims { return &AuthorizationResponseClaims{} }, func(c Claims) string { return responseOf(c).Jwt }, "other"},
			{"authorization response ERROR", AuthorizationResponseClaim, respHeader, withNatsMember(t, response, `"ERROR":"denied"`), k.acc, k.accPub,
				func() Claims { return &AuthorizationResponseClaims{} }, func(c Claims) string { return responseOf(c).Error }, "denied"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				v1 := tc.v1Target()
				AssertNoError(json.Unmarshal([]byte(tc.payload), v1), t)
				AssertEquals(tc.v1, tc.get(v1), t)

				token := signJSON(t, tc.signer, tc.header, tc.payload)
				assertCaseVariantRefused(t, typedDecoders(k.alg, tc.kind), token, tc.issuerPub)
			})
		}
	})
}

// TestStrictJSONCaseVariantRestrictiveMembersRefused checks that a case
// variant of a member that restricts a token is refused. encoding/json (v1)
// rules applied the restriction, and a parser that matches names exactly
// would drop it.
func TestStrictJSONCaseVariantRestrictiveMembersRefused(t *testing.T) {
	forEachAlg(t, func(t *testing.T, k strictKeys) {
		header, payload := userPayload(t, k)
		past := time.Now().Add(-time.Hour).Unix()

		cases := []struct {
			name    string
			payload string
			get     func(*UserClaims) string
			v1      string // what encoding/json (v1) rules read
		}{
			{"EXP in the past", withMember(t, payload, fmt.Sprintf(`"EXP":%d`, past)),
				func(c *UserClaims) string { return fmt.Sprint(c.Expires) }, fmt.Sprint(past)},
			{"Deny inside pub", replaceOnce(t, payload, `"pub":{`, `"pub":{"Deny":["secret.>"],`),
				func(c *UserClaims) string { return strings.Join(c.Pub.Deny, ",") }, "secret.>"},
			{"Src inside nats", withNatsMember(t, payload, `"Src":["10.0.0.0/8"]`),
				func(c *UserClaims) string { return strings.Join(c.Src, ",") }, "10.0.0.0/8"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var v1 UserClaims
				AssertNoError(json.Unmarshal([]byte(tc.payload), &v1), t)
				AssertEquals(tc.v1, tc.get(&v1), t)

				token := signJSON(t, k.acc, header, tc.payload)
				assertCaseVariantRefused(t, typedDecoders(k.alg, UserClaim), token, k.accPub)
			})
		}
	})
}

func TestStrictJSONDuplicateMembersRefused(t *testing.T) {
	forEachAlg(t, func(t *testing.T, k strictKeys) {
		userHeader, user := userPayload(t, k)
		accHeader, acc := tokenJSON(t, encode(NewAccountClaims(k.accPub), k.op, t))

		cases := []struct {
			name      string
			kind      ClaimType
			header    string
			payload   string
			signer    nkeys.KeyPair
			issuerPub string
			v1        Claims
		}{
			{"sub", UserClaim, userHeader, withMember(t, user, fmt.Sprintf(`"sub":%q`, k.user2ID)), k.acc, k.accPub, &UserClaims{}},
			{"escaped sub", UserClaim, userHeader, withMember(t, user, fmt.Sprintf(`"\u0073ub":%q`, k.user2ID)), k.acc, k.accPub, &UserClaims{}},
			{"nats", UserClaim, userHeader, withMember(t, user, `"nats":{"pub":{"allow":[">"]}}`), k.acc, k.accPub, &UserClaims{}},
			{"pub inside nats", UserClaim, userHeader, withNatsMember(t, user, `"pub":{"allow":[">"]}`), k.acc, k.accPub, &UserClaims{}},
			{"inside unknown member", UserClaim, userHeader, withMember(t, user, `"x_ext":{"a":1,"a":2}`), k.acc, k.accPub, &UserClaims{}},
			{"revocations key", AccountClaim, accHeader, withNatsMember(t, acc, fmt.Sprintf(`"revocations":{%q:1,%q:2}`, k.userPub, k.userPub)), k.op, k.opPub, &AccountClaims{}},
			{"tiered limits key", AccountClaim, accHeader, replaceOnce(t, acc, `"limits":{`, `"limits":{"tiered_limits":{"R1":{"mem_storage":1},"R1":{"mem_storage":2}},`), k.op, k.opPub, &AccountClaims{}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				AssertNoError(json.Unmarshal([]byte(tc.payload), tc.v1), t)

				token := signJSON(t, tc.signer, tc.header, tc.payload)
				assertRefused(t, allDecoders(k.alg, tc.kind), token, tc.issuerPub)
			})
		}
	})
}

// TestStrictJSONInvalidUTF8Accepted checks that invalid UTF-8 and unpaired
// surrogate escapes are accepted and read as encoding/json (v1) reads them,
// as before token decoding became strict: each decoder returns the claims
// encoding/json decodes from the same payload.
func TestStrictJSONInvalidUTF8Accepted(t *testing.T) {
	forEachAlg(t, func(t *testing.T, k strictKeys) {
		header, payload := userPayload(t, k)

		cases := []struct {
			name    string
			payload string
		}{
			{"string value", withMember(t, payload, "\"name\":\"bad\xff\"")},
			{"string value inside nats", withNatsMember(t, payload, "\"tags\":[\"bad\xff\"]")},
			{"member name", withMember(t, payload, "\"bad\xff\":1")},
			{"lone surrogate escape", withMember(t, payload, `"name":"\ud800"`)},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var v1 UserClaims
				AssertNoError(json.Unmarshal([]byte(tc.payload), &v1), t)
				var v1g GenericClaims
				AssertNoError(json.Unmarshal([]byte(tc.payload), &v1g), t)

				token := signJSON(t, k.acc, header, tc.payload)
				for _, d := range typedDecoders(k.alg, UserClaim) {
					c := mustDecode(t, d, token, k.accPub)
					if !reflect.DeepEqual(&v1, c) {
						t.Fatalf("%s: decoded %#v, want %#v", d.name, c, &v1)
					}
				}
				for _, d := range genericDecoders(k.alg) {
					c := mustDecode(t, d, token, k.accPub)
					if !reflect.DeepEqual(&v1g, c) {
						t.Fatalf("%s: decoded %#v, want %#v", d.name, c, &v1g)
					}
				}
			})
		}
	})
}

// TestStrictJSONLatin1Name checks that a token whose claims hold a Latin-1
// byte, as jwt.js writes "José", is accepted by every decoder with the byte
// read as U+FFFD.
func TestStrictJSONLatin1Name(t *testing.T) {
	forEachAlg(t, func(t *testing.T, k strictKeys) {
		header, payload := userPayload(t, k)
		token := signJSON(t, k.acc, header, withMember(t, payload, "\"name\":\"Jos\xe9\""))
		for _, d := range allDecoders(k.alg, UserClaim) {
			c := mustDecode(t, d, token, k.accPub)
			AssertEquals("Jos\uFFFD", c.Claims().Name, t)
		}
	})
}

// TestStrictJSONInvalidUTF8NamesRepeated pins how names that differ only in
// invalid UTF-8 bytes are read: both read as the same name with U+FFFD, so
// they are repeated names and the token is refused. encoding/json (v1) rules
// accept them and keep the last one.
func TestStrictJSONInvalidUTF8NamesRepeated(t *testing.T) {
	forEachAlg(t, func(t *testing.T, k strictKeys) {
		userHeader, user := userPayload(t, k)
		accHeader, acc := tokenJSON(t, encode(NewAccountClaims(k.accPub), k.op, t))
		genHeader, gen := tokenJSON(t, encode(NewGenericClaims(k.userPub), k.acc, t))

		cases := []struct {
			name      string
			kind      ClaimType
			header    string
			payload   string
			signer    nkeys.KeyPair
			issuerPub string
			v1        Claims
		}{
			{"unknown members", UserClaim, userHeader, withMember(t, user, "\"x\xff\":1,\"x\xfe\":2"), k.acc, k.accPub, &UserClaims{}},
			{"unknown member and its U+FFFD spelling", UserClaim, userHeader, withMember(t, user, "\"x\xff\":1,\"x\\ufffd\":2"), k.acc, k.accPub, &UserClaims{}},
			{"generic data keys", GenericClaim, genHeader, replaceOnce(t, gen, `"nats":{`, "\"nats\":{\"k\xff\":1,\"k\xfe\":2,"), k.acc, k.accPub, &GenericClaims{}},
			{"revocations keys", AccountClaim, accHeader, withNatsMember(t, acc, fmt.Sprintf("\"revocations\":{\"%s\xff\":1,\"%s\xfe\":2}", k.userPub[:20], k.userPub[:20])), k.op, k.opPub, &AccountClaims{}},
			{"signing key scope members", AccountClaim, accHeader, withNatsMember(t, acc, fmt.Sprintf("\"signing_keys\":[{\"kind\":\"user_scope\",\"key\":%q,\"x\xff\":1,\"x\xfe\":2}]", k.skPub)), k.op, k.opPub, &AccountClaims{}},
			{"header members", UserClaim, "{\"typ\":\"JWT\",\"alg\":" + fmt.Sprintf("%q", joseAlgForNKeyAlg(t, k.alg)) + ",\"x\xff\":1,\"x\xfe\":2}", user, k.acc, k.accPub, nil},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if tc.v1 != nil {
					AssertNoError(json.Unmarshal([]byte(tc.payload), tc.v1), t)
				}
				token := signJSON(t, tc.signer, tc.header, tc.payload)
				for _, d := range allDecoders(k.alg, tc.kind) {
					_, err := d.decode(token, tc.issuerPub)
					if err == nil || !strings.Contains(err.Error(), "duplicate object member name") {
						t.Fatalf("%s: got error %v, want a duplicate member name", d.name, err)
					}
				}
			})
		}
	})
}

func TestStrictJSONHeader(t *testing.T) {
	forEachAlg(t, func(t *testing.T, k strictKeys) {
		_, payload := userPayload(t, k)
		jose := joseAlgForNKeyAlg(t, k.alg)
		other := AlgorithmMLDSA65
		if k.alg.IsPostQuantum() {
			other = AlgorithmNkey
		}

		// The header is read by exact lookups of "typ" and "alg", so a case
		// variant of either is ignored, as before this package decoded
		// strictly. Invalid UTF-8 is read as U+FFFD, as before.
		accepted := []string{
			fmt.Sprintf(`{"typ":"JWT","alg":%q,"ALG":%q}`, jose, other),
			fmt.Sprintf(`{"typ":"JWT","alg":%q,"Alg":"none","TYP":"bogus"}`, jose),
			fmt.Sprintf("{\"typ\":\"JWT\",\"alg\":%q,\"bad\xff\":1}", jose),
		}
		for _, h := range accepted {
			token := signJSON(t, k.acc, h, payload)
			for _, d := range allDecoders(k.alg, UserClaim) {
				if _, err := d.decode(token, k.accPub); err != nil {
					t.Fatalf("%s %s: %v", d.name, h, err)
				}
			}
			ut, err := ParseUnverified(token)
			AssertNoError(err, t)
			AssertEquals(jose, ut.Algorithm(), t)
		}

		refused := []string{
			fmt.Sprintf(`{"typ":"JWT","alg":%q,"alg":%q}`, jose, jose),
			fmt.Sprintf(`{"typ":"JWT","alg":%q,"alg":%q}`, other, jose),
			fmt.Sprintf(`{"typ":"JWT","typ":"JWT","alg":%q}`, jose),
			fmt.Sprintf(`{"TYP":"JWT","ALG":%q}`, jose),
		}
		for _, h := range refused {
			token := signJSON(t, k.acc, h, payload)
			for _, d := range allDecoders(k.alg, UserClaim) {
				if _, err := d.decode(token, k.accPub); err == nil {
					t.Fatalf("%s: expected header %s to be refused", d.name, h)
				}
			}
		}
	})
}

func TestStrictJSONSigningKeyScope(t *testing.T) {
	forEachAlg(t, func(t *testing.T, k strictKeys) {
		ac := NewAccountClaims(k.accPub)
		us := NewUserScope()
		us.Key = k.skPub
		us.Role = "dev"
		us.Description = "developers"
		us.Template.Pub.Allow.Add("dev.>")
		ac.SigningKeys.AddScopedSigner(us)
		header, payload := tokenJSON(t, encode(ac, k.op, t))

		scope := func(t *testing.T, c Claims, key string) *UserScope {
			t.Helper()
			ac, ok := c.(*AccountClaims)
			if !ok {
				t.Fatalf("unexpected claims type %T", c)
			}
			s, ok := ac.SigningKeys.GetScope(key)
			if !ok || s == nil {
				t.Fatalf("no scope for %s in %v", key, ac.SigningKeys.Keys())
			}
			return s.(*UserScope)
		}

		cases := []struct {
			name    string
			payload string
			v1Key   string // the key encoding/json (v1) rules file the scope under; "" if they refuse it
			v1Role  string
		}{
			{"ROLE without role", replaceOnce(t, payload, `"role":"dev"`, `"ROLE":"admin"`), k.skPub, "admin"},
			{"ROLE and role", replaceOnce(t, payload, `"role":"dev"`, `"role":"dev","ROLE":"admin"`), k.skPub, "dev"},
			{"ROLE equal to role", replaceOnce(t, payload, `"role":"dev"`, `"role":"dev","ROLE":"dev"`), k.skPub, "dev"},
			{"KIND and kind", replaceOnce(t, payload, `"kind":"user_scope"`, `"kind":"user_scope","KIND":"bogus"`), "", ""},
			{"Kelvin sign key after key", replaceOnce(t, payload, `"role":"dev"`, fmt.Sprintf(`"role":"dev","%cey":%q`, '\u212a', k.sk2Pub)), k.sk2Pub, "dev"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var v1 AccountClaims
				if err := json.Unmarshal([]byte(tc.payload), &v1); tc.v1Key == "" {
					AssertError(err, t)
				} else {
					AssertNoError(err, t)
					AssertEquals(tc.v1Role, scope(t, &v1, tc.v1Key).Role, t)
				}

				token := signJSON(t, k.op, header, tc.payload)
				assertCaseVariantRefused(t, typedDecoders(k.alg, AccountClaim), token, k.opPub)
			})
		}

		// The scope as encoded decodes.
		token := signJSON(t, k.op, header, payload)
		for _, d := range typedDecoders(k.alg, AccountClaim) {
			c := mustDecode(t, d, token, k.opPub)
			s := scope(t, c, k.skPub)
			AssertEquals(UserScopeType, s.Kind, t)
			AssertEquals(k.skPub, s.Key, t)
			AssertEquals("dev", s.Role, t)
			AssertEquals("developers", s.Description, t)
			AssertEquals("dev.>", strings.Join(s.Template.Pub.Allow, ","), t)
			AssertEquals(int64(NoLimit), s.Template.Subs, t)
			AssertEquals(1, len(c.(*AccountClaims).SigningKeys), t)
		}

		// A scope whose kind is only given in another case is refused, as before.
		token = signJSON(t, k.op, header, replaceOnce(t, payload, `"kind":"user_scope"`, `"KIND":"user_scope"`))
		assertRefused(t, typedDecoders(k.alg, AccountClaim), token, k.opPub)
	})
}

func TestStrictJSONCustomTypesDecode(t *testing.T) {
	forEachAlg(t, func(t *testing.T, k strictKeys) {

		ac := NewAccountClaims(k.accPub)
		ac.Exports.Add(
			&Export{Name: "headers", Subject: "svc.headers", Type: Service, Latency: &ServiceLatency{Sampling: Headers, Results: "lat.headers"}},
			&Export{Name: "fifty", Subject: "svc.fifty", Type: Service, Latency: &ServiceLatency{Sampling: 50, Results: "lat.fifty"}},
			&Export{Name: "stream", Subject: "stream.a", Type: Stream},
		)
		us := NewUserScope()
		us.Key = k.skPub
		ac.SigningKeys.AddScopedSigner(us)
		ac.SigningKeys.Add(k.sk2Pub)
		token := encode(ac, k.op, t)
		for _, d := range typedDecoders(k.alg, AccountClaim) {
			c := mustDecode(t, d, token, k.opPub)
			got := c.(*AccountClaims)
			AssertEquals(3, len(got.Exports), t)
			byName := map[string]*Export{}
			for _, e := range got.Exports {
				byName[e.Name] = e
			}
			AssertEquals(Service, byName["headers"].Type, t)
			AssertEquals(Headers, byName["headers"].Latency.Sampling, t)
			AssertEquals(Service, byName["fifty"].Type, t)
			AssertEquals(SamplingRate(50), byName["fifty"].Latency.Sampling, t)
			AssertEquals(Stream, byName["stream"].Type, t)
			s, ok := got.SigningKeys.GetScope(k.skPub)
			AssertTrue(ok && s != nil, t)
			AssertEquals(UserScopeType, s.(*UserScope).Kind, t)
			s, ok = got.SigningKeys.GetScope(k.sk2Pub)
			AssertTrue(ok && s == nil, t)
		}

		uc := NewUserClaims(k.userPub)
		uc.Src.Set("1.2.3.4/32,10.0.0.0/8")
		header, payload := tokenJSON(t, encode(uc, k.acc, t))
		array := `"src":["1.2.3.4/32","10.0.0.0/8"]`
		for name, p := range map[string]string{
			"array":  payload,
			"string": replaceOnce(t, payload, array, `"src":"1.2.3.4/32, 10.0.0.0/8"`),
		} {
			token := signJSON(t, k.acc, header, p)
			for _, d := range typedDecoders(k.alg, UserClaim) {
				c, err := d.decode(token, k.accPub)
				if err != nil {
					t.Fatalf("%s %s: %v", name, d.name, err)
				}
				src := c.(*UserClaims).Src
				AssertEquals(2, len(src), t)
				AssertTrue(src.Contains("1.2.3.4/32"), t)
				AssertTrue(src.Contains("10.0.0.0/8"), t)
			}
		}
	})
}

// TestStrictJSONCustomTypesMatchV1 pins how code outside token decoding
// decodes the custom types with encoding/json (v1) and encoding/json/v2: the
// values and errors below are the ones these callers got before token decoding
// became strict. It also checks that unmarshalStrict decodes the same JSON the
// same way, as it has no case-variant or repeated member names and no invalid
// UTF-8.
func TestStrictJSONCustomTypesMatchV1(t *testing.T) {
	ak := publicKey(createAccountNKey(t), t)
	scope := func(set func(*UserScope)) SigningKeys {
		us := NewUserScope()
		us.Key = ak
		if set != nil {
			set(us)
		}
		return SigningKeys{ak: us}
	}
	cases := []struct {
		in   string
		want any    // the decoded value; its type is the type decoded into
		err  string // the encoding/json (v1) error text, "" for no error
	}{
		{`"headers"`, Headers, ""},
		{`"HEADERS"`, Headers, ""},
		{`50`, SamplingRate(50), ""},
		{`0`, SamplingRate(0), ""},
		{`101`, SamplingRate(101), ""},
		{`null`, SamplingRate(0), ""},
		{`"50"`, SamplingRate(0), "json: cannot unmarshal string into Go value of type int"},
		{`1.5`, SamplingRate(0), "json: cannot unmarshal number 1.5 into Go value of type int"},
		{`true`, SamplingRate(0), "json: cannot unmarshal bool into Go value of type int"},
		{`{}`, SamplingRate(0), "json: cannot unmarshal object into Go value of type int"},

		{`"stream"`, Stream, ""},
		{`"service"`, Service, ""},
		{`"Stream"`, ExportType(0), `unknown export type "Stream"`},
		{`null`, ExportType(0), `unknown export type ""`},
		{`123`, ExportType(0), "json: cannot unmarshal number into Go value of type string"},
		{`"bogus"`, ExportType(0), `unknown export type "bogus"`},

		{`["1.2.3.4/32","A"]`, CIDRList{"1.2.3.4/32", "A"}, ""},
		{`"1.2.3.4/32,10.0.0.0/8"`, CIDRList{"1.2.3.4/32", "10.0.0.0/8"}, ""},
		{`"A, B"`, CIDRList{"a", "b"}, ""},
		{`""`, CIDRList{}, ""},
		{`null`, CIDRList(nil), ""},
		{`[]`, CIDRList{}, ""},
		{`123`, CIDRList(nil), "json: cannot unmarshal number into Go value of type string"},
		{`[1]`, CIDRList(nil), "json: cannot unmarshal array into Go value of type string"},
		{`{}`, CIDRList(nil), "json: cannot unmarshal object into Go value of type string"},

		{`"user_scope"`, UserScopeType, ""},
		{`"USER_SCOPE"`, ScopeType(0), `unknown scope type "unknown"`},
		{`null`, ScopeType(0), `unknown scope type "unknown"`},
		{`1`, ScopeType(0), "json: cannot unmarshal number into Go value of type string"},
		{`"bogus"`, ScopeType(0), `unknown scope type "unknown"`},

		{fmt.Sprintf(`[%q]`, ak), SigningKeys{ak: nil}, ""},
		{fmt.Sprintf(`[%q,%q]`, ak, ak), SigningKeys{ak: nil}, ""},
		{fmt.Sprintf(`[{"kind":"user_scope","key":%q,"role":"r","template":{"subs":10,"pub":{"allow":["a"]}},"description":"d"}]`, ak),
			scope(func(us *UserScope) {
				us.Role = "r"
				us.Description = "d"
				us.Template.Subs = 10
				us.Template.Pub.Allow.Add("a")
			}), ""},
		{fmt.Sprintf(`[{"kind":"user_scope","key":%q,"template":{"subs":1e2}}]`, ak),
			scope(func(us *UserScope) { us.Template.Subs = 100 }), ""},
		{fmt.Sprintf(`[{"kind":"user_scope","key":%q,"template":{"resp":{"max":1,"ttl":1000000000}}}]`, ak),
			scope(func(us *UserScope) { us.Template.Resp = &ResponsePermission{MaxMsgs: 1, Expires: time.Second} }), ""},
		{fmt.Sprintf(`[%q,{"kind":"user_scope","key":%q}]`, ak, ak), SigningKeys(nil), fmt.Sprintf("duplicate signing key %q", ak)},
		{`[{"kind":"unknown_scope","key":"A"}]`, SigningKeys(nil), `unknown signing key scope "unknown_scope"`},
		{`[{"kind":"user_scope","key":123}]`, SigningKeys(nil), "json: cannot unmarshal number into Go struct field .key of type string"},
		{`[123]`, SigningKeys(nil), "invalid signing key entry type float64"},
		{`[null]`, SigningKeys(nil), "invalid signing key entry type <nil>"},
		{`null`, SigningKeys{}, ""},
		{`[]`, SigningKeys{}, ""},
		{`{}`, SigningKeys(nil), "json: cannot unmarshal object into Go value of type []interface {}"},
	}
	decoders := []struct {
		name   string
		decode func([]byte, any) error
	}{
		{"encoding/json", json.Unmarshal},
		{"encoding/json/v2", func(b []byte, v any) error { return jsonv2.Unmarshal(b, v) }},
		{"unmarshalStrict", unmarshalStrict},
	}
	for _, tc := range cases {
		for _, field := range []bool{false, true} {
			typ, data := reflect.TypeOf(tc.want), tc.in
			if field {
				typ = reflect.StructOf([]reflect.StructField{{Name: "X", Type: typ, Tag: `json:"x"`}})
				data = `{"x":` + tc.in + `}`
			}
			for _, d := range decoders {
				p := reflect.New(typ)
				err := d.decode([]byte(data), p.Interface())
				got := p.Elem()
				if field {
					got = got.Field(0)
				}
				if !reflect.DeepEqual(tc.want, got.Interface()) {
					t.Errorf("%s %T %s: decoded %#v, want %#v", d.name, tc.want, data, got.Interface(), tc.want)
				}
				switch {
				case tc.err == "":
					if err != nil {
						t.Errorf("%s %T %s: unexpected error %v", d.name, tc.want, data, err)
					}
				case d.name == "encoding/json/v2":
					// encoding/json/v2 wraps the error of UnmarshalJSON.
					if err == nil || !strings.HasSuffix(err.Error(), ": "+tc.err) {
						t.Errorf("%s %T %s: error %v, want one ending in %q", d.name, tc.want, data, err, tc.err)
					}
				default:
					if fmt.Sprint(err) != tc.err {
						t.Errorf("%s %T %s: error %v, want %q", d.name, tc.want, data, err, tc.err)
					}
				}
			}
		}
	}

	// A case variant inside a scope: encoding/json and encoding/json/v2 callers
	// match it as encoding/json (v1) does, token decoding refuses it.
	t.Run("case variant in scope", func(t *testing.T) {
		data := []byte(fmt.Sprintf(`[{"kind":"user_scope","key":%q,"ROLE":"admin","Template":{"SUBS":7}}]`, ak))
		want := scope(func(us *UserScope) {
			us.Role = "admin"
			us.Template.Subs = 7
		})
		for _, d := range decoders {
			var sk SigningKeys
			err := d.decode(data, &sk)
			if d.name == "unmarshalStrict" {
				if !errors.Is(err, ErrCaseVariantMember) {
					t.Errorf("%s %s: got error %v, want %v", d.name, data, err, ErrCaseVariantMember)
				}
				continue
			}
			if err != nil {
				t.Errorf("%s %s: %v", d.name, data, err)
				continue
			}
			if !reflect.DeepEqual(want, sk) {
				t.Errorf("%s %s: decoded %#v, want %#v", d.name, data, sk, want)
			}
		}
	})

	// A field tagged ",string" passes its JSON value unchanged to UnmarshalJSON.
	t.Run("string option", func(t *testing.T) {
		var sr struct {
			S SamplingRate `json:"s,string"`
		}
		AssertNoError(json.Unmarshal([]byte(`{"s":50}`), &sr), t)
		AssertEquals(SamplingRate(50), sr.S, t)
		sr.S = 0
		AssertEquals("json: cannot unmarshal string into Go value of type int", fmt.Sprint(json.Unmarshal([]byte(`{"s":"50"}`), &sr)), t)
		AssertEquals(SamplingRate(0), sr.S, t)
		var et struct {
			T ExportType `json:"t,string"`
		}
		AssertNoError(json.Unmarshal([]byte(`{"t":"stream"}`), &et), t)
		AssertEquals(Stream, et.T, t)
		et.T = 0
		AssertEquals(`unknown export type "\"stream\""`, fmt.Sprint(json.Unmarshal([]byte(`{"t":"\"stream\""}`), &et)), t)
		AssertEquals(ExportType(0), et.T, t)
	})

	// A json.Decoder with UseNumber does not reach the nested decoding of
	// signing key scopes.
	t.Run("UseNumber", func(t *testing.T) {
		for subs, want := range map[string]int64{"1e2": 100, "10.0": 10} {
			ac := fmt.Sprintf(`{"sub":%q,"nats":{"signing_keys":[{"kind":"user_scope","key":%q,"template":{"subs":%s}}],"type":"account","version":2}}`, ak, ak, subs)
			dec := json.NewDecoder(strings.NewReader(ac))
			dec.UseNumber()
			var c AccountClaims
			AssertNoError(dec.Decode(&c), t)
			s, ok := c.SigningKeys.GetScope(ak)
			AssertTrue(ok && s != nil, t)
			AssertEquals(want, s.(*UserScope).Template.Subs, t)
		}
		dec := json.NewDecoder(strings.NewReader(fmt.Sprintf(`[%q,1.5]`, ak)))
		dec.UseNumber()
		var sk SigningKeys
		AssertEquals("invalid signing key entry type float64", fmt.Sprint(dec.Decode(&sk)), t)
	})
}

// TestStrictJSONSigningKeysNestedRules checks the rules SigningKeys decodes
// its scopes with: encoding/json (v1) rules, which match names case-insensitively
// and allow repeated names, for encoding/json callers and direct UnmarshalJSON
// calls; the strict rules in token decoding, which refuse both.
func TestStrictJSONSigningKeysNestedRules(t *testing.T) {
	ak := publicKey(createAccountNKey(t), t)
	data := []byte(fmt.Sprintf(`{"x":[{"kind":"user_scope","key":%q,"ROLE":"admin","role":"r","role":"dev"}]}`, ak))
	type wrapper struct {
		X SigningKeys `json:"x"`
	}

	var v1 wrapper
	AssertNoError(json.Unmarshal(data, &v1), t)
	s, _ := v1.X.GetScope(ak)
	AssertEquals("dev", s.(*UserScope).Role, t)

	var direct SigningKeys
	AssertNoError(direct.UnmarshalJSON(data[len(`{"x":`):len(data)-1]), t)
	s, _ = direct.GetScope(ak)
	AssertEquals("dev", s.(*UserScope).Role, t)

	var strict wrapper
	AssertError(unmarshalStrict(data, &strict), t)

	data = []byte(fmt.Sprintf(`{"x":[{"kind":"user_scope","key":%q,"ROLE":"admin"}]}`, ak))
	AssertNoError(json.Unmarshal(data, &v1), t)
	s, _ = v1.X.GetScope(ak)
	AssertEquals("admin", s.(*UserScope).Role, t)
	if err := unmarshalStrict(data, &strict); !errors.Is(err, ErrCaseVariantMember) {
		t.Fatalf("got error %v, want %v", err, ErrCaseVariantMember)
	}
}

func TestStrictJSONV1Tokens(t *testing.T) {
	accKP := createAccountNKey(t)
	accPub := publicKey(accKP, t)
	usrPub := publicKey(createUserNKey(t), t)
	usr2Pub := publicKey(createUserNKey(t), t)

	// A v1 token decodes as before.
	token := buildV1Token(t, accKP, map[string]interface{}{
		"jti":  "ID",
		"sub":  usrPub,
		"iss":  accPub,
		"type": UserClaim,
		"tags": []string{"t1"},
		"nats": map[string]interface{}{
			"subs": 42,
			"pub":  map[string]interface{}{"allow": []string{"public.>"}},
			"src":  "1.2.3.4/32",
		},
	})
	for _, d := range allDecoders(nkeys.AlgEd25519, UserClaim) {
		c := mustDecode(t, d, token, accPub)
		AssertEquals(usrPub, c.Claims().Subject, t)
		AssertEquals("public.>", pubAllow(t, c), t)
		if uc, ok := c.(*UserClaims); ok {
			AssertEquals(1, uc.Version, t)
			AssertEquals(int64(42), uc.Subs, t)
			AssertTrue(uc.Tags.Contains("t1"), t)
			AssertTrue(uc.Src.Contains("1.2.3.4/32"), t)
		}
	}

	_, payload := tokenJSON(t, token)
	// encoding/json writes map keys sorted, so "type" is the last member.
	cases := []struct {
		name    string
		payload string
		get     func(*v1UserClaims) string
		v1      string // what encoding/json (v1) rules read
	}{
		{"NATS", withMember(t, payload, `"NATS":{"pub":{"allow":[">"]}}`),
			func(c *v1UserClaims) string { return strings.Join(c.Pub.Allow, ",") }, ">"},
		{"SUB", withMember(t, payload, fmt.Sprintf(`"SUB":%q`, usr2Pub)),
			func(c *v1UserClaims) string { return c.Subject }, usr2Pub},
		{"TYPE", withMember(t, payload, `"TYPE":"account"`),
			func(c *v1UserClaims) string { return string(c.Type) }, string(AccountClaim)},
	}
	for _, tc := range cases {
		var v1 v1UserClaims
		AssertNoError(json.Unmarshal([]byte(tc.payload), &v1), t)
		AssertEquals(tc.v1, tc.get(&v1), t)
		token := signV1JSON(t, accKP, tc.payload)
		for _, d := range allDecoders(nkeys.AlgEd25519, UserClaim) {
			if _, err := d.decode(token, accPub); !errors.Is(err, ErrCaseVariantMember) {
				t.Fatalf("%s %s: got error %v, want %v", tc.name, d.name, err, ErrCaseVariantMember)
			}
		}
	}

	p := withMember(t, payload, fmt.Sprintf(`"sub":%q`, usr2Pub))
	var v1 UserClaims
	AssertNoError(json.Unmarshal([]byte(p), &v1), t)
	assertRefused(t, allDecoders(nkeys.AlgEd25519, UserClaim), signV1JSON(t, accKP, p), accPub)

	// Invalid UTF-8 and unpaired surrogate escapes are read as U+FFFD, as
	// encoding/json (v1) reads them.
	for name, p := range map[string]string{
		"invalid UTF-8":         withMember(t, payload, "\"name\":\"bad\xff\""),
		"lone surrogate escape": withMember(t, payload, `"name":"\ud800"`),
	} {
		var v1 v1UserClaims
		AssertNoError(json.Unmarshal([]byte(p), &v1), t)
		for _, d := range allDecoders(nkeys.AlgEd25519, UserClaim) {
			c, err := d.decode(signV1JSON(t, accKP, p), accPub)
			if err != nil {
				t.Fatalf("%s %s: %v", name, d.name, err)
			}
			AssertEquals(v1.Name, c.Claims().Name, t)
		}
	}
}

// genericDataJSON returns the data of GenericClaims c as JSON.
func genericDataJSON(t *testing.T, c Claims) string {
	t.Helper()
	gc, ok := c.(*GenericClaims)
	if !ok {
		t.Fatalf("unexpected claims type %T", c)
	}
	b, err := json.Marshal(gc.Data)
	AssertNoError(err, t)
	return string(b)
}

// routeMembers are the members that decide which claims type and version a
// payload is decoded as.
type routeMembers struct {
	Type ClaimType `json:"type"`
	Nats struct {
		Type    ClaimType `json:"type"`
		Version int       `json:"version"`
	} `json:"nats"`
}

// v1RouteMembers returns what encoding/json (v1) rules read from the routing
// members of payload.
func v1RouteMembers(t *testing.T, payload string) routeMembers {
	t.Helper()
	var r routeMembers
	AssertNoError(json.Unmarshal([]byte(payload), &r), t)
	return r
}

// TestStrictJSONGenericDataKeys checks that GenericClaims data keys that
// differ only in case from "type" or "tags" are accepted by every decoder and
// read back unchanged. encoding/json (v1) rules read such a "Type" as the
// claims type, but it does not change how the payload is decoded: as
// GenericClaims, whose data is a map.
func TestStrictJSONGenericDataKeys(t *testing.T) {
	forEachAlg(t, func(t *testing.T, k strictKeys) {
		jose := joseAlgForNKeyAlg(t, k.alg)
		decoders := allDecoders(k.alg, GenericClaim)
		if !k.alg.IsPostQuantum() {
			decoders = append(decoders, strictDecoder{"DecodeWithOptions", func(token, _ string) (Claims, error) {
				return DecodeWithOptions(token, WithAllowedAlgorithms(jose))
			}})
		}

		cases := []struct {
			name   string
			data   map[string]interface{}
			v1Type ClaimType // the claims type encoding/json (v1) rules read
		}{
			{"Type", map[string]interface{}{"Type": "order"}, "order"},
			{"Tags", map[string]interface{}{"Tags": []interface{}{"x"}}, ""},
			{"Type and TAGS", map[string]interface{}{"Type": "user_profile", "TAGS": []interface{}{"y"}, "other": "z"}, "user_profile"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				gc := NewGenericClaims(k.userPub)
				for key, v := range tc.data {
					gc.Data[key] = v
				}
				token := encode(gc, k.acc, t)
				// Encode has added "version" to the data.
				want, err := json.Marshal(gc.Data)
				AssertNoError(err, t)
				_, payload := tokenJSON(t, token)
				AssertEquals(tc.v1Type, v1RouteMembers(t, payload).Nats.Type, t)

				for _, d := range decoders {
					c := mustDecode(t, d, token, k.accPub)
					AssertEquals(string(want), genericDataJSON(t, c), t)
					AssertEquals(k.userPub, c.Claims().Subject, t)
				}
			})
		}
	})
}

// TestStrictJSONTopLevelGenericFields checks that the generic and the typed
// decoders give a v2 token with a top-level case variant of "version" or
// "tags" the same verdict. Neither reads those members at the top level of a
// v2 payload, so both accept it.
func TestStrictJSONTopLevelGenericFields(t *testing.T) {
	forEachAlg(t, func(t *testing.T, k strictKeys) {
		header, payload := tokenJSON(t, encode(NewAccountClaims(k.accPub), k.op, t))
		base, err := DecodeGenericWithKey(signJSON(t, k.op, header, payload), k.opPub)
		AssertNoError(err, t)
		want := genericDataJSON(t, base)

		for _, member := range []string{`"VERSION":2`, `"Tags":["x"]`} {
			t.Run(member, func(t *testing.T) {
				token := signJSON(t, k.op, header, withMember(t, payload, member))
				for _, d := range typedDecoders(k.alg, AccountClaim) {
					c := mustDecode(t, d, token, k.opPub)
					AssertEquals(base.Subject, c.(*AccountClaims).Subject, t)
				}
				for _, d := range genericDecoders(k.alg) {
					c := mustDecode(t, d, token, k.opPub)
					AssertEquals(want, genericDataJSON(t, c), t)
				}
			})
		}
	})
}

// TestStrictJSONRoutingVariantsRefused checks that a case variant that changes
// the claims type or version encoding/json (v1) rules decode the payload as is
// still refused by the decoders that use them.
func TestStrictJSONRoutingVariantsRefused(t *testing.T) {
	forEachAlg(t, func(t *testing.T, k strictKeys) {
		header, payload := userPayload(t, k)

		// A top-level "TYPE" makes encoding/json (v1) rules read a v1
		// account token.
		p := withMember(t, payload, `"TYPE":"account"`)
		AssertEquals(ClaimType(AccountClaim), v1RouteMembers(t, p).Type, t)
		assertCaseVariantRefused(t, allDecoders(k.alg, UserClaim), signJSON(t, k.acc, header, p), k.accPub)

		// "TYPE" after "type" inside the nats object of user claims: the last
		// one wins, so encoding/json (v1) rules read account claims. The
		// generic decoders do not pick a claims type, and read the same map
		// either way.
		p = withNatsMember(t, payload, `"TYPE":"account"`)
		AssertEquals(ClaimType(AccountClaim), v1RouteMembers(t, p).Nats.Type, t)
		token := signJSON(t, k.acc, header, p)
		assertCaseVariantRefused(t, typedDecoders(k.alg, UserClaim), token, k.accPub)
		var v1g GenericClaims
		AssertNoError(json.Unmarshal([]byte(p), &v1g), t)
		for _, d := range genericDecoders(k.alg) {
			c := mustDecode(t, d, token, k.accPub)
			if !reflect.DeepEqual(&v1g, c) {
				t.Fatalf("%s: decoded %#v, want %#v", d.name, c, &v1g)
			}
		}

		// GenericClaims data with "Type":"user" and no "type": encoding/json
		// (v1) rules decode it as user claims, so the decoders that pick
		// the claims type refuse it. The generic decoders do not pick a
		// claims type, and read the same map either way.
		gc := NewGenericClaims(k.userPub)
		gc.Data["Type"] = "user"
		token = encode(gc, k.acc, t)
		_, p = tokenJSON(t, token)
		AssertEquals(ClaimType(UserClaim), v1RouteMembers(t, p).Nats.Type, t)
		assertCaseVariantRefused(t, typedDecoders(k.alg, GenericClaim), token, k.accPub)
		for _, d := range genericDecoders(k.alg) {
			c := mustDecode(t, d, token, k.accPub)
			AssertEquals(`{"Type":"user","version":2}`, genericDataJSON(t, c), t)
		}
	})

	// The generic decoders keep the top-level tags of a v1 token in the data
	// of GenericClaims, so they refuse a case variant of "tags".
	accKP := createAccountNKey(t)
	accPub := publicKey(accKP, t)
	usrPub := publicKey(createUserNKey(t), t)
	cases := []struct {
		name   string
		tags   map[string]interface{}
		v1Tags string // the tags encoding/json (v1) rules read
	}{
		{"TAGS without tags", map[string]interface{}{"TAGS": []string{"x"}}, "x"},
		// Encoding writes "TAGS" before "tags", and the last one wins.
		{"TAGS and tags", map[string]interface{}{"TAGS": []string{"x"}, "tags": []string{"y"}}, "y"},
	}
	for _, tc := range cases {
		t.Run("v1 generic "+tc.name, func(t *testing.T) {
			payload := map[string]interface{}{"jti": "ID", "sub": usrPub, "iss": accPub, "type": "order"}
			for k, v := range tc.tags {
				payload[k] = v
			}
			token := buildV1Token(t, accKP, payload)
			_, p := tokenJSON(t, token)
			var v1 struct {
				Tags TagList `json:"tags"`
			}
			AssertNoError(json.Unmarshal([]byte(p), &v1), t)
			AssertEquals(tc.v1Tags, strings.Join(v1.Tags, ","), t)
			assertCaseVariantRefused(t, genericDecoders(nkeys.AlgEd25519), token, accPub)
		})
	}
}

// TestStrictJSONRoutingVariantNextToExact checks case variants of "type" and
// "version" next to the exact member: the members that decide the claims type
// and version are read as encoding/json (v1) reads them, the last of repeated
// names winning, and the token is refused only if that reading differs.
func TestStrictJSONRoutingVariantNextToExact(t *testing.T) {
	forEachAlg(t, func(t *testing.T, k strictKeys) {

		// Encode writes "version" after "Version" and "VERSION", and "type"
		// after "Type", because it sorts the keys, so the exact member wins.
		accepted := []struct {
			name   string
			data   map[string]interface{}
			v1Type ClaimType // the claims type encoding/json (v1) rules read
		}{
			{"Version", map[string]interface{}{"Version": 7}, ""},
			{"VERSION", map[string]interface{}{"VERSION": 1}, ""},
			{"Type then type", map[string]interface{}{"Type": "user", "type": "order"}, "order"},
		}
		for _, tc := range accepted {
			t.Run(tc.name, func(t *testing.T) {
				gc := NewGenericClaims(k.userPub)
				for key, v := range tc.data {
					gc.Data[key] = v
				}
				token := encode(gc, k.acc, t)
				want, err := json.Marshal(gc.Data)
				AssertNoError(err, t)
				_, p := tokenJSON(t, token)
				AssertEquals(libVersion, v1RouteMembers(t, p).Nats.Version, t)
				AssertEquals(tc.v1Type, v1RouteMembers(t, p).Nats.Type, t)
				for _, d := range allDecoders(k.alg, GenericClaim) {
					c := mustDecode(t, d, token, k.accPub)
					AssertEquals(string(want), genericDataJSON(t, c), t)
				}
			})
		}

		// "verſion" sorts after "version", so encoding/json (v1) rules read
		// its value as the version.
		gc := NewGenericClaims(k.userPub)
		gc.Data["ver\u017fion"] = 7
		token := encode(gc, k.acc, t)
		_, p := tokenJSON(t, token)
		AssertEquals(7, v1RouteMembers(t, p).Nats.Version, t)
		assertCaseVariantRefused(t, allDecoders(k.alg, GenericClaim), token, k.accPub)

		// Hand-built: the last of "version" and "VERSION" wins.
		header, payload := tokenJSON(t, encode(NewGenericClaims(k.userPub), k.acc, t))
		p = replaceOnce(t, payload, `"nats":{"version":2}`, `"nats":{"version":2,"VERSION":1}`)
		AssertEquals(1, v1RouteMembers(t, p).Nats.Version, t)
		assertCaseVariantRefused(t, allDecoders(k.alg, GenericClaim), signJSON(t, k.acc, header, p), k.accPub)

		p = replaceOnce(t, payload, `"nats":{"version":2}`, `"nats":{"VERSION":1,"version":2}`)
		AssertEquals(libVersion, v1RouteMembers(t, p).Nats.Version, t)
		token = signJSON(t, k.acc, header, p)
		for _, d := range allDecoders(k.alg, GenericClaim) {
			c := mustDecode(t, d, token, k.accPub)
			AssertEquals(`{"VERSION":1,"version":2}`, genericDataJSON(t, c), t)
		}
	})
}

// TestStrictJSONV1GenericTypeVariant pins a known split: a v1 token with a
// top-level "type" that names no claims type and a case variant of it. Decode
// and the typed decoders decode it as GenericClaims without the top-level
// type, so they accept it. The generic decoders keep the top-level type in the
// data, so they compare it, and refuse it.
func TestStrictJSONV1GenericTypeVariant(t *testing.T) {
	accKP := createAccountNKey(t)
	accPub := publicKey(accKP, t)
	usrPub := publicKey(createUserNKey(t), t)
	token := buildV1Token(t, accKP, map[string]interface{}{
		"jti": "ID", "sub": usrPub, "iss": accPub, "type": "order", "TYPE": "invoice",
	})
	// Encoding writes "TYPE" before "type", and the last one wins.
	_, p := tokenJSON(t, token)
	AssertEquals(ClaimType("order"), v1RouteMembers(t, p).Type, t)

	for _, d := range typedDecoders(nkeys.AlgEd25519, GenericClaim) {
		c := mustDecode(t, d, token, accPub)
		if _, ok := c.(*GenericClaims); !ok {
			t.Fatalf("%s: unexpected claims type %T", d.name, c)
		}
	}
	assertCaseVariantRefused(t, genericDecoders(nkeys.AlgEd25519), token, accPub)
}

// strictPayload is the payload JSON of a token, with functions that return a
// new value of each type token decoding decodes it into.
type strictPayload struct {
	name    string
	payload string
	targets []func() any
}

// encodedPayloads returns the payload of a token of each claims type with most
// fields set, as Encode writes it with keys of k.alg. For Ed25519 it adds v1
// tokens as v1compat encodes them.
func encodedPayloads(t *testing.T, k strictKeys) []strictPayload {
	t.Helper()
	var out []strictPayload
	add := func(name string, c Claims, kp nkeys.KeyPair, target func() any) {
		t.Helper()
		_, p := tokenJSON(t, encode(c, kp, t))
		out = append(out, strictPayload{name, p, []func() any{target, func() any { return new(GenericClaims) }}})
	}
	sk := newUpgradeKey(t, nkeys.PrefixByteAccount, k.alg)
	srv := newUpgradeKey(t, nkeys.PrefixByteServer, k.alg)
	hour := time.Now().Add(time.Hour).Unix()

	uc := NewUserClaims(k.userPub)
	uc.Name = "u"
	uc.Audience = "aud"
	uc.Expires = hour
	uc.NotBefore = 1
	uc.Tags.Add("t")
	uc.IssuerAccount = k.accPub
	uc.Pub.Allow.Add("a.>")
	uc.Pub.Deny.Add("b.>")
	uc.Sub.Allow.Add("_INBOX.>")
	uc.Sub.Deny.Add("c.>")
	uc.Resp = &ResponsePermission{MaxMsgs: 3, Expires: time.Second}
	uc.Src.Set("10.0.0.0/8")
	uc.Times = []TimeRange{{Start: "01:00:00", End: "02:00:00"}}
	uc.Locale = "UTC"
	uc.Limits.Subs, uc.Limits.Data, uc.Limits.Payload = 1, 2, 3
	uc.BearerToken = true
	uc.ProxyRequired = true
	uc.AllowedConnectionTypes.Add(ConnectionTypeStandard)
	add("user", uc, sk.kp, func() any { return new(UserClaims) })

	ac := NewAccountClaims(k.accPub)
	ac.Name = "a"
	ac.Expires = hour
	ac.Tags.Add("t")
	ac.Description = "d"
	ac.InfoURL = "https://example.com/a"
	svc := &Export{Name: "svc", Subject: "svc.>", Type: Service, TokenReq: true,
		ResponseType: ResponseTypeStream, ResponseThreshold: time.Second,
		Latency: &ServiceLatency{Sampling: 50, Results: "lat.svc"}, Advertise: true, AllowTrace: true,
		Info: Info{Description: "e", InfoURL: "https://example.com/e"}}
	svc.RevokeAt(k.userPub, time.Unix(100, 0))
	ac.Exports.Add(svc,
		&Export{Name: "hdr", Subject: "hdr.*", Type: Service, AccountTokenPosition: 2,
			Latency: &ServiceLatency{Sampling: Headers, Results: "lat.hdr"}},
		&Export{Name: "stream", Subject: "stream.>", Type: Stream})
	ac.Imports.Add(
		&Import{Name: "i", Subject: "x.>", Account: k.skPub, Type: Stream, LocalSubject: "y.>", AllowTrace: true},
		&Import{Name: "j", Subject: "q", Account: k.skPub, Type: Service, Share: true})
	ac.SigningKeys.Add(sk.pub)
	us := NewUserScope()
	us.Key = k.sk2Pub
	us.Role = "dev"
	us.Description = "developers"
	us.Template.Pub.Allow.Add("dev.>")
	us.Template.Resp = &ResponsePermission{MaxMsgs: 1}
	ac.SigningKeys.AddScopedSigner(us)
	ac.RevokeAt(k.userPub, time.Unix(200, 0))
	ac.AddMapping("m.a", WeightedMapping{Subject: "m.b", Weight: 60, Cluster: "c1"}, WeightedMapping{Subject: "m.c", Weight: 40})
	ac.Limits.Subs, ac.Limits.Conn, ac.Limits.Imports = 10, 20, 30
	ac.Limits.JetStreamTieredLimits = JetStreamTieredLimits{"R1": {MemoryStorage: 1, DiskStorage: 2, Streams: 3, MaxBytesRequired: true}}
	ac.DefaultPermissions.Pub.Deny.Add("z.>")
	ac.Authorization.AuthUsers.Add(k.userPub)
	ac.Authorization.AllowedAccounts.Add(k.skPub)
	ac.Trace = &MsgTrace{Destination: "trace.dest", Sampling: 10}
	ac.ClusterTraffic = ClusterTrafficOwner
	add("account", ac, k.op, func() any { return new(AccountClaims) })

	oc := NewOperatorClaims(k.opPub)
	oc.Name = "o"
	oc.Tags.Add("t")
	oc.SigningKeys.Add(newUpgradeKey(t, nkeys.PrefixByteOperator, k.alg).pub)
	oc.AccountServerURL = "https://example.com/jwt/v1"
	oc.OperatorServiceURLs.Add("nats://example.com:4222")
	oc.SystemAccount = k.accPub
	oc.AssertServerVersion = "2.10.0"
	oc.StrictSigningKeyUsage = true
	add("operator", oc, k.op, func() any { return new(OperatorClaims) })

	act := NewActivationClaims(k.skPub)
	act.Name = "act"
	act.Expires = hour
	act.ImportSubject = "svc.a"
	act.ImportType = Service
	act.IssuerAccount = k.accPub
	act.Tags.Add("t")
	add("activation", act, sk.kp, func() any { return new(ActivationClaims) })

	req := NewAuthorizationRequestClaims(k.userPub)
	req.Server = ServerID{Name: "srv", Host: "localhost", ID: srv.id, PublicKey: srv.pub, Version: "2.10.0",
		Cluster: "c", Tags: TagList{"t"}, XKey: "XKEY"}
	req.UserNkey = k.userPub
	req.ClientInformation = ClientInformation{Host: "127.0.0.1", ID: 7, User: "u", Name: "n", Tags: TagList{"t"},
		NameTag: "nt", Kind: "Client", Type: "nats", MQTT: "m", Nonce: "nonce"}
	req.ConnectOptions = ConnectOptions{JWT: "jwt", Nkey: k.userPub, SignedNonce: "sig", Token: "tok",
		Username: "u", Password: "p", Name: "n", Lang: "go", Version: "1.0", Protocol: 1}
	req.TLS = &ClientTLS{Version: "1.3", Cipher: "c", Certs: StringList{"cert"}, VerifiedChains: []StringList{{"a", "b"}}}
	req.RequestNonce = "rn"
	req.Tags.Add("t")
	add("authorization request", req, srv.kp, func() any { return new(AuthorizationRequestClaims) })

	resp := NewAuthorizationResponseClaims(k.userPub)
	resp.Audience = srv.id
	resp.Jwt = "jwt"
	resp.IssuerAccount = k.accPub
	resp.Tags.Add("t")
	add("authorization response", resp, sk.kp, func() any { return new(AuthorizationResponseClaims) })

	gc := NewGenericClaims(k.userPub)
	gc.Name = "g"
	gc.Data["type"] = "order"
	gc.Data["Tags"] = []any{"x"}
	gc.Data["menu"] = map[string]any{"a": 1.5, "b": []any{true, nil, "c"}}
	add("generic", gc, k.acc, func() any { return new(GenericClaims) })

	if k.alg != nkeys.AlgEd25519 {
		return out
	}
	addV1 := func(name string, c v1jwt.Claims, kp nkeys.KeyPair, target func() any) {
		t.Helper()
		token, err := c.Encode(kp)
		AssertNoError(err, t)
		_, p := tokenJSON(t, token)
		out = append(out, strictPayload{name, p, []func() any{target}})
	}
	v1u := v1jwt.NewUserClaims(k.userPub)
	v1u.Name = "u"
	v1u.Tags.Add("t")
	v1u.Pub.Allow.Add("a.>")
	v1u.Sub.Deny.Add("c.>")
	v1u.Resp = &v1jwt.ResponsePermission{MaxMsgs: 3, Expires: time.Second}
	v1u.Src = "10.0.0.0/8"
	v1u.Times = []v1jwt.TimeRange{{Start: "01:00:00", End: "02:00:00"}}
	v1u.Limits.Max, v1u.Limits.Payload = 5, 6
	v1u.BearerToken = true
	addV1("v1 user", v1u, k.acc, func() any { return new(v1UserClaims) })

	v1a := v1jwt.NewAccountClaims(k.accPub)
	v1a.Name = "a"
	v1a.Exports.Add(&v1jwt.Export{Name: "svc", Subject: "svc.>", Type: v1jwt.Service,
		Latency: &v1jwt.ServiceLatency{Sampling: 50, Results: "lat.svc"}})
	v1a.Imports.Add(&v1jwt.Import{Name: "i", Subject: "x.>", Account: k.skPub, Type: v1jwt.Stream})
	v1a.SigningKeys.Add(k.sk2Pub)
	v1a.Revoke(k.userPub)
	v1a.Limits.Subs, v1a.Limits.Conn = 10, 20
	addV1("v1 account", v1a, k.op, func() any { return new(v1AccountClaims) })

	v1o := v1jwt.NewOperatorClaims(k.opPub)
	v1o.SigningKeys.Add(newUpgradeKey(t, nkeys.PrefixByteOperator, k.alg).pub)
	v1o.AccountServerURL = "https://example.com/jwt/v1"
	v1o.OperatorServiceURLs.Add("nats://example.com:4222")
	v1o.SystemAccount = k.accPub
	addV1("v1 operator", v1o, k.op, func() any { return new(v1OperatorClaims) })

	v1act := v1jwt.NewActivationClaims(k.skPub)
	v1act.ImportSubject = "svc.a"
	v1act.ImportType = v1jwt.Service
	v1act.Limits.Max, v1act.Limits.Payload = 5, 6
	addV1("v1 activation", v1act, k.acc, func() any { return new(v1ActivationClaims) })
	return out
}

// TestStrictJSONEncodedDecodesExact checks that the payload of a token of each
// claims type, as Encode writes it, decodes with exactOpts into each type
// token decoding uses for it, and reads the value strictOpts read. A type that
// does not would have unmarshalStrict decode every payload three times.
func TestStrictJSONEncodedDecodesExact(t *testing.T) {
	forEachAlg(t, func(t *testing.T, k strictKeys) {
		for _, e := range encodedPayloads(t, k) {
			for _, newTarget := range e.targets {
				exact, strict := newTarget(), newTarget()
				if err := jsonv2.Unmarshal([]byte(e.payload), exact, exactOpts); err != nil {
					t.Errorf("%s %T: %v", e.name, exact, err)
					continue
				}
				AssertNoError(jsonv2.Unmarshal([]byte(e.payload), strict, strictOpts, signingKeysUnmarshalers), t)
				if !reflect.DeepEqual(exact, strict) {
					t.Errorf("%s %T: decoded %+v, want %+v", e.name, exact, exact, strict)
				}
			}
		}
	})
}

// strictVariants returns payload and copies of it with an unknown member, case
// variants, repeated names, invalid UTF-8, values of the wrong type and other
// changes, and JSON texts that are not claims.
func strictVariants(t *testing.T, payload string) []string {
	t.Helper()
	vs := []string{
		payload,
		payload + " x",
		`null`, `[]`, `"s"`, `{}`, `{"nats":null}`, `{"nats":5}`,
	}
	for _, member := range []string{
		`"x_ext":{"a":[1,"b",null]}`,
		`"SUB":"x"`,
		`"NBF":1`,
		`"jti":"x"`,
		`"\u006ati":"x"`,
		"\"x\xff\":\"\xfe\"",
		"\"x\xff\":1,\"x\xfe\":2",
		`"x":{"a":1,"a":2}`,
		`"nbf":"x"`,
		`"exp":1.5`,
		`"exp":1e400`,
		`"aud":null`,
	} {
		vs = append(vs, withMember(t, payload, member))
	}
	for old, new := range map[string]string{
		`"jti":"`:             `"jti":5,"x":"`,
		`"nats":{`:            `"nats":{"PUB":{"allow":["x"]},`,
		`"nats":{"`:           `"nats":{"x_ext":true,"`,
		`"nats":`:             `"nats":5,"y":`,
		`"type":"`:            `"TYPE":"`,
		`"version":2`:         `"version":"2"`,
		`"allow":[`:           `"allow":[5,`,
		`"kind":"`:            `"KIND":"`,
		`"role":"`:            `"x_ext":1,"role":"`,
		`"signing_keys":[`:    `"signing_keys":[5,`,
		`"service_latency":{`: `"service_latency":{"x_ext":1,`,
		`"sampling":`:         `"sampling":"x","y":`,
		`"revocations":{"`:    `"revocations":{"a":"b","`,
	} {
		if strings.Contains(payload, old) {
			vs = append(vs, strings.Replace(payload, old, new, 1))
		}
	}
	return vs
}

// TestStrictJSONFastOptsSameValue pins what fastOpts relies on: a decode that
// succeeds with encoding/json's legacy error reporting turned off reads the
// same value as with it on. It decodes the payloads of encodedPayloads and
// their strictVariants into every type token decoding decodes into, with every
// option set it uses, and checks that each decode that succeeds with fastOpts
// added succeeds without them and reads the same value.
func TestStrictJSONFastOptsSameValue(t *testing.T) {
	optionSets := []struct {
		name string
		opts []jsonv2.Options
	}{
		{"strict", []jsonv2.Options{strictOpts, signingKeysUnmarshalers}},
		{"fold", []jsonv2.Options{foldOpts, signingKeysUnmarshalers}},
		{"exact", []jsonv2.Options{strictOpts, jsonv2.RejectUnknownMembers(true), signingKeysUnmarshalers}},
		{"strict key", []jsonv2.Options{strictOpts}},
		{"encoding/json", []jsonv2.Options{json.DefaultOptionsV1()}},
	}
	forEachAlg(t, func(t *testing.T, k strictKeys) {
		targets := map[reflect.Type]func() any{
			reflect.TypeFor[*identifier](): func() any { return new(identifier) },
		}
		var payloads []string
		for _, e := range encodedPayloads(t, k) {
			for _, newTarget := range e.targets {
				targets[reflect.TypeOf(newTarget())] = newTarget
			}
			payloads = append(payloads, strictVariants(t, e.payload)...)
		}
		var same, failed int
		for _, p := range payloads {
			for _, newTarget := range targets {
				for _, o := range optionSets {
					fast := newTarget()
					if jsonv2.Unmarshal([]byte(p), fast, append(o.opts, fastOpts)...) != nil {
						failed++
						continue
					}
					slow := newTarget()
					if err := jsonv2.Unmarshal([]byte(p), slow, o.opts...); err != nil {
						t.Fatalf("%s %T %s: decodes with fastOpts but not without: %v", o.name, slow, p, err)
					}
					if !reflect.DeepEqual(fast, slow) {
						t.Fatalf("%s %T %s: decoded %+v with fastOpts, %+v without", o.name, slow, p, fast, slow)
					}
					same++
				}
			}
		}
		// Both outcomes are common, so neither is checked vacuously.
		t.Logf("%d payloads, %d types: %d decodes succeed with fastOpts, %d fail", len(payloads), len(targets), same, failed)
		if same < 100 || failed < 100 {
			t.Fatalf("%d decodes succeed with fastOpts and %d fail, want at least 100 of each", same, failed)
		}
	})
}
