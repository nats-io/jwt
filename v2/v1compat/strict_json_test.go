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
)

// tokenJSON returns the header and payload JSON of token.
func tokenJSON(t *testing.T, token string) (string, string) {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("expected 3 chunks in %q", token)
	}
	h, err := decodeString(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	p, err := decodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	return string(h), string(p)
}

// signV1JSON signs a token whose header and payload are the given JSON texts,
// so a test can write member names and bytes encoding never writes.
func signV1JSON(t *testing.T, kp nkeys.KeyPair, header, payload string) string {
	t.Helper()
	p := encodeToString([]byte(payload))
	sig, err := kp.Sign([]byte(p))
	if err != nil {
		t.Fatal(err)
	}
	return encodeToString([]byte(header)) + "." + p + "." + encodeToString(sig)
}

// withMember adds member as the last member of the JSON object obj.
func withMember(t *testing.T, obj, member string) string {
	t.Helper()
	if !strings.HasSuffix(obj, "}") {
		t.Fatalf("not a JSON object: %s", obj)
	}
	return obj[:len(obj)-1] + "," + member + "}"
}

func TestStrictJSONUserClaims(t *testing.T) {
	akp := createAccountNKey(t)
	upub := publicKey(createUserNKey(t), t)
	u2pub := publicKey(createUserNKey(t), t)
	uc := NewUserClaims(upub)
	uc.Pub.Allow.Add("public.>")
	header, payload := tokenJSON(t, encode(uc, akp, t))

	decoders := map[string]func(token string) (*ClaimsData, string, error){
		"DecodeUserClaims": func(token string) (*ClaimsData, string, error) {
			c, err := DecodeUserClaims(token)
			if err != nil {
				return nil, "", err
			}
			return &c.ClaimsData, strings.Join(c.Pub.Allow, ","), nil
		},
		"DecodeGeneric": func(token string) (*ClaimsData, string, error) {
			c, err := DecodeGeneric(token)
			if err != nil {
				return nil, "", err
			}
			pub, _ := c.Data["pub"].(map[string]interface{})
			return &c.ClaimsData, fmt.Sprint(pub["allow"]), nil
		},
	}
	wantAllow := map[string]string{"DecodeUserClaims": "public.>", "DecodeGeneric": "[public.>]"}

	token := signV1JSON(t, akp, header, payload)
	for dn, d := range decoders {
		c, allow, err := d(token)
		if err != nil {
			t.Fatalf("%s: %v", dn, err)
		}
		AssertEquals(upub, c.Subject, t)
		AssertEquals(wantAllow[dn], allow, t)
	}

	variants := []struct {
		name    string
		payload string
		get     func(*UserClaims) string
		v1      string // what encoding/json (v1) rules read
	}{
		{"NATS", withMember(t, payload, `"NATS":{"pub":{"allow":[">"]}}`), func(c *UserClaims) string { return strings.Join(c.Pub.Allow, ",") }, ">"},
		{"SUB", withMember(t, payload, fmt.Sprintf(`"SUB":%q`, u2pub)), func(c *UserClaims) string { return c.Subject }, u2pub},
		{"long s", withMember(t, payload, fmt.Sprintf(`"%cub":%q`, '\u017f', u2pub)), func(c *UserClaims) string { return c.Subject }, u2pub},
	}
	for _, tc := range variants {
		var v1 UserClaims
		if err := json.Unmarshal([]byte(tc.payload), &v1); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		AssertEquals(tc.v1, tc.get(&v1), t)
		token := signV1JSON(t, akp, header, tc.payload)
		for dn, d := range decoders {
			if _, _, err := d(token); !errors.Is(err, errCaseVariantMember) {
				t.Fatalf("%s %s: got error %v, want %v", tc.name, dn, err, errCaseVariantMember)
			}
		}
	}

	refused := map[string]string{
		"duplicate sub":        withMember(t, payload, fmt.Sprintf(`"sub":%q`, u2pub)),
		"duplicate nats":       withMember(t, payload, `"nats":{"pub":{"allow":[">"]}}`),
		"duplicate in unknown": withMember(t, payload, `"x_ext":{"a":1,"a":2}`),
	}
	for name, p := range refused {
		var v1 UserClaims
		if err := json.Unmarshal([]byte(p), &v1); err != nil {
			t.Fatalf("%s: encoding/json refused it too: %v", name, err)
		}
		token := signV1JSON(t, akp, header, p)
		for dn, d := range decoders {
			if _, _, err := d(token); err == nil {
				t.Fatalf("%s %s: expected the token to be refused", name, dn)
			}
		}
	}

	// Invalid UTF-8 and unpaired surrogate escapes are read as U+FFFD, as
	// encoding/json (v1) reads them.
	accepted := map[string]string{
		"invalid UTF-8 value":   withMember(t, payload, "\"name\":\"bad\xff\""),
		"invalid UTF-8 name":    withMember(t, payload, "\"bad\xff\":1"),
		"lone surrogate escape": withMember(t, payload, `"name":"\ud800"`),
		"Latin-1 byte":          withMember(t, payload, "\"name\":\"Jos\xe9\""),
	}
	for name, p := range accepted {
		var v1 UserClaims
		if err := json.Unmarshal([]byte(p), &v1); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		token := signV1JSON(t, akp, header, p)
		for dn, d := range decoders {
			c, _, err := d(token)
			if err != nil {
				t.Fatalf("%s %s: %v", name, dn, err)
			}
			if !reflect.DeepEqual(&v1.ClaimsData, c) {
				t.Fatalf("%s %s: decoded %+v, want %+v", name, dn, c, v1.ClaimsData)
			}
		}
	}
}

func TestStrictJSONHeader(t *testing.T) {
	akp := createAccountNKey(t)
	uc := NewUserClaims(publicKey(createUserNKey(t), t))
	_, payload := tokenJSON(t, encode(uc, akp, t))

	if _, err := DecodeUserClaims(signV1JSON(t, akp, `{"typ":"jwt","alg":"ed25519","kid":"x"}`, payload)); err != nil {
		t.Fatal(err)
	}

	// The header is decoded into a struct, so case variants are refused.
	for _, h := range []string{
		`{"typ":"jwt","alg":"ed25519","ALG":"bogus"}`,
		`{"typ":"jwt","alg":"ed25519","TYP":"bogus"}`,
	} {
		var v1 Header
		if err := json.Unmarshal([]byte(h), &v1); err != nil {
			t.Fatal(err)
		}
		if v1.Algorithm != "bogus" && v1.Type != "bogus" {
			t.Fatalf("header %s: encoding/json read %+v", h, v1)
		}
		if _, err := DecodeUserClaims(signV1JSON(t, akp, h, payload)); !errors.Is(err, errCaseVariantMember) {
			t.Fatalf("header %s: got error %v, want %v", h, err, errCaseVariantMember)
		}
	}
	// Invalid UTF-8 is read as U+FFFD, as before.
	if _, err := DecodeUserClaims(signV1JSON(t, akp, "{\"typ\":\"jwt\",\"alg\":\"ed25519\",\"bad\xff\":1}", payload)); err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{
		`{"typ":"jwt","alg":"bogus","ALG":"ed25519"}`,
		`{"typ":"jwt","alg":"ed25519","alg":"ed25519"}`,
		`{"typ":"jwt","typ":"jwt","alg":"ed25519"}`,
	} {
		if _, err := DecodeUserClaims(signV1JSON(t, akp, h, payload)); err == nil {
			t.Fatalf("expected header %s to be refused", h)
		}
	}
}

func TestStrictJSONExportType(t *testing.T) {
	okp := createOperatorNKey(t)
	apub := publicKey(createAccountNKey(t), t)
	ac := NewAccountClaims(apub)
	ac.Exports.Add(&Export{Subject: "svc.a", Type: Service}, &Export{Subject: "stream.a", Type: Stream})
	header, payload := tokenJSON(t, encode(ac, okp, t))

	c, err := DecodeAccountClaims(signV1JSON(t, okp, header, payload))
	if err != nil {
		t.Fatal(err)
	}
	types := func(c *AccountClaims) map[Subject]ExportType {
		m := map[Subject]ExportType{}
		for _, e := range c.Exports {
			m[e.Subject] = e.Type
		}
		return m
	}
	AssertEquals(2, len(c.Exports), t)
	AssertEquals(Service, types(c)["svc.a"], t)
	AssertEquals(Stream, types(c)["stream.a"], t)

	// Inside an export, a case variant of the "type" member is refused too.
	// encoding/json (v1) callers still match it case-insensitively.
	if strings.Count(payload, `"type":"service"`) != 1 {
		t.Fatalf("expected one service export in %s", payload)
	}
	p := strings.Replace(payload, `"type":"service"`, `"type":"service","TYPE":"stream"`, 1)
	var v1 AccountClaims
	if err := json.Unmarshal([]byte(p), &v1); err != nil {
		t.Fatal(err)
	}
	AssertEquals(Stream, types(&v1)["svc.a"], t)
	if _, err := DecodeAccountClaims(signV1JSON(t, okp, header, p)); !errors.Is(err, errCaseVariantMember) {
		t.Fatalf("got error %v, want %v", err, errCaseVariantMember)
	}
}

// TestStrictJSONNilTarget checks that Decode refuses a nil target, as before.
func TestStrictJSONNilTarget(t *testing.T) {
	akp := createAccountNKey(t)
	token := encode(NewUserClaims(publicKey(createUserNKey(t), t)), akp, t)
	for _, target := range []Claims{nil, (*UserClaims)(nil)} {
		if err := Decode(token, target); err == nil {
			t.Fatalf("expected Decode into %#v to fail", target)
		}
	}
}

// strictPayload is the JSON of a token header or payload, with a function that
// returns a new value of the type token decoding decodes it into.
type strictPayload struct {
	name   string
	json   string
	target func() any
}

// encodedPayloads returns the header and the payload of a token of each claims
// type with most fields set, as Encode writes them.
func encodedPayloads(t *testing.T) []strictPayload {
	t.Helper()
	var out []strictPayload
	add := func(name string, c Claims, kp nkeys.KeyPair, target func() any) {
		t.Helper()
		h, p := tokenJSON(t, encode(c, kp, t))
		if len(out) == 0 {
			out = append(out, strictPayload{"header", h, func() any { return new(Header) }})
		}
		out = append(out, strictPayload{name, p, target})
	}
	okp := createOperatorNKey(t)
	akp := createAccountNKey(t)
	apub := publicKey(akp, t)
	upub := publicKey(createUserNKey(t), t)
	a2pub := publicKey(createAccountNKey(t), t)

	uc := NewUserClaims(upub)
	uc.Name = "u"
	uc.Audience = "aud"
	uc.Expires = time.Now().Add(time.Hour).Unix()
	uc.NotBefore = 1
	uc.Tags.Add("t")
	uc.Pub.Allow.Add("a.>")
	uc.Pub.Deny.Add("b.>")
	uc.Sub.Allow.Add("_INBOX.>")
	uc.Resp = &ResponsePermission{MaxMsgs: 3, Expires: time.Second}
	uc.Src = "10.0.0.0/8"
	uc.Times = []TimeRange{{Start: "01:00:00", End: "02:00:00"}}
	uc.Limits.Max, uc.Limits.Payload = 5, 6
	uc.BearerToken = true
	add("user", uc, akp, func() any { return new(UserClaims) })

	ac := NewAccountClaims(apub)
	ac.Name = "a"
	ac.Exports.Add(
		&Export{Name: "svc", Subject: "svc.>", Type: Service, TokenReq: true, ResponseType: ResponseTypeStream,
			Latency: &ServiceLatency{Sampling: 50, Results: "lat.svc"}, AccountTokenPosition: 2},
		&Export{Name: "stream", Subject: "stream.>", Type: Stream})
	ac.Exports[0].Revoke(upub)
	ac.Imports.Add(&Import{Name: "i", Subject: "x.>", Account: a2pub, Type: Stream, To: "y"})
	ac.Identities = []Identity{{ID: "id", Proof: "proof"}}
	ac.SigningKeys.Add(a2pub)
	ac.Revoke(upub)
	ac.Limits.Subs, ac.Limits.Conn, ac.Limits.LeafNodeConn = 10, 20, 30
	add("account", ac, okp, func() any { return new(AccountClaims) })

	oc := NewOperatorClaims(publicKey(okp, t))
	oc.Identities = []Identity{{ID: "id", Proof: "proof"}}
	oc.SigningKeys.Add(publicKey(createOperatorNKey(t), t))
	oc.AccountServerURL = "https://example.com/jwt/v1"
	oc.OperatorServiceURLs.Add("nats://example.com:4222")
	oc.SystemAccount = apub
	add("operator", oc, okp, func() any { return new(OperatorClaims) })

	act := NewActivationClaims(a2pub)
	act.ImportSubject = "svc.a"
	act.ImportType = Service
	act.Limits.Max = 5
	add("activation", act, akp, func() any { return new(ActivationClaims) })

	cc := NewClusterClaims(publicKey(createClusterNKey(t), t))
	cc.Trust = []string{publicKey(okp, t)}
	cc.Accounts = []string{apub}
	cc.AccountURL = "https://example.com/a"
	cc.OperatorURL = "https://example.com/o"
	add("cluster", cc, okp, func() any { return new(ClusterClaims) })

	sc := NewServerClaims(publicKey(createServerNKey(t), t))
	sc.Cluster = "c"
	sc.Pub.Allow.Add("a.>")
	add("server", sc, okp, func() any { return new(ServerClaims) })

	gc := NewGenericClaims(upub)
	gc.Data["k"] = map[string]any{"a": 1.5, "b": []any{true, nil, "c"}}
	add("generic", gc, akp, func() any { return new(GenericClaims) })
	return out
}

// TestStrictJSONEncodedDecodesExact checks that the header and the payload of
// a token of each claims type, as Encode writes them, decode with exactOpts
// and read the value strictOpts read. A type that does not would have
// unmarshalStrict decode every payload three times.
func TestStrictJSONEncodedDecodesExact(t *testing.T) {
	for _, e := range encodedPayloads(t) {
		exact, strict := e.target(), e.target()
		if err := jsonv2.Unmarshal([]byte(e.json), exact, exactOpts); err != nil {
			t.Errorf("%s: %v", e.name, err)
			continue
		}
		if err := jsonv2.Unmarshal([]byte(e.json), strict, strictOpts); err != nil {
			t.Fatalf("%s: %v", e.name, err)
		}
		if !reflect.DeepEqual(exact, strict) {
			t.Errorf("%s: decoded %+v, want %+v", e.name, exact, strict)
		}
	}
}

// TestStrictJSONFastOptsSameValue pins what fastOpts relies on, as the test of
// the same name in package github.com/nats-io/jwt/v2 does: each decode that
// succeeds with fastOpts added succeeds without them and reads the same value.
// Claims are decoded both directly and through a Claims interface, as
// parseClaims decodes them.
func TestStrictJSONFastOptsSameValue(t *testing.T) {
	optionSets := []struct {
		name string
		opts []jsonv2.Options
	}{
		{"strict", []jsonv2.Options{strictOpts}},
		{"fold", []jsonv2.Options{foldOpts}},
		{"exact", []jsonv2.Options{strictOpts, jsonv2.RejectUnknownMembers(true)}},
	}
	var targets []func() any
	var payloads []string
	for _, e := range encodedPayloads(t) {
		targets = append(targets, e.target)
		if c, ok := e.target().(Claims); ok {
			typ := reflect.TypeOf(c).Elem()
			targets = append(targets, func() any {
				c := reflect.New(typ).Interface().(Claims)
				return &c
			})
		}
		payloads = append(payloads, e.json, e.json+" x", `null`, `null x`, `[]`, `"s"`, `{}`)
		for _, member := range []string{
			`"x_ext":{"a":[1,"b",null]}`,
			`"SUB":"x"`,
			`"NBF":1`,
			`"ALG":"x"`,
			`"jti":"x"`,
			`"\u0074yp":"x"`,
			"\"x\xff\":\"\xfe\"",
			"\"x\xff\":1,\"x\xfe\":2",
			`"x":{"a":1,"a":2}`,
			`"nbf":"x"`,
			`"exp":1e400`,
		} {
			payloads = append(payloads, withMember(t, e.json, member))
		}
		for old, new := range map[string]string{
			`"nats":{`:  `"nats":{"PUB":{"allow":["x"]},`,
			`"nats":{"`: `"nats":{"x_ext":true,"`,
			`"nats":`:   `"nats":5,"y":`,
			`"type":"`:  `"TYPE":"`,
			`"allow":[`: `"allow":[5,`,
		} {
			if strings.Contains(e.json, old) {
				payloads = append(payloads, strings.Replace(e.json, old, new, 1))
			}
		}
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
}

// TestStrictJSONClaimsSetBefore checks Decode into claims a caller set before:
// they are decoded without fastOpts, so a refused token leaves a value they
// point to as decoding without fastOpts leaves it, untouched by a repeated
// name that is refused before decoding starts.
func TestStrictJSONClaimsSetBefore(t *testing.T) {
	akp := createAccountNKey(t)
	uc := NewUserClaims(publicKey(createUserNKey(t), t))
	uc.Resp = &ResponsePermission{MaxMsgs: 5}
	header, payload := tokenJSON(t, encode(uc, akp, t))

	for _, tc := range []struct {
		name    string
		payload string
		ok      bool
	}{
		{"as encoded", payload, true},
		{"repeated name", withMember(t, payload, `"jti":"x"`), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp := &ResponsePermission{MaxMsgs: 1}
			var c UserClaims
			c.Resp = resp
			err := Decode(signV1JSON(t, akp, header, tc.payload), &c)
			if (err == nil) != tc.ok {
				t.Fatalf("got error %v, want accepted %v", err, tc.ok)
			}
			want := 1
			if tc.ok {
				want = 5
			}
			AssertEquals(want, resp.MaxMsgs, t)
		})
	}
}

// TestStrictJSONCaseVariantInDecodedValue checks that Decode into zero claims
// refuses a case variant inside a value that decoding allocates, here a
// pointer and a slice element. The claims are zeroed after a failed decode
// with exactOpts, so the two decodes compared do not share such a value.
func TestStrictJSONCaseVariantInDecodedValue(t *testing.T) {
	akp := createAccountNKey(t)
	uc := NewUserClaims(publicKey(createUserNKey(t), t))
	uc.Resp = &ResponsePermission{MaxMsgs: 3, Expires: time.Second}
	uc.Times = []TimeRange{{Start: "01:00:00", End: "02:00:00"}}
	header, payload := tokenJSON(t, encode(uc, akp, t))

	for _, tc := range []struct {
		name, old, new string
	}{
		{"tTl inside resp", `"ttl":`, `"tTl":`},
		{"END inside times", `"end":`, `"END":`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if strings.Count(payload, tc.old) != 1 {
				t.Fatalf("expected one %s in %s", tc.old, payload)
			}
			p := strings.Replace(payload, tc.old, tc.new, 1)
			var v1 UserClaims
			if err := json.Unmarshal([]byte(p), &v1); err != nil {
				t.Fatal(err)
			}
			AssertEquals(time.Second, v1.Resp.Expires, t)
			AssertEquals("02:00:00", v1.Times[0].End, t)

			var c UserClaims
			if err := Decode(signV1JSON(t, akp, header, p), &c); !errors.Is(err, errCaseVariantMember) {
				t.Fatalf("got error %v, want %v", err, errCaseVariantMember)
			}
		})
	}
}

// TestStrictJSONErrorTexts checks that Decode into zero claims returns the
// error that decoding with strictOpts alone returns, in the encoding/json (v1)
// wording, and not the error of the decode with fastOpts it tries first.
func TestStrictJSONErrorTexts(t *testing.T) {
	akp := createAccountNKey(t)
	header, _ := tokenJSON(t, encode(NewUserClaims(publicKey(createUserNKey(t), t)), akp, t))

	for _, tc := range []struct {
		name, payload string
	}{
		{"nats of the wrong type", `{"nats":5}`},
		{"exp of the wrong type", `{"exp":"x"}`},
		{"string", `"s"`},
		{"text after null", `null x`},
		{"repeated name", `{"sub":"a","sub":"b"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var target Claims = &UserClaims{}
			want := jsonv2.Unmarshal([]byte(tc.payload), &target, strictOpts)
			if want == nil {
				t.Fatalf("strictOpts accept %s", tc.payload)
			}
			var c UserClaims
			if err := Decode(signV1JSON(t, akp, header, tc.payload), &c); fmt.Sprint(err) != want.Error() {
				t.Fatalf("got error %v, want %v", err, want)
			}
		})
	}
}

// TestStrictJSONZeroClaimsUnchangedWhenRefused checks that a token refused for
// a repeated name or for text after the payload leaves zero claims zero:
// decoding with strictOpts refuses both before it decodes anything, and the
// claims are zeroed after a failed decode with fastOpts.
func TestStrictJSONZeroClaimsUnchangedWhenRefused(t *testing.T) {
	akp := createAccountNKey(t)
	uc := NewUserClaims(publicKey(createUserNKey(t), t))
	uc.Name = "u"
	uc.Pub.Allow.Add("a.>")
	header, payload := tokenJSON(t, encode(uc, akp, t))

	for _, tc := range []struct {
		name, payload string
	}{
		{"repeated name", withMember(t, payload, `"jti":"x"`)},
		{"text after the payload", payload + " x"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var c UserClaims
			if err := Decode(signV1JSON(t, akp, header, tc.payload), &c); err == nil {
				t.Fatal("expected the token to be refused")
			}
			if !reflect.ValueOf(c).IsZero() {
				t.Fatalf("the refused token changed the claims: %+v", c)
			}
		})
	}
}
