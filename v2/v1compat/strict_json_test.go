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
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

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
