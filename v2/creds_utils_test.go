/*
 * Copyright 2020 The NATS Authors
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
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nkeys"
)

func makeJWT(t *testing.T) (string, nkeys.KeyPair) {
	akp := createAccountNKey(t)
	kp := createUserNKey(t)
	pk := publicKey(kp, t)
	oc := NewUserClaims(pk)
	token, err := oc.Encode(akp)
	if err != nil {
		t.Fatal(err)
	}
	return token, kp
}

func Test_DecorateJwt(t *testing.T) {
	token, _ := makeJWT(t)
	d, err := DecorateJWT(token)
	if err != nil {
		t.Fatal(err)
	}
	s := string(d)
	if !strings.Contains(s, "-BEGIN NATS USER JWT-") {
		t.Fatal("doesn't contain expected header")
	}
	if !strings.Contains(s, "eyJ0") {
		t.Fatal("doesn't contain public key")
	}
	if !strings.Contains(s, "-END NATS USER JWT-----\n\n") {
		t.Fatal("doesn't contain expected footer")
	}
}

func Test_FormatUserConfig(t *testing.T) {
	token, kp := makeJWT(t)
	d, err := FormatUserConfig(token, seedKey(kp, t))
	if err != nil {
		t.Fatal(err)
	}
	s := string(d)
	if !strings.Contains(s, "-BEGIN NATS USER JWT-") {
		t.Fatal("doesn't contain expected header")
	}
	if !strings.Contains(s, "eyJ0") {
		t.Fatal("doesn't contain public key")
	}
	if !strings.Contains(s, "-END NATS USER JWT-") {
		t.Fatal("doesn't contain expected footer")
	}

	validateSeed(t, d, kp)
}

func validateSeed(t *testing.T, decorated []byte, nk nkeys.KeyPair) {
	kind := ""
	seed := seedKey(nk, t)
	switch string(seed[0:2]) {
	case "SO":
		kind = "operator"
	case "SA":
		kind = "account"
	case "SU":
		kind = "user"
	default:
		kind = "not supported"
	}
	kind = strings.ToUpper(kind)

	s := string(decorated)
	if !strings.Contains(s, fmt.Sprintf("\n\n-----BEGIN %s NKEY SEED-", kind)) {
		t.Fatal("doesn't contain expected seed header")
	}
	if !strings.Contains(s, string(seed)) {
		t.Fatal("doesn't contain the seed")
	}
	if !strings.Contains(s, fmt.Sprintf("-END %s NKEY SEED-----\n\n", kind)) {
		t.Fatal("doesn't contain expected seed footer")
	}
}

func Test_ParseDecoratedJWT(t *testing.T) {
	token, _ := makeJWT(t)

	t2, err := ParseDecoratedJWT([]byte(token))
	if err != nil {
		t.Fatal(err)
	}
	if token != t2 {
		t.Fatal("jwt didn't match expected")
	}

	decorated, err := DecorateJWT(token)
	if err != nil {
		t.Fatal(err)
	}

	t3, err := ParseDecoratedJWT(decorated)
	if err != nil {
		t.Fatal(err)
	}
	if token != t3 {
		t.Fatal("parse decorated jwt didn't match expected")
	}
}

func Test_ParseDecoratedJWTBad(t *testing.T) {
	// input that isn't a jwt isn't returned as one
	if v, err := ParseDecoratedJWT([]byte("foo")); err == nil {
		t.Fatalf("expected an error, got %q", v)
	}
}

func Test_ParseDecoratedOPJWT(t *testing.T) {
	content := []string{
		`-----BEGIN TEST OPERATOR JWT-----
eyJ0eXAiOiJqd3QiLCJhbGciOiJlZDI1NTE5In0.eyJhdWQiOiJURVNUUyIsImV4cCI6MTg1OTEyMTI3NSwianRpIjoiWE5MWjZYWVBIVE1ESlFSTlFPSFVPSlFHV0NVN01JNVc1SlhDWk5YQllVS0VRVzY3STI1USIsImlhdCI6MTU0Mzc2MTI3NSwiaXNzIjoiT0NBVDMzTVRWVTJWVU9JTUdOR1VOWEo2NkFIMlJMU0RBRjNNVUJDWUFZNVFNSUw2NU5RTTZYUUciLCJuYW1lIjoiU3luYWRpYSBDb21tdW5pY2F0aW9ucyBJbmMuIiwibmJmIjoxNTQzNzYxMjc1LCJzdWIiOiJPQ0FUMzNNVFZVMlZVT0lNR05HVU5YSjY2QUgyUkxTREFGM01VQkNZQVk1UU1JTDY1TlFNNlhRRyIsInR5cGUiOiJvcGVyYXRvciIsIm5hdHMiOnsic2lnbmluZ19rZXlzIjpbIk9EU0tSN01ZRlFaNU1NQUo2RlBNRUVUQ1RFM1JJSE9GTFRZUEpSTUFWVk40T0xWMllZQU1IQ0FDIiwiT0RTS0FDU1JCV1A1MzdEWkRSVko2NTdKT0lHT1BPUTZLRzdUNEhONk9LNEY2SUVDR1hEQUhOUDIiLCJPRFNLSTM2TFpCNDRPWTVJVkNSNlA1MkZaSlpZTVlXWlZXTlVEVExFWjVUSzJQTjNPRU1SVEFCUiJdfX0.hyfz6E39BMUh0GLzovFfk3wT4OfualftjdJ_eYkLfPvu5tZubYQ_Pn9oFYGCV_6yKy3KMGhWGUCyCdHaPhalBw
------END TEST OPERATOR JWT------`,
		`-----BEGIN TEST OPERATOR JWT-----
eyJ0eXAiOiJqd3QiLCJhbGciOiJlZDI1NTE5In0.eyJqdGkiOiJKV01TUzNRUFpDS0lHSE1BWko3RUpQSlVHN01DTFNQUkJaTEpSUUlRQkRVTkFaUE5MQVVBIiwiaWF0IjoxNTY1ODg5NzEyLCJpc3MiOiJPQU01VlNINDJXRlZWTkpXNFNMRTZRVkpCREpVRTJGUVNYWkxRTk1SRDdBMlBaTTIzTDIyWFlVWSIsIm5hbWUiOiJzeW5hZGlhIiwic3ViIjoiT0FNNVZTSDQyV0ZWVk5KVzRTTEU2UVZKQkRKVUUyRlFTWFpMUU5NUkQ3QTJQWk0yM0wyMlhZVVkiLCJ0eXBlIjoib3BlcmF0b3IiLCJuYXRzIjp7ImFjY291bnRfc2VydmVyX3VybCI6Imh0dHA6Ly9sb2NhbGhvc3Q6NjA2MC9qd3QvdjEiLCJvcGVyYXRvcl9zZXJ2aWNlX3VybHMiOlsibmF0czovL2xvY2FsaG9zdDo0MTQxIl19fQ.XPvAezQj3AxwEvYLVBq-EIssP4OhjoMGLbIaripzBKv1oCtHdPNKz96YwB2vUoY-4OrN9ZOPo9TKR3jVxq0uBQ
------END TEST OPERATOR JWT------`}
	test := func(content string) {
		t.Helper()
		v, err := ParseDecoratedJWT([]byte(content))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(v, "eyJ") {
			t.Fatal("unexpected input was not returned")
		}
	}
	for i, cont := range content {
		t.Run(fmt.Sprintf("%d", i), func(t *testing.T) {
			test(cont)
		})
		t.Run(fmt.Sprintf("%d-win", i), func(t *testing.T) {
			test(strings.ReplaceAll(cont, "\n", "\r\n"))
		})
		cont = cont + "\n"
		t.Run(fmt.Sprintf("%d-trail-nl", i), func(t *testing.T) {
			test(cont)
		})
		t.Run(fmt.Sprintf("%d-trail-nl-win", i), func(t *testing.T) {
			test(strings.ReplaceAll(cont, "\n", "\r\n"))
		})
	}
}

func Test_ParseDecoratedSeed(t *testing.T) {
	token, ukp := makeJWT(t)
	us := seedKey(ukp, t)
	decorated, err := FormatUserConfig(token, us)
	if err != nil {
		t.Fatal(err)
	}
	kp, err := ParseDecoratedUserNKey(decorated)
	if err != nil {
		t.Fatal(err)
	}
	pu := seedKey(kp, t)
	if !bytes.Equal(us, pu) {
		t.Fatal("seeds don't match")
	}
}

func Test_ParseDecoratedBadKey(t *testing.T) {
	token, ukp := makeJWT(t)
	us, err := ukp.Seed()
	if err != nil {
		t.Fatal(err)
	}
	akp := createAccountNKey(t)
	as := seedKey(akp, t)

	_, err = FormatUserConfig(token, as)
	if err == nil {
		t.Fatal("should have failed to encode with bad seed")
	}

	sc, err := FormatUserConfig(token, us)
	if err != nil {
		t.Fatal(err)
	}
	bad := strings.Replace(string(sc), string(us), string(as), -1)
	_, err = ParseDecoratedUserNKey([]byte(bad))
	if err == nil {
		t.Fatal("parse should have failed for non user nkey")
	}
}

func Test_FailsOnNonUserJWT(t *testing.T) {
	akp := createAccountNKey(t)
	pk := publicKey(akp, t)

	ac := NewAccountClaims(pk)
	token, err := ac.Encode(akp)
	if err != nil {
		t.Fatal(err)
	}
	ukp := createUserNKey(t)
	us := seedKey(ukp, t)
	_, err = FormatUserConfig(token, us)
	if err == nil {
		t.Fatal("should have failed with account claims")
	}
}

func Test_DecorateNKeys(t *testing.T) {
	var kps []nkeys.KeyPair
	kps = append(kps, createOperatorNKey(t))
	kps = append(kps, createAccountNKey(t))
	kps = append(kps, createUserNKey(t))

	for _, kp := range kps {
		seed := seedKey(kp, t)
		d, err := DecorateSeed(seed)
		if err != nil {
			t.Fatal(err, string(seed))
		}
		validateSeed(t, d, kp)

		kp2, err := ParseDecoratedNKey(d)
		if err != nil {
			t.Fatal(string(seed), err)
		}
		seed2 := seedKey(kp2, t)
		if !bytes.Equal(seed, seed2) {
			t.Fatalf("seeds dont match %q != %q", string(seed), string(seed2))
		}
	}

	_, err := ParseDecoratedNKey([]byte("bad"))
	if err == nil {
		t.Fatal("required error parsing bad nkey")
	}
}

func Test_ParseCreds(t *testing.T) {
	token, kp := makeJWT(t)
	d, err := FormatUserConfig(token, seedKey(kp, t))
	if err != nil {
		t.Fatal(err)
	}
	pk, err := kp.PublicKey()
	if err != nil {
		t.Fatal(err)
	}

	token2, err := ParseDecoratedJWT(d)
	if err != nil {
		t.Fatal(err)
	}
	if token != token2 {
		t.Fatal("expected jwts to match")
	}
	kp2, err := ParseDecoratedUserNKey(d)
	if err != nil {
		t.Fatal(err)
	}
	pk2, err := kp2.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	if pk != pk2 {
		t.Fatal("expected keys to match")
	}
}

func Test_FormatUserConfigMismatchedNKey(t *testing.T) {
	token, _ := makeJWT(t)

	// different user nkey that doesn't match the JWT subject
	otherKp := createUserNKey(t)
	otherSeed := seedKey(otherKp, t)

	_, err := FormatUserConfig(token, otherSeed)
	if err == nil {
		t.Fatal("expected error for mismatched nkey")
	}
	if !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func Test_DecorateSeedShortInput(t *testing.T) {
	inputs := [][]byte{nil, {}, []byte(""), []byte(" "), []byte("S")}
	for _, input := range inputs {
		_, err := DecorateSeed(input)
		if err == nil {
			t.Fatalf("expected error for input %q", input)
		}
		if !errors.Is(err, nkeys.ErrInvalidBlock) {
			t.Fatalf("unexpected error: %v", err)
		}
	}
}

func Test_ParseCredsWithCrLfs(t *testing.T) {
	token, kp := makeJWT(t)
	d, err := FormatUserConfig(token, seedKey(kp, t))
	if err != nil {
		t.Fatal(err)
	}
	pk, err := kp.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	d = bytes.ReplaceAll(d, []byte{'\n'}, []byte{'\r', '\n'})

	token2, err := ParseDecoratedJWT(d)
	if err != nil {
		t.Fatal(err)
	}
	if token != token2 {
		t.Fatal("expected jwts to match")
	}
	kp2, err := ParseDecoratedUserNKey(d)
	if err != nil {
		t.Fatal(err)
	}
	pk2, err := kp2.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	if pk != pk2 {
		t.Fatal("expected keys to match")
	}
}

func Test_PQCredsUtilsAndIssueUserJWT(t *testing.T) {
	accKP, err := nkeys.CreatePair(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	accID, _ := accKP.ID()
	accSK, err := nkeys.CreatePair(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	accSKPub, _ := accSK.PublicKey()

	for _, alg := range []nkeys.Alg{nkeys.AlgMLDSA44, nkeys.AlgMLDSA65, nkeys.AlgMLDSA87} {
		uKP, err := nkeys.CreatePair(nkeys.PrefixByteUser, alg)
		AssertNoError(err, t)
		uPub, _ := uKP.PublicKey()
		uID, _ := uKP.ID()
		uSeed, _ := uKP.Seed()

		// IssueUserJWT accepts canonical account ID, sets Name to canonical ID (not 2KB pub), preserves Subject=ID.
		tok, err := IssueUserJWT(accSK, accID, uPub, "", time.Hour, "tag1")
		AssertNoError(err, t)

		verified, err := DecodeWithKey(tok, accSKPub)
		AssertNoError(err, t)
		uc := verified.(*UserClaims)
		AssertEquals(uID, uc.Subject, t)
		AssertEquals(uPub, uc.PublicKey, t)
		AssertEquals(uID, uc.Name, t)
		AssertEquals(accID, uc.IssuerAccount, t)
		AssertTrue(uc.HasEmptyPermissions(), t)

		// DecorateJWT works on PQ User JWT.
		dec, err := DecorateJWT(tok)
		AssertNoError(err, t)
		AssertTrue(strings.Contains(string(dec), "BEGIN NATS USER JWT"), t)

		// FormatUserConfig and FormatUserConfigWithKey work and round-trip via ParseDecorated*.
		creds, err := FormatUserConfig(tok, uSeed)
		AssertNoError(err, t)
		credsVerified, err := FormatUserConfigWithKey(tok, uSeed, accSKPub)
		AssertNoError(err, t)
		AssertTrue(bytes.Equal(creds, credsVerified), t)

		parsedTok, err := ParseDecoratedJWT(creds)
		AssertNoError(err, t)
		AssertEquals(tok, parsedTok, t)

		parsedKP, err := ParseDecoratedUserNKey(creds)
		AssertNoError(err, t)
		parsedID, _ := parsedKP.ID()
		AssertEquals(uID, parsedID, t)

		// Mismatched PQ user seed must fail FormatUserConfig.
		otherUKP, err := nkeys.CreatePair(nkeys.PrefixByteUser, alg)
		AssertNoError(err, t)
		otherSeed, _ := otherUKP.Seed()
		if _, err := FormatUserConfig(tok, otherSeed); err == nil {
			t.Fatalf("expected FormatUserConfig to reject mismatched %s seed", alg)
		}
		// Wrong issuer key must fail FormatUserConfigWithKey.
		accPub, _ := accKP.PublicKey()
		if _, err := FormatUserConfigWithKey(tok, uSeed, accPub); err == nil {
			t.Fatalf("expected FormatUserConfigWithKey to reject wrong issuer key for %s", alg)
		}

		// ParseDecoratedJWT must reject seed-only PEM files and raw NKey seeds.
		seedPEM, err := DecorateSeed(uSeed)
		AssertNoError(err, t)
		if _, err := ParseDecoratedJWT(seedPEM); err == nil {
			t.Fatalf("expected ParseDecoratedJWT to reject seed-only PEM block for %s", alg)
		}
		if _, err := ParseDecoratedJWT(uSeed); err == nil {
			t.Fatalf("expected ParseDecoratedJWT to reject raw NKey seed for %s", alg)
		}

		// Reordered creds (seed block BEFORE JWT block) must still extract the JWT and seed cleanly.
		reordered := append(append([]byte(nil), seedPEM...), dec...)
		reorderedTok, err := ParseDecoratedJWT(reordered)
		AssertNoError(err, t)
		AssertEquals(tok, reorderedTok, t)
		reorderedKP, err := ParseDecoratedUserNKey(reordered)
		AssertNoError(err, t)
		reorderedID, _ := reorderedKP.ID()
		AssertEquals(uID, reorderedID, t)

		// ParseDecoratedNKey handles leading whitespace on undecorated seed lines.
		indentedSeed := append([]byte("   "), uSeed...)
		indentedKP, err := ParseDecoratedNKey(indentedSeed)
		AssertNoError(err, t)
		indentedID, _ := indentedKP.ID()
		AssertEquals(uID, indentedID, t)
	}

	// ParseDecoratedUserNKey must reject non-user PQ seeds cleanly.
	accSeed, _ := accKP.Seed()
	accSeedPEM, err := DecorateSeed(accSeed)
	AssertNoError(err, t)
	if _, err := ParseDecoratedUserNKey(accSeedPEM); err == nil {
		t.Fatal("expected ParseDecoratedUserNKey to reject PQ account seed")
	}
}

// creds written by FormatUserConfig still parse after templates and editors
// add whitespace
func Test_FormatUserConfigParsesWithWhitespace(t *testing.T) {
	akp := createAccountNKey(t)
	ukp := createUserNKey(t)
	token, err := NewUserClaims(publicKey(ukp, t)).Encode(akp)
	if err != nil {
		t.Fatal(err)
	}
	seed, _ := ukp.Seed()
	creds, err := FormatUserConfig(token, seed)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]string{
		"as-is":  string(creds),
		"yaml":   "  " + strings.ReplaceAll(string(creds), "\n", " \r\n  "),
		"blanks": strings.ReplaceAll(string(creds), "\n", "\n\n"),
	} {
		v, err := ParseDecoratedJWT([]byte(c))
		if err != nil || v != token {
			t.Fatalf("%s: ParseDecoratedJWT = %q, %v", name, v, err)
		}
		kp, err := ParseDecoratedUserNKey([]byte(c))
		if err != nil {
			t.Fatalf("%s: ParseDecoratedUserNKey = %v", name, err)
		}
		if got, _ := kp.Seed(); string(got) != string(seed) {
			t.Fatalf("%s: seed mismatch", name)
		}
	}
}

// whitespace that templates and editors add around a jwt, a seed or the
// BEGIN/END lines isn't part of them; crlf is covered by
// Test_ParseCredsWithCrLfs and Test_ParseDecoratedOPJWT
func Test_ParseDecoratedWithWhitespace(t *testing.T) {
	variants := map[string]func(string) string{
		"trail-sp":  func(s string) string { return strings.ReplaceAll(s, "\n", " \t\n") },
		"indent":    func(s string) string { return "    " + strings.ReplaceAll(s, "\n", "\n    ") },
		"blank":     func(s string) string { return strings.ReplaceAll(s, "\n", "\n\n") },
		"yaml-crlf": func(s string) string { return "  " + strings.ReplaceAll(s, "\n", " \r\n  ") },
	}
	for _, alg := range []nkeys.Alg{nkeys.AlgEd25519, nkeys.AlgMLDSA44} {
		account := newUpgradeKey(t, nkeys.PrefixByteAccount, alg)
		user := newUpgradeKey(t, nkeys.PrefixByteUser, alg)
		token := encode(NewUserClaims(user.pub), account.kp, t)
		creds, err := FormatUserConfig(token, seedKey(user.kp, t))
		AssertNoError(err, t)

		for name, fn := range variants {
			t.Run(fmt.Sprintf("%s/creds/%s", alg, name), func(t *testing.T) {
				c := []byte(fn(string(creds)))
				tok, err := ParseDecoratedJWT(c)
				AssertNoError(err, t)
				AssertEquals(token, tok, t)
				kp, err := ParseDecoratedUserNKey(c)
				AssertNoError(err, t)
				pub, err := kp.PublicKey()
				AssertNoError(err, t)
				AssertEquals(user.pub, pub, t)
			})
			t.Run(fmt.Sprintf("%s/bare/%s", alg, name), func(t *testing.T) {
				// an undecorated jwt in a file, as `nsc describe --raw` writes it
				tok, err := ParseDecoratedJWT([]byte(fn(token + "\n")))
				AssertNoError(err, t)
				AssertEquals(token, tok, t)
			})
		}
	}
}

func Test_DecorateJWTTrimsWhitespace(t *testing.T) {
	token, _ := makeJWT(t)
	want, err := DecorateJWT(token)
	AssertNoError(err, t)
	got, err := DecorateJWT(" " + token + "\r\n")
	AssertNoError(err, t)
	AssertEquals(string(want), string(got), t)
}

// values nkeys can't write as a block are refused, and only operator,
// account and user seeds are parsed
func Test_DecoratedRejects(t *testing.T) {
	if _, err := formatJwt("user", "not a jwt"); err == nil {
		t.Fatal("formatJwt accepted a value that isn't a jwt")
	}
	if _, err := DecorateSeed([]byte("SUAB!@#")); err == nil {
		t.Fatal("DecorateSeed accepted a value that isn't a seed")
	}
	for _, p := range []nkeys.PrefixByte{nkeys.PrefixByteServer, nkeys.PrefixByteCluster, nkeys.PrefixByteCurve} {
		kp, err := nkeys.CreatePair(p, nkeys.AlgEd25519)
		if p == nkeys.PrefixByteCurve {
			kp, err = nkeys.CreateCurveKeys(nkeys.AlgX25519)
		}
		AssertNoError(err, t)
		seed, _ := kp.Seed()
		if _, err := ParseDecoratedNKey(seed); err == nil {
			t.Fatalf("ParseDecoratedNKey accepted a %v seed", p)
		}
	}
}

// a jwt with surrounding whitespace, such as a token read from a file with
// its final newline, is formatted
func Test_FormatUserConfigTrimsJWT(t *testing.T) {
	token, kp := makeJWT(t)
	seed := seedKey(kp, t)
	d, err := FormatUserConfig(token+"\n", seed)
	if err != nil {
		t.Fatalf("FormatUserConfig = %v", err)
	}
	if v, err := ParseDecoratedJWT(d); err != nil || v != token {
		t.Fatalf("ParseDecoratedJWT = %v", err)
	}
}

// the deprecated functions return nkeys' errors, so errors.Is works on
// nkeys' sentinels
func Test_ParseDecoratedErrorsAreNkeys(t *testing.T) {
	if _, err := ParseDecoratedJWT([]byte("-----BEGIN FOO-----\nbar\n-----END FOO-----\n")); !errors.Is(err, nkeys.ErrNoJWTFound) {
		t.Fatalf("ParseDecoratedJWT = %v, want %v", err, nkeys.ErrNoJWTFound)
	}
	if _, err := ParseDecoratedNKey([]byte("nothing here")); !errors.Is(err, nkeys.ErrNoSeedFound) {
		t.Fatalf("ParseDecoratedNKey = %v, want %v", err, nkeys.ErrNoSeedFound)
	}
	akp := createAccountNKey(t)
	aseed, err := akp.Seed()
	if err != nil {
		t.Fatal(err)
	}
	d, err := DecorateSeed(aseed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseDecoratedUserNKey(d); !errors.Is(err, nkeys.ErrInvalidUserSeed) {
		t.Fatalf("ParseDecoratedUserNKey = %v, want %v", err, nkeys.ErrInvalidUserSeed)
	}
}

// DecorateSeed labels a seed of any role, and refuses one that doesn't
// decode with nkeys' error
func Test_DecorateSeedAnyRole(t *testing.T) {
	skp, err := nkeys.CreateServer(nkeys.AlgEd25519)
	if err != nil {
		t.Fatal(err)
	}
	seed, err := skp.Seed()
	if err != nil {
		t.Fatal(err)
	}
	d, err := DecorateSeed(seed)
	if err != nil || !bytes.Contains(d, []byte("-----BEGIN SERVER NKEY SEED-----\n")) {
		t.Fatalf("DecorateSeed = %v", err)
	}
	// a character in the middle is all data, so changing it breaks only the
	// checksum; the last one also holds padding bits
	bad := append([]byte(nil), seed...)
	if i := len(bad) / 2; bad[i] == 'A' {
		bad[i] = 'B'
	} else {
		bad[i] = 'A'
	}
	if _, err := DecorateSeed(bad); !errors.Is(err, nkeys.ErrInvalidChecksum) {
		t.Fatalf("DecorateSeed = %v, want %v", err, nkeys.ErrInvalidChecksum)
	}
}

// creds hold a user key: an account seed is refused with nkeys' error
func Test_FormatUserConfigNeedsUserSeed(t *testing.T) {
	token, _ := makeJWT(t)
	aseed, err := createAccountNKey(t).Seed()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := FormatUserConfig(token, aseed); !errors.Is(err, nkeys.ErrInvalidUserSeed) {
		t.Fatalf("FormatUserConfig = %v, want %v", err, nkeys.ErrInvalidUserSeed)
	}
}
