/*
 * Copyright 2018-2024 The NATS Authors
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
	"time"

	"github.com/nats-io/nkeys"
)

func TestNewToken(t *testing.T) {
	kp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgEd25519)
	if err != nil {
		t.Fatal("unable to create account key", err)
	}

	claims := NewGenericClaims(publicKey(createUserNKey(t), t))
	claims.Data["foo"] = "bar"

	token, err := claims.Encode(kp)
	if err != nil {
		t.Fatal("error encoding token", err)
	}

	c, err := DecodeGeneric(token)
	if err != nil {
		t.Fatal(err)
	}

	if claims.NotBefore != c.NotBefore {
		t.Fatal("notbefore don't match")
	}

	if claims.Issuer != c.Issuer {
		t.Fatal("notbefore don't match")
	}

	if !reflect.DeepEqual(claims.Data, c.Data) {
		t.Fatal("data sections don't match")
	}
}

func TestBadType(t *testing.T) {
	kp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgEd25519)
	if err != nil {
		t.Fatal("unable to create account key", err)
	}

	h := Header{"JWS", AlgorithmNkey}
	c := NewGenericClaims(publicKey(createUserNKey(t), t))
	c.Data["foo"] = "bar"

	token := buildRawToken(t, h, kp, c)

	claim, err := DecodeGeneric(token)
	if claim != nil {
		t.Fatal("non nil claim on bad token")
	}

	if err == nil {
		t.Fatal("nil error on bad token")
	}

	if err.Error() != fmt.Sprintf("not supported type %q", "JWS") {
		t.Fatal("expected not supported type error")
	}
}

func TestBadAlgo(t *testing.T) {
	kp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgEd25519)
	if err != nil {
		t.Fatal("unable to create account key", err)
	}

	h := Header{TokenTypeJwt, "foobar"}
	c := NewGenericClaims(publicKey(createUserNKey(t), t))
	c.Data["foo"] = "bar"

	// encode cannot write an unknown algorithm; decode rejects one
	if _, err := DecodeGeneric(buildRawToken(t, h, kp, c)); err == nil {
		t.Fatal("expected an error due to bad algorithm")
	}

	// encode never writes the legacy algorithm name
	c = NewGenericClaims(publicKey(createUserNKey(t), t))
	c.Data["foo"] = "bar"
	token, err := c.Encode(kp)
	if err != nil {
		t.Fatal(err)
	}
	hdr, err := parseHeaders(strings.Split(token, ".")[0])
	if err != nil {
		t.Fatal(err)
	}
	if hdr.Algorithm == AlgorithmNkeyOld || hdr.Algorithm != AlgorithmNkey {
		t.Fatalf("expected %q header, got %q", AlgorithmNkey, hdr.Algorithm)
	}
}

func TestBadJWT(t *testing.T) {
	kp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgEd25519)
	if err != nil {
		t.Fatal("unable to create account key", err)
	}

	h := Header{"JWS", AlgorithmNkey}
	c := NewGenericClaims(publicKey(createUserNKey(t), t))
	c.Data["foo"] = "bar"

	token := buildRawToken(t, h, kp, c)

	chunks := strings.Split(token, ".")
	badToken := fmt.Sprintf("%s.%s", chunks[0], chunks[1])

	claim, err := DecodeGeneric(badToken)
	if claim != nil {
		t.Fatal("non nil claim on bad token")
	}

	if err == nil {
		t.Fatal("nil error on bad token")
	}

	if err.Error() != "expected 3 chunks" {
		t.Fatalf("unexpeced error: %q", err.Error())
	}
}

func TestBadSignature(t *testing.T) {
	kp := createAccountNKey(t)
	for algo, anErr := range map[string]string{
		AlgorithmNkey: "claim failed V2 signature verification",
	} {
		c := NewGenericClaims(publicKey(createUserNKey(t), t))
		c.Data["foo"] = "bar"

		token, err := c.Encode(kp)
		if err != nil {
			t.Fatal(err)
		}
		hdr, err := parseHeaders(strings.Split(token, ".")[0])
		if err != nil {
			t.Fatal(err)
		}
		AssertEquals(algo, hdr.Algorithm, t)

		token = token + "A"

		claim, err := DecodeGeneric(token)
		if claim != nil {
			t.Fatal("non nil claim on bad token")
		}

		if err == nil {
			t.Fatal("nil error on bad token")
		}

		if err.Error() != anErr {
			m := fmt.Sprintf("expected failed signature: %q", err.Error())
			t.Fatal(m)
		}
	}
}

func TestDifferentPayload(t *testing.T) {
	akp1 := createAccountNKey(t)

	c1 := NewGenericClaims(publicKey(createUserNKey(t), t))
	c1.Data["foo"] = "barz"
	jwt1 := encode(c1, akp1, t)
	c1t := strings.Split(jwt1, ".")
	c1.Data["foo"] = "bar"

	kp2 := createAccountNKey(t)
	token2 := encode(c1, kp2, t)
	c2t := strings.Split(token2, ".")

	c1t[1] = c2t[1]

	claim, err := DecodeGeneric(fmt.Sprintf("%s.%s.%s", c1t[0], c1t[1], c1t[2]))
	if claim != nil {
		t.Fatal("non nil claim on bad token")
	}

	if err == nil {
		t.Fatal("nil error on bad token")
	}

	if err.Error() != "claim failed V2 signature verification" {
		m := fmt.Sprintf("expected failed signature: %q", err.Error())
		t.Fatal(m)
	}
}

func TestExpiredToken(t *testing.T) {
	akp := createAccountNKey(t)
	c := NewGenericClaims(publicKey(akp, t))
	c.Expires = time.Now().UTC().Unix() - 100
	c.Data["foo"] = "barz"

	vr := CreateValidationResults()
	c.Validate(vr)
	if !vr.IsBlocking(true) {
		t.Fatalf("expired tokens should be blocking when time is included")
	}

	if vr.IsBlocking(false) {
		t.Fatalf("expired tokens should not be blocking when time is not included")
	}
}

func TestNotYetValid(t *testing.T) {
	akp1, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgEd25519)
	if err != nil {
		t.Fatal("unable to create account key", err)
	}
	c := NewGenericClaims(publicKey(akp1, t))
	c.NotBefore = time.Now().Add(time.Duration(1) * time.Hour).UTC().Unix()

	vr := CreateValidationResults()
	c.Validate(vr)
	if !vr.IsBlocking(true) {
		t.Fatalf("not yet valid tokens should be blocking when time is included")
	}

	if vr.IsBlocking(false) {
		t.Fatalf("not yet valid tokens should not be blocking when time is not included")
	}
}

func TestIssuedAtIsSet(t *testing.T) {
	akp := createAccountNKey(t)
	c := NewGenericClaims(publicKey(akp, t))
	c.Data["foo"] = "barz"

	token, err := c.Encode(akp)
	if err != nil {
		t.Fatal(err)
	}

	claim, err := DecodeGeneric(token)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if claim.IssuedAt == 0 {
		t.Fatalf("issued at is not set")
	}
}

func TestSample(t *testing.T) {
	// Need a private key to sign the claim
	akp := createAccountNKey(t)
	claims := NewGenericClaims(publicKey(akp, t))
	// add a bunch of claims
	claims.Data["foo"] = "bar"

	// serialize the claim to a JWT token
	token, err := claims.Encode(akp)
	if err != nil {
		t.Fatal("error encoding token", err)
	}

	// on the receiving side, decode the token
	c, err := DecodeGeneric(token)
	if err != nil {
		t.Fatal(err)
	}

	// if the token was decoded, it means that it
	// validated and it wasn't tampered. the remaining and
	// required test is to insure the issuer is trusted
	pk, err := akp.PublicKey()
	if err != nil {
		t.Fatalf("unable to read public key: %v", err)
	}

	if c.Issuer != pk {
		t.Fatalf("the public key is not trusted")
	}
}

func TestBadHeaderEncoding(t *testing.T) {
	// the '=' will be illegal
	_, err := parseHeaders("=hello=")
	if err == nil {
		t.Fatal("should have failed it is not encoded")
	}
}

func TestBadClaimsEncoding(t *testing.T) {
	// the '=' will be illegal
	kp := createAccountNKey(t)
	token, err := NewGenericClaims(publicKey(kp, t)).Encode(kp)
	AssertNoError(err, t)
	chunks := strings.Split(token, ".")
	_, err = DecodeGeneric(chunks[0] + ".=hello=." + chunks[2])
	if err == nil {
		t.Fatal("should have failed it is not encoded")
	}
}

func TestBadHeaderJSON(t *testing.T) {
	payload := encodeToString([]byte("{foo: bar}"))
	_, err := parseHeaders(payload)
	if err == nil {
		t.Fatal("should have failed bad json")
	}
}

func TestBadClaimsJSON(t *testing.T) {
	payload := encodeToString([]byte("{foo: bar}"))
	kp := createAccountNKey(t)
	token, err := NewGenericClaims(publicKey(kp, t)).Encode(kp)
	AssertNoError(err, t)
	chunks := strings.Split(token, ".")
	_, err = DecodeGeneric(chunks[0] + "." + payload + "." + chunks[2])
	if err == nil {
		t.Fatal("should have failed bad json")
	}
}

func TestBadPublicKeyDecodeGeneric(t *testing.T) {
	kp := createAccountNKey(t)
	token := buildRawV2Token(t, AlgorithmNkey, kp, map[string]interface{}{
		"iss":  "foo",
		"sub":  publicKey(kp, t),
		"nats": map[string]interface{}{"version": 2},
	})
	if _, err := DecodeGeneric(token); err == nil {
		t.Fatal("Should have failed to verify")
	}
}

func TestBadSig(t *testing.T) {
	opk := createOperatorNKey(t)
	kp := createAccountNKey(t)
	claims := NewGenericClaims(publicKey(kp, t))
	claims.Data["foo"] = "bar"

	// serialize the claim to a JWT token
	token := encode(claims, opk, t)

	tokens := strings.Split(token, ".")
	badToken := fmt.Sprintf("%s.%s.=hello=", tokens[0], tokens[1])
	_, err := DecodeGeneric(badToken)
	if err == nil {
		t.Fatal("should have failed to base64  decode signature")
	}
}

func TestClaimsStringIsJSON(t *testing.T) {
	akp := createAccountNKey(t)
	claims := NewGenericClaims(publicKey(akp, t))
	// add a bunch of claims
	claims.Data["foo"] = "bar"

	claims2 := NewGenericClaims(publicKey(akp, t))
	if json.Unmarshal([]byte(claims.String()), claims2) != nil {
		t.Fatal("failed to unmarshal claims")
	}
	if claims2.Data["foo"] != "bar" {
		t.Fatalf("Failed to decode expected claim from String representation: %q", claims.String())
	}
}

func TestDoEncodeNilHeader(t *testing.T) {
	// encode always writes a header; a token without one must not decode
	akp := createAccountNKey(t)
	claims := NewGenericClaims(publicKey(akp, t))
	token, err := claims.Encode(akp)
	if err != nil {
		t.Fatal(err)
	}
	noHeader := token[strings.Index(token, "."):]
	if _, err := DecodeGeneric(noHeader); err == nil {
		t.Fatal("should have failed to decode a token without header")
	}
}

func TestDoEncodeNilKeyPair(t *testing.T) {
	akp := createAccountNKey(t)
	claims := NewGenericClaims(publicKey(akp, t))
	_, err := claims.encode(nil, claims, nil)
	if err == nil {
		t.Fatal("should have failed to encode")
	}
	if err.Error() != "keypair is required" {
		t.Fatalf("unexpected error on encode: %v", err)
	}
}

// if this fails, the URL decoder was changed and JWTs will flap
func TestUsingURLDecoder(t *testing.T) {
	token := "eyJ0eXAiOiJqd3QiLCJhbGciOiJlZDI1NTE5In0.eyJqdGkiOiJGQ1lZRjJLR0EzQTZHTlZQR0pIVjNUSExYR1VZWkFUREZLV1JTT1czUUo1T0k3QlJST0ZRIiwiaWF0IjoxNTQzOTQzNjc1LCJpc3MiOiJBQ1NKWkhOWlI0QUFUVE1KNzdUV1JONUJHVUZFWFhUS0gzWEtGTldDRkFCVzJRWldOUTRDQkhRRSIsInN1YiI6IkFEVEFHWVZYRkpPRENRM0g0VUZQQU43R1dXWk1BVU9FTTJMMkRWQkFWVFdLM01TU0xUS1JUTzVGIiwidHlwZSI6ImFjdGl2YXRpb24iLCJuYXRzIjp7InN1YmplY3QiOiJmb28iLCJ0eXBlIjoic2VydmljZSJ9fQ.HCZTCF-7wolS3Wjx3swQWMkoDhoo_4gp9EsuM5diJfZrH8s6NTpO0iT7_fKZm7dNDeEoqjwU--3ebp8j-Mm_Aw"
	ac, err := DecodeActivationClaims(token)
	if err != nil {
		t.Fatal("shouldn't have failed to decode", err)
	}
	if ac == nil {
		t.Fatal("should have returned activation")
	}
}

func TestDecodeTokenSizeLimit(t *testing.T) {
	// over limit should fail with ErrTokenTooLarge
	token := strings.Repeat("a", MaxTokenSize+1)
	_, err := Decode(token)
	if err == nil {
		t.Fatal("expected error for oversized token")
	}
	if !errors.Is(err, ErrTokenTooLarge) {
		t.Fatalf("expected ErrTokenTooLarge, got: %v", err)
	}

	// exactly at limit should not be rejected for size
	token = strings.Repeat("a", MaxTokenSize)
	_, err = Decode(token)
	if err != nil && errors.Is(err, ErrTokenTooLarge) {
		t.Fatal("token at exactly MaxTokenSize should not be rejected for size")
	}

	// DecodeGeneric must also enforce MaxTokenSize
	_, err = DecodeGeneric(strings.Repeat("a", MaxTokenSize+1))
	if !errors.Is(err, ErrTokenTooLarge) {
		t.Fatalf("expected DecodeGeneric to return ErrTokenTooLarge, got: %v", err)
	}
}

func TestAllowedAlgorithms(t *testing.T) {
	algs := AllowedAlgorithms()
	AssertEquals(5, len(algs), t)
	for _, a := range algs {
		AssertTrue(IsAllowedAlgorithm(a), t)
	}
	// Mutating returned slice must not affect subsequent calls.
	algs[0] = "mutated"
	AssertEquals(AlgorithmMLDSA44, AllowedAlgorithms()[0], t)

	signing := SigningAlgorithms()
	AssertEquals(4, len(signing), t)
	for _, a := range signing {
		AssertTrue(a != AlgorithmNkeyOld, t)
	}
	signing[0] = "mutated"
	AssertEquals(AlgorithmMLDSA44, SigningAlgorithms()[0], t)

	// Exact-case ML-DSA; legacy Ed25519 case-insensitive; unknown rejected.
	AssertTrue(IsAllowedAlgorithm("ML-DSA-44"), t)
	AssertTrue(IsAllowedAlgorithm("ML-DSA-65"), t)
	AssertTrue(IsAllowedAlgorithm("ML-DSA-87"), t)
	AssertTrue(IsAllowedAlgorithm("ed25519-nkey"), t)
	AssertTrue(IsAllowedAlgorithm("ED25519-NKEY"), t)
	AssertTrue(IsAllowedAlgorithm("ed25519"), t)
	AssertFalse(IsAllowedAlgorithm("ml-dsa-44"), t)
	AssertFalse(IsAllowedAlgorithm("ml-dsa-65"), t)
	AssertFalse(IsAllowedAlgorithm("ml-dsa-87"), t)
	AssertFalse(IsAllowedAlgorithm("ML-DSA-44 "), t)
	AssertFalse(IsAllowedAlgorithm("none"), t)
	AssertFalse(IsAllowedAlgorithm(""), t)
}

func TestAlgorithmGateAndHeaderHardening(t *testing.T) {
	for _, tc := range []struct {
		alg     nkeys.Alg
		joseAlg string
	}{
		{nkeys.AlgMLDSA44, AlgorithmMLDSA44},
		{nkeys.AlgMLDSA65, AlgorithmMLDSA65},
		{nkeys.AlgMLDSA87, AlgorithmMLDSA87},
	} {
		kp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, tc.alg)
		AssertNoError(err, t)
		id, err := kp.ID()
		AssertNoError(err, t)

		gc := NewGenericClaims(id)
		gc.Data["k"] = "v"
		tok, err := gc.Encode(kp)
		AssertNoError(err, t)

		chunks := strings.Split(tok, ".")
		AssertEquals(3, len(chunks), t)
		hdr, err := parseHeaders(chunks[0])
		AssertNoError(err, t)
		AssertEquals(tc.joseAlg, hdr.Algorithm, t)
		AssertEquals(id, gc.Issuer, t)

		// Decode and DecodeGeneric must fail closed without issuer key.
		if c, err := Decode(tok); c != nil || !errors.Is(err, ErrIssuerKeyRequired) {
			t.Fatalf("expected ErrIssuerKeyRequired from Decode for %s, got claim=%v err=%v", tc.joseAlg, c, err)
		}
		if c, err := DecodeGeneric(tok); c != nil || !errors.Is(err, ErrIssuerKeyRequired) {
			t.Fatalf("expected ErrIssuerKeyRequired from DecodeGeneric for %s, got claim=%v err=%v", tc.joseAlg, c, err)
		}

		// a token with a header algorithm not matching the key must not decode.
		forged := buildRawToken(t, Header{TokenTypeJwt, AlgorithmNkey}, kp, gc)
		_, err = DecodeGenericWithKey(forged, publicKey(kp, t))
		if !errors.Is(err, ErrAlgorithmMismatch) {
			t.Fatalf("expected ErrAlgorithmMismatch decoding %s token with ed25519-nkey header, got: %v", tc.joseAlg, err)
		}
	}

	// Curve keys cannot sign JWTs.
	xkp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteCurve, nkeys.AlgXWingMLDSA44)
	AssertNoError(err, t)
	gc := NewGenericClaims("sub")
	if _, err := gc.Encode(xkp); err == nil {
		t.Fatal("expected curve key Encode to fail")
	}

	// Reject crit header parameter (RFC 7515 §4.1.11) and b64=false (RFC 7797).
	critHdr := encodeToString([]byte(`{"typ":"JWT","alg":"ML-DSA-44","crit":["exp"]}`))
	if _, err := parseHeaders(critHdr); err == nil {
		t.Fatal("expected crit header to be rejected")
	}
	b64Hdr := encodeToString([]byte(`{"typ":"JWT","alg":"ML-DSA-44","b64":false}`))
	if _, err := parseHeaders(b64Hdr); err == nil {
		t.Fatal("expected b64=false header to be rejected")
	}
	lowerPQHdr := encodeToString([]byte(`{"typ":"JWT","alg":"ml-dsa-44"}`))
	if _, err := parseHeaders(lowerPQHdr); err == nil {
		t.Fatal("expected lowercase ml-dsa-44 header to be rejected")
	}

	// Reject ML-DSA header paired with v1 payload shape.
	pqKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	pqID, _ := pqKP.ID()
	v1Payload := encodeToString([]byte(fmt.Sprintf(`{"iss":%q,"sub":%q,"type":"operator"}`, pqID, pqID)))
	pqHdr := encodeToString([]byte(`{"typ":"JWT","alg":"ML-DSA-44"}`))
	sig, err := pqKP.Sign([]byte(pqHdr + "." + v1Payload))
	AssertNoError(err, t)
	v1PQTok := pqHdr + "." + v1Payload + "." + encodeToString(sig)
	if _, err := Decode(v1PQTok); err == nil {
		t.Fatal("expected ML-DSA token with v1 payload to be rejected")
	}

	// Reject case-variant header keys (exact-case "typ"/"alg" only).
	upperAlgHdr := encodeToString([]byte(`{"typ":"JWT","ALG":"ML-DSA-44"}`))
	if _, err := parseHeaders(upperAlgHdr); err == nil {
		t.Fatal("expected uppercase ALG header key to be rejected")
	}
	upperTypHdr := encodeToString([]byte(`{"TYP":"JWT","alg":"ML-DSA-44"}`))
	if _, err := parseHeaders(upperTypHdr); err == nil {
		t.Fatal("expected uppercase TYP header key to be rejected")
	}

	// Reject ML-DSA token with non-strict base64url (embedded CR/LF or non-zero pad bits)
	// on header, payload, and signature via BOTH ParseUnverified and DecodeWithKey.
	pqPub, _ := pqKP.PublicKey()
	gc2 := NewGenericClaims(pqID)
	goodTok, err := gc2.Encode(pqKP)
	AssertNoError(err, t)
	parts := strings.Split(goodTok, ".")
	half := len(parts[2]) / 2
	for _, badTok := range []string{
		parts[0] + "\n." + parts[1] + "." + parts[2],
		parts[0] + "\r." + parts[1] + "." + parts[2],
		parts[0] + "." + parts[1] + "\n." + parts[2],
		parts[0] + "." + parts[1] + "\r." + parts[2],
		parts[0] + "." + parts[1] + "." + parts[2][:half] + "\n" + parts[2][half:],
		parts[0] + "." + parts[1] + "." + parts[2][:half] + "\r" + parts[2][half:],
	} {
		if _, err := ParseUnverified(badTok); err == nil {
			t.Fatalf("expected ParseUnverified to reject CR/LF in base64url token")
		}
		if _, err := DecodeWithKey(badTok, pqPub); err == nil {
			t.Fatalf("expected DecodeWithKey to reject CR/LF in base64url token")
		}
	}
	// whitespace around the token isn't part of it
	for _, okTok := range []string{
		goodTok + "\n",
		goodTok + "\r\n",
		goodTok + "\r",
		"  " + goodTok + " \t\n",
		"\n" + goodTok,
	} {
		if _, err := ParseUnverified(okTok); err != nil {
			t.Fatalf("expected ParseUnverified to accept whitespace around the token: %v", err)
		}
		if _, err := DecodeWithKey(okTok, pqPub); err != nil {
			t.Fatalf("expected DecodeWithKey to accept whitespace around the token: %v", err)
		}
	}
	// Non-zero trailing padding bits on signature segment.
	// ML-DSA-44 signature is 2420 bytes (2420 % 3 == 2 -> 2 unused trailing bits in final base64url char).
	sigChars := []byte(parts[2])
	if sigChars[len(sigChars)-1] == 'A' {
		sigChars[len(sigChars)-1] = 'B'
	} else {
		// Flip lowest unused bit (index XOR 1).
		idx := strings.IndexByte("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_", sigChars[len(sigChars)-1])
		sigChars[len(sigChars)-1] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"[idx^1]
	}
	nonCanonicalSigTok := parts[0] + "." + parts[1] + "." + string(sigChars)
	if _, err := DecodeWithKey(nonCanonicalSigTok, pqPub); err == nil {
		t.Fatal("expected DecodeWithKey to reject non-canonical base64url trailing bits")
	}

	// Reject DecodeGeneric with version > 2 and legacy v1 header paired with version == 2.
	edKP := createAccountNKey(t)
	edPub := publicKey(edKP, t)
	edHdrV2 := encodeToString([]byte(`{"typ":"JWT","alg":"ed25519-nkey"}`))
	v3Pay := encodeToString([]byte(fmt.Sprintf(`{"iss":%q,"sub":%q,"nats":{"type":"generic","version":3}}`, edPub, edPub)))
	v3Sig, err := edKP.Sign([]byte(edHdrV2 + "." + v3Pay))
	AssertNoError(err, t)
	if _, err := DecodeGeneric(edHdrV2 + "." + v3Pay + "." + encodeToString(v3Sig)); err == nil {
		t.Fatal("expected DecodeGeneric to reject version > 2")
	}
	legacyHdr := encodeToString([]byte(`{"typ":"jwt","alg":"ed25519"}`))
	v2Pay := encodeToString([]byte(fmt.Sprintf(`{"iss":%q,"sub":%q,"nats":{"type":"generic","version":2}}`, edPub, edPub)))
	legacySig, err := edKP.Sign([]byte(v2Pay))
	AssertNoError(err, t)
	if _, err := DecodeGeneric(legacyHdr + "." + v2Pay + "." + encodeToString(legacySig)); err == nil {
		t.Fatal("expected DecodeGeneric to reject legacy ed25519 header with version 2 signed over the payload only")
	}

	// Reject header/issuer algorithm mismatch (ML-DSA-44 header with Ed25519 issuer).
	mismatchedPayload := encodeToString([]byte(fmt.Sprintf(`{"iss":%q,"sub":%q,"nats":{"type":"generic","version":2}}`, edPub, edPub)))
	mismatchedSig, err := pqKP.Sign([]byte(pqHdr + "." + mismatchedPayload))
	AssertNoError(err, t)
	if _, err := Decode(pqHdr + "." + mismatchedPayload + "." + encodeToString(mismatchedSig)); !errors.Is(err, ErrAlgorithmMismatch) {
		t.Fatalf("expected ErrAlgorithmMismatch for ML-DSA-44 header with Ed25519 issuer, got: %v", err)
	}

	// External SignFn returning a bad signature must fail at EncodeWithSigner (Ed25519 + all ML-DSA sizes).
	otherKP := createAccountNKey(t)
	pubOnlyKP, err := nkeys.FromPublicKey(edPub)
	AssertNoError(err, t)
	gc3 := NewGenericClaims(edPub)
	_, err = gc3.EncodeWithSigner(pubOnlyKP, func(pub string, data []byte) ([]byte, error) {
		AssertEquals(edPub, pub, t)
		return otherKP.Sign(data)
	})
	if err == nil {
		t.Fatal("expected EncodeWithSigner to reject signature from wrong key")
	}
	for _, alg := range []nkeys.Alg{nkeys.AlgMLDSA44, nkeys.AlgMLDSA65, nkeys.AlgMLDSA87} {
		signerKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, alg)
		AssertNoError(err, t)
		wrongKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, alg)
		AssertNoError(err, t)
		signerPub, _ := signerKP.PublicKey()
		signerID, _ := signerKP.ID()
		pubOnlyPQ, err := nkeys.FromPublicKey(signerPub)
		AssertNoError(err, t)

		ocSignFn := NewOperatorClaims(signerPub)
		tok, err := ocSignFn.EncodeWithSigner(pubOnlyPQ, func(pub string, data []byte) ([]byte, error) {
			AssertEquals(signerPub, pub, t)
			return signerKP.Sign(data)
		})
		AssertNoError(err, t)
		decOp, err := DecodeOperatorClaims(tok)
		AssertNoError(err, t)
		AssertEquals(signerID, decOp.Subject, t)

		if _, err := ocSignFn.EncodeWithSigner(pubOnlyPQ, func(pub string, data []byte) ([]byte, error) {
			return wrongKP.Sign(data)
		}); err == nil {
			t.Fatalf("expected EncodeWithSigner to reject wrong %s SignFn signature", alg)
		}
	}

	// AuthorizationRequest / AuthorizationResponse require nats.version == 2.
	srvKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteServer, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	srvID, _ := srvKP.ID()
	srvPub, _ := srvKP.PublicKey()
	reqV3Pay := encodeToString([]byte(fmt.Sprintf(`{"iss":%q,"sub":%q,"nats":{"server_id":{"id":%q,"public_key":%q},"type":"authorization_request","version":3}}`, srvID, edPub, srvID, srvPub)))
	reqV3Sig, err := srvKP.Sign([]byte(pqHdr + "." + reqV3Pay))
	AssertNoError(err, t)
	if _, err := DecodeAuthorizationRequestClaims(pqHdr + "." + reqV3Pay + "." + encodeToString(reqV3Sig)); err == nil {
		t.Fatal("expected DecodeAuthorizationRequestClaims to reject version != 2")
	}
	respV1Pay := encodeToString([]byte(fmt.Sprintf(`{"iss":%q,"sub":%q,"nats":{"type":"authorization_response","version":1}}`, edPub, edPub)))
	respV1Sig, err := edKP.Sign([]byte(edHdrV2 + "." + respV1Pay))
	AssertNoError(err, t)
	if _, err := DecodeAuthorizationResponseClaims(edHdrV2 + "." + respV1Pay + "." + encodeToString(respV1Sig)); err == nil {
		t.Fatal("expected DecodeAuthorizationResponseClaims to reject version != 2")
	}

	// AuthorizationRequestClaims.Validate checks PQ Issuer binding to Server.ID and Server.PublicKey.
	reqBad := NewAuthorizationRequestClaims(edPub)
	reqBad.Issuer = srvID
	reqBad.Server.ID = srvID
	reqBad.Server.PublicKey = ""
	vr := CreateValidationResults()
	reqBad.Validate(vr)
	AssertTrue(vr.IsBlocking(false), t)

	// ActivationClaims.Validate rejects invalid Subject (non-ID or full PQ public key).
	actBad := NewActivationClaims("not-an-account")
	actBad.ImportSubject = "foo"
	actBad.ImportType = Stream
	vr = CreateValidationResults()
	actBad.Validate(vr)
	AssertTrue(vr.IsBlocking(false), t)
}

func TestParseUnverifiedAndParentResolvedVerify(t *testing.T) {
	// PQ Generic token signed by ML-DSA-44 account key.
	akp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	aid, err := akp.ID()
	AssertNoError(err, t)
	apub, err := akp.PublicKey()
	AssertNoError(err, t)

	gc := NewGenericClaims("custom-sub")
	gc.Data["foo"] = "bar"
	tok, err := gc.Encode(akp)
	AssertNoError(err, t)

	// ParseUnverified exposes routing metadata without verifying.
	ut, err := ParseUnverified(tok)
	AssertNoError(err, t)
	AssertEquals(AlgorithmMLDSA44, ut.Algorithm(), t)
	AssertEquals(aid, ut.Issuer(), t)
	AssertEquals("", ut.IssuerAccount(), t)
	AssertEquals("custom-sub", ut.Subject(), t)
	AssertTrue(ut.UnverifiedClaims() != nil, t)

	// Mutating UnverifiedClaims() or a prior VerifyWithKey() result must not mutate subsequent Verify calls.
	unverifiedCopy := ut.UnverifiedClaims().(*GenericClaims)
	unverifiedCopy.Subject = "mutated-unverified"
	unverifiedCopy.Data["foo"] = "mutated"
	verified, err := ut.VerifyWithKey(apub)
	AssertNoError(err, t)
	AssertEquals(aid, verified.Claims().Issuer, t)
	AssertEquals("custom-sub", verified.Claims().Subject, t)
	AssertEquals("bar", verified.(*GenericClaims).Data["foo"], t)
	verified.(*GenericClaims).Subject = "mutated-verified"
	verified2, err := ut.VerifyWithKey(apub)
	AssertNoError(err, t)
	AssertEquals("custom-sub", verified2.Claims().Subject, t)

	// VerifyWithKey rejects empty key and wrong key.
	if _, err := ut.VerifyWithKey(""); !errors.Is(err, ErrIssuerKeyRequired) {
		t.Fatalf("expected ErrIssuerKeyRequired for empty key, got: %v", err)
	}
	otherKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	otherPub, _ := otherKP.PublicKey()
	if _, err := ut.VerifyWithKey(otherPub); !errors.Is(err, ErrAlgorithmMismatch) {
		t.Fatalf("expected ErrAlgorithmMismatch for wrong key, got: %v", err)
	}

	// DecodeWithKey & DecodeWithResolver & DecodeGenericWithKey/Resolver.
	c, err := DecodeWithKey(tok, apub)
	AssertNoError(err, t)
	AssertEquals("custom-sub", c.Claims().Subject, t)

	resolver := func(id string) (string, bool) {
		if id == aid {
			return apub, true
		}
		return "", false
	}
	c, err = DecodeWithResolver(tok, resolver)
	AssertNoError(err, t)
	AssertEquals(aid, c.Claims().Issuer, t)

	g1, err := DecodeGenericWithKey(tok, apub)
	AssertNoError(err, t)
	AssertEquals("bar", g1.Data["foo"], t)

	g2, err := DecodeGenericWithResolver(tok, resolver)
	AssertNoError(err, t)
	AssertEquals("bar", g2.Data["foo"], t)

	// Resolver returning unknown must fail closed and wrap both ErrUnknownIssuer and ErrIssuerKeyRequired.
	if _, err := DecodeWithResolver(tok, func(string) (string, bool) { return "", false }); !errors.Is(err, ErrUnknownIssuer) || !errors.Is(err, ErrIssuerKeyRequired) {
		t.Fatalf("expected ErrUnknownIssuer + ErrIssuerKeyRequired when resolver returns unknown, got: %v", err)
	}
	edKP := createAccountNKey(t)
	edPub := publicKey(edKP, t)
	edGC := NewGenericClaims(edPub)
	edTok, err := edGC.Encode(edKP)
	AssertNoError(err, t)
	if _, err := DecodeWithResolver(edTok, func(string) (string, bool) { return "", false }); !errors.Is(err, ErrUnknownIssuer) || !errors.Is(err, ErrIssuerKeyRequired) {
		t.Fatalf("expected ErrUnknownIssuer + ErrIssuerKeyRequired on Ed25519 token when resolver returns unknown, got: %v", err)
	}
	// DecodeWithKey must reject wrong Ed25519 key (never bypass supplied key).
	otherEd := createAccountNKey(t)
	if _, err := DecodeWithKey(edTok, publicKey(otherEd, t)); err == nil {
		t.Fatal("expected DecodeWithKey with wrong Ed25519 key to fail")
	}

	// WithAllowedAlgorithms policy enforcement: checked BEFORE resolver callback and multiple options intersect.
	resolverCalled := false
	if _, err := DecodeWithResolver(tok, func(id string) (string, bool) {
		resolverCalled = true
		return apub, true
	}, WithAllowedAlgorithms(AlgorithmMLDSA87)); !errors.Is(err, ErrAlgorithmNotAllowed) {
		t.Fatalf("expected ErrAlgorithmNotAllowed before resolver call, got: %v", err)
	}
	AssertFalse(resolverCalled, t)
	if _, err := DecodeWithKey(tok, apub,
		WithAllowedAlgorithms(AlgorithmMLDSA44, AlgorithmMLDSA65),
		WithAllowedAlgorithms(AlgorithmMLDSA65, AlgorithmMLDSA87),
	); !errors.Is(err, ErrAlgorithmNotAllowed) {
		t.Fatalf("expected intersected WithAllowedAlgorithms to reject ML-DSA-44, got: %v", err)
	}
	if _, err := DecodeWithKey(tok, apub,
		WithAllowedAlgorithms(AlgorithmMLDSA44, AlgorithmMLDSA65),
		WithAllowedAlgorithms(AlgorithmMLDSA44, AlgorithmMLDSA87),
	); err != nil {
		t.Fatalf("expected intersected WithAllowedAlgorithms to allow ML-DSA-44, got: %v", err)
	}
	if _, err := DecodeWithKey(tok, apub, WithAllowedAlgorithms(AlgorithmMLDSA87)); !errors.Is(err, ErrAlgorithmNotAllowed) {
		t.Fatalf("expected ErrAlgorithmNotAllowed for ML-DSA-44 under ML-DSA-87-only policy, got: %v", err)
	}
	if _, err := DecodeWithKey(tok, apub, WithAllowedAlgorithms(AlgorithmMLDSA44, AlgorithmMLDSA65, AlgorithmMLDSA87)); err != nil {
		t.Fatalf("expected ML-DSA-44 to pass PQ-only policy, got: %v", err)
	}
	if _, err := DecodeWithOptions(edTok, WithAllowedAlgorithms(AlgorithmMLDSA44, AlgorithmMLDSA65, AlgorithmMLDSA87)); !errors.Is(err, ErrAlgorithmNotAllowed) {
		t.Fatalf("expected ErrAlgorithmNotAllowed for Ed25519 under PQ-only policy, got: %v", err)
	}
	if _, err := DecodeWithOptions(edTok, WithAllowedAlgorithms()); !errors.Is(err, ErrAlgorithmNotAllowed) {
		t.Fatalf("expected ErrAlgorithmNotAllowed for empty allowlist, got: %v", err)
	}
	if _, err := DecodeWithOptions(edTok, WithAllowedAlgorithms("ML-DSA-99")); !errors.Is(err, ErrAlgorithmNotAllowed) {
		t.Fatalf("expected ErrAlgorithmNotAllowed for invalid allowlist entry, got: %v", err)
	}

	// OperatorClaims.ResolveKey and AccountClaims.ResolveKey (Ed25519 + PQ signing key).
	opKP := createOperatorNKey(t)
	opPub := publicKey(opKP, t)
	oc := NewOperatorClaims(opPub)
	opPQSK, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA65)
	AssertNoError(err, t)
	opPQSKPub, _ := opPQSK.PublicKey()
	opPQSKID, _ := opPQSK.ID()
	oc.SigningKeys.Add(opPQSKPub)

	resolved, ok := oc.ResolveKey(opPub)
	AssertTrue(ok, t)
	AssertEquals(opPub, resolved, t)
	resolved, ok = oc.ResolveKey(opPQSKID)
	AssertTrue(ok, t)
	AssertEquals(opPQSKPub, resolved, t)
	_, ok = oc.ResolveKey("OUNKNOWN")
	AssertFalse(ok, t)

	acEd := createAccountNKey(t)
	acEdPub := publicKey(acEd, t)
	ac := NewAccountClaims(acEdPub)
	ac.SigningKeys.Add(apub)
	resolved, ok = ac.ResolveKey(acEdPub)
	AssertTrue(ok, t)
	AssertEquals(acEdPub, resolved, t)
	resolved, ok = ac.ResolveKey(aid)
	AssertTrue(ok, t)
	AssertEquals(apub, resolved, t)
	_, ok = ac.ResolveKey("AUNKNOWN")
	AssertFalse(ok, t)
}

// A version 2 token with the legacy "ed25519" header, signed over
// header.payload, decodes as v2 Ed25519, as release v2.8.3 decoded it.
func TestDecodeLegacyEd25519HeaderOnV2Token(t *testing.T) {
	akp := createAccountNKey(t)
	apk := publicKey(akp, t)
	ukp := createUserNKey(t)
	uc := NewUserClaims(publicKey(ukp, t))
	uc.Name = "legacy-header"
	uc.Issuer = apk
	uc.IssuedAt = time.Now().Unix()
	uc.Type = UserClaim
	uc.Version = 2
	payload, err := json.Marshal(uc)
	AssertNoError(err, t)
	h := encodeToString([]byte(`{"typ":"JWT","alg":"ed25519"}`))
	encodedPayload := encodeToString(payload)
	signing := h + "." + encodedPayload
	sig, err := akp.Sign([]byte(signing))
	AssertNoError(err, t)
	tok := signing + "." + encodeToString(sig)

	back, err := DecodeUserClaims(tok)
	AssertNoError(err, t)
	AssertEquals(back.Name, "legacy-header", t)
	AssertEquals(back.Issuer, apk, t)
	vr := CreateValidationResults()
	back.Validate(vr)
	AssertTrue(len(vr.Errors()) == 0, t)

	gc, err := DecodeGeneric(tok)
	AssertNoError(err, t)
	AssertEquals(gc.Name, "legacy-header", t)
	AssertEquals(gc.Issuer, apk, t)

	// Allowlist enforcement still distinguishes "ed25519" from "ed25519-nkey".
	if _, err := DecodeWithOptions(tok, WithAllowedAlgorithms(AlgorithmNkey)); !errors.Is(err, ErrAlgorithmNotAllowed) {
		t.Fatalf("expected ErrAlgorithmNotAllowed for legacy header under %q allowlist, got %v", AlgorithmNkey, err)
	}
	if _, err := DecodeWithOptions(tok, WithAllowedAlgorithms(AlgorithmNkeyOld)); err != nil {
		t.Fatalf("expected legacy header to succeed under %q allowlist, got %v", AlgorithmNkeyOld, err)
	}

	// The same token signed over the base64url payload chunk only (v1 style) does not verify.
	v1Sig, err := akp.Sign([]byte(encodedPayload))
	AssertNoError(err, t)
	v1StyledTok := signing + "." + encodeToString(v1Sig)
	if _, err := DecodeUserClaims(v1StyledTok); err == nil {
		t.Fatal("expected a v2 legacy-header token signed over the payload only to fail DecodeUserClaims")
	}
	if _, err := DecodeGeneric(v1StyledTok); err == nil {
		t.Fatal("expected a v2 legacy-header token signed over the payload only to fail DecodeGeneric")
	}

	// The legacy name still means Ed25519: an ML-DSA issuer cannot use it.
	pqKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	pqID, err := pqKP.ID()
	AssertNoError(err, t)
	uc.Issuer = pqID
	payload, err = json.Marshal(uc)
	AssertNoError(err, t)
	signing = h + "." + encodeToString(payload)
	sig, err = pqKP.Sign([]byte(signing))
	AssertNoError(err, t)
	if _, err := DecodeUserClaims(signing + "." + encodeToString(sig)); !errors.Is(err, ErrAlgorithmMismatch) {
		t.Fatalf("expected ErrAlgorithmMismatch for a legacy header with an ML-DSA issuer, got %v", err)
	}
}
