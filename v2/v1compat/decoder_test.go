/*
 * Copyright 2018 The NATS Authors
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

	token, err := c.doEncode(&h, kp, c)
	if err != nil {
		t.Fatal(err)
	}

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

	token, err := c.doEncode(&h, kp, c)
	if err != nil {
		t.Fatal(err)
	}

	claim, err := DecodeGeneric(token)
	if claim != nil {
		t.Fatal("non nil claim on bad token")
	}

	if err == nil {
		t.Fatal("nil error on bad token")
	}

	if err.Error() != fmt.Sprintf("unexpected %q algorithm", "foobar") {
		t.Fatal("expected unexpected algorithm")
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

	token, err := c.doEncode(&h, kp, c)
	if err != nil {
		t.Fatal(err)
	}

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

	h := Header{TokenTypeJwt, AlgorithmNkey}
	c := NewGenericClaims(publicKey(createUserNKey(t), t))
	c.Data["foo"] = "bar"

	token, err := c.doEncode(&h, kp, c)
	if err != nil {
		t.Fatal(err)
	}

	token = token + "A"

	claim, err := DecodeGeneric(token)
	if claim != nil {
		t.Fatal("non nil claim on bad token")
	}

	if err == nil {
		t.Fatal("nil error on bad token")
	}

	if err.Error() != "claim failed signature verification" {
		m := fmt.Sprintf("expected failed signature: %q", err.Error())
		t.Fatal(m)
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

	if err.Error() != "claim failed signature verification" {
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

	if c.Issuer != string(pk) {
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
	c := GenericClaims{}
	err := parseClaims("=hello=", &c)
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
	c := GenericClaims{}
	err := parseClaims(payload, &c)
	if err == nil {
		t.Fatal("should have failed bad json")
	}
}

func TestBadPublicKeyDecodeGeneric(t *testing.T) {
	c := &GenericClaims{}
	c.Issuer = "foo"
	if ok := c.Verify("foo", []byte("bar")); ok {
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
	json.Unmarshal([]byte(claims.String()), claims2)
	if claims2.Data["foo"] != "bar" {
		t.Fatalf("Failed to decode expected claim from String representation: %q", claims.String())
	}
}

func TestDoEncodeNilHeader(t *testing.T) {
	akp := createAccountNKey(t)
	claims := NewGenericClaims(publicKey(akp, t))
	_, err := claims.doEncode(nil, nil, claims)
	if err == nil {
		t.Fatal("should have failed to encode")
	}
	if err.Error() != "header is required" {
		t.Fatalf("unexpected error on encode: %v", err)
	}
}

func TestDoEncodeNilKeyPair(t *testing.T) {
	akp := createAccountNKey(t)
	claims := NewGenericClaims(publicKey(akp, t))
	_, err := claims.doEncode(&Header{}, nil, claims)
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

func TestV1CompatRejectsPostQuantumKeys(t *testing.T) {
	pqKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	if err != nil {
		t.Fatal(err)
	}
	pqPub, err := pqKP.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	pqID, err := pqKP.ID()
	if err != nil {
		t.Fatal(err)
	}
	c := NewGenericClaims(pqPub)
	if _, err := c.Encode(pqKP); err == nil {
		t.Fatal("expected v1compat Encode to reject ML-DSA key")
	}
	// Ed25519 signer must also be rejected when subject is a PQ key or ID.
	edKP := createAccountNKey(t)
	if _, err := NewGenericClaims(pqPub).Encode(edKP); err == nil {
		t.Fatal("expected v1compat Encode to reject PQ full public key subject")
	}
	if _, err := NewGenericClaims(pqID).Encode(edKP); err == nil {
		t.Fatal("expected v1compat Encode to reject PQ hash ID subject")
	}
	c.Issuer = pqPub
	sig, err := pqKP.Sign([]byte("payload"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Verify("payload", sig) {
		t.Fatal("expected v1compat Verify to reject ML-DSA key")
	}

	// Manually signed v1 user JWT with Ed25519 issuer and PQ subject (both full key and ID)
	// must be rejected by Verify and DecodeUserClaims.
	edPub := publicKey(edKP, t)
	pqUserKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteUser, nkeys.AlgMLDSA44)
	if err != nil {
		t.Fatal(err)
	}
	pqUserPub, err := pqUserKP.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	pqUserID, err := pqUserKP.ID()
	if err != nil {
		t.Fatal(err)
	}
	for _, pqSub := range []string{pqUserPub, pqUserID} {
		hdr := encodeToString([]byte(`{"typ":"jwt","alg":"ed25519"}`))
		pay := encodeToString([]byte(fmt.Sprintf(`{"jti":"J1","iat":1,"iss":%q,"sub":%q,"type":"user","nats":{}}`, edPub, pqSub)))
		edSig, serr := edKP.Sign([]byte(pay))
		if serr != nil {
			t.Fatal(serr)
		}
		crafted := fmt.Sprintf("%s.%s.%s", hdr, pay, encodeToString(edSig))
		if _, derr := DecodeUserClaims(crafted); derr == nil {
			t.Fatalf("expected v1compat DecodeUserClaims to reject Ed25519-signed token with PQ subject %q", pqSub)
		}
		uc := NewUserClaims(pqSub)
		uc.Issuer = edPub
		if uc.Verify(pay, edSig) {
			t.Fatalf("expected v1compat Verify to reject PQ subject %q", pqSub)
		}
	}

	// Reject crit header parameter in v1compat.
	critHdr := encodeToString([]byte(`{"typ":"jwt","alg":"ed25519","crit":["exp"]}`))
	if _, err := parseHeaders(critHdr); err == nil {
		t.Fatal("expected v1compat parseHeaders to reject crit header")
	}

	// Reject oversized >1 MiB token in v1compat Decode.
	oversized := strings.Repeat("A", (1<<20)+1)
	if _, err := DecodeGeneric(oversized); err == nil {
		t.Fatal("expected v1compat DecodeGeneric to reject oversized token")
	}
}

// TestV1CompatAlgorithmTable checks the v1 algorithm rules against every
// algorithm nkeys can sign with: only Ed25519 may sign or be the subject of a
// v1 token, for Encode, Verify and Decode alike.
func TestV1CompatAlgorithmTable(t *testing.T) {
	edKP := createAccountNKey(t)
	edPub := publicKey(edKP, t)
	for _, alg := range nkeys.SignatureAlgorithms() {
		want := alg == nkeys.AlgEd25519

		// as issuer
		kp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, alg)
		if err != nil {
			t.Fatal(err)
		}
		pub := publicKey(kp, t)
		if v1Issuer(alg) != want {
			t.Fatalf("%v: v1Issuer = %v, want %v", alg, !want, want)
		}
		_, err = NewGenericClaims(edPub).Encode(kp)
		if (err == nil) != want {
			t.Fatalf("%v: Encode as issuer err = %v, want ok=%v", alg, err, want)
		}
		hdr := encodeToString([]byte(`{"typ":"jwt","alg":"ed25519"}`))
		pay := encodeToString([]byte(fmt.Sprintf(`{"jti":"J1","iat":1,"iss":%q,"sub":%q,"type":"user","nats":{}}`, pub, edPub)))
		sig, err := kp.Sign([]byte(pay))
		if err != nil {
			t.Fatal(err)
		}
		uc := NewUserClaims(edPub)
		uc.Issuer = pub
		if uc.Verify(pay, sig) != want {
			t.Fatalf("%v: Verify as issuer = %v, want %v", alg, !want, want)
		}
		if _, err := DecodeUserClaims(fmt.Sprintf("%s.%s.%s", hdr, pay, encodeToString(sig))); (err == nil) != want {
			t.Fatalf("%v: DecodeUserClaims as issuer err = %v, want ok=%v", alg, err, want)
		}

		// as subject, with an Ed25519 issuer
		ukp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteUser, alg)
		if err != nil {
			t.Fatal(err)
		}
		upub := publicKey(ukp, t)
		if v1Subject(upub) != want {
			t.Fatalf("%v: v1Subject = %v, want %v", alg, !want, want)
		}
		if _, err := NewUserClaims(upub).Encode(edKP); (err == nil) != want {
			t.Fatalf("%v: Encode as subject err = %v, want ok=%v", alg, err, want)
		}
		pay = encodeToString([]byte(fmt.Sprintf(`{"jti":"J1","iat":1,"iss":%q,"sub":%q,"type":"user","nats":{}}`, edPub, upub)))
		sig, err = edKP.Sign([]byte(pay))
		if err != nil {
			t.Fatal(err)
		}
		uc = NewUserClaims(upub)
		uc.Issuer = edPub
		if uc.Verify(pay, sig) != want {
			t.Fatalf("%v: Verify as subject = %v, want %v", alg, !want, want)
		}
		if _, err := DecodeUserClaims(fmt.Sprintf("%s.%s.%s", hdr, pay, encodeToString(sig))); (err == nil) != want {
			t.Fatalf("%v: DecodeUserClaims as subject err = %v, want ok=%v", alg, err, want)
		}
	}
}
