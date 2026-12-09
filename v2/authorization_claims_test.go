/*
 * Copyright 2022-2024 The NATS Authors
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
	"errors"
	"fmt"
	"testing"

	"github.com/nats-io/nkeys"
)

func TestNewAuthorizationRequestClaims(t *testing.T) {
	skp, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteServer, nkeys.AlgEd25519)

	kp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteUser, nkeys.AlgEd25519)
	if err != nil {
		t.Fatalf("Error creating user: %v", err)
	}
	pub, _ := kp.PublicKey()

	// the subject of the claim is the user we are generating an authorization response
	ac := NewAuthorizationRequestClaims(pub)
	ac.Server.Name = "NATS-1"

	vr := CreateValidationResults()

	// Make sure that user nkey is required.
	ac.Validate(vr)
	if vr.IsEmpty() || !vr.IsBlocking(false) {
		t.Fatalf("Expected blocking error on an nkey user not being specified")
	}

	// Make sure it is required to be valid public user nkey.
	ac.UserNkey = "derek"
	vr = CreateValidationResults()
	ac.Validate(vr)
	if vr.IsEmpty() || !vr.IsBlocking(false) {
		t.Fatalf("Expected blocking error on invalid user nkey")
	}

	ac.UserNkey = pub
	vr = CreateValidationResults()
	ac.Validate(vr)
	if !vr.IsEmpty() {
		t.Fatal("Valid authorization request will have no validation results")
	}

	acJWT := encode(ac, skp, t)

	ac2, err := DecodeAuthorizationRequestClaims(acJWT)
	if err != nil {
		t.Fatal("error decoding authorization request jwt", err)
	}

	AssertEquals(ac.String(), ac2.String(), t)
	AssertEquals(ac.Server.Name, ac2.Server.Name, t)
}

func TestAuthorizationResponse_EmptyShouldFail(t *testing.T) {
	rc := NewAuthorizationResponseClaims("$G")
	vr := CreateValidationResults()
	rc.Validate(vr)
	if vr.IsEmpty() || !vr.IsBlocking(false) {
		t.Fatal("Expected blocking errors")
	}
	errs := vr.Errors()
	AssertEquals(3, len(errs), t)
	AssertEquals(`Subject "$G" must be a user ID`, errs[0].Error(), t)
	AssertEquals(`Audience "" must be a server ID`, errs[1].Error(), t)
	AssertEquals("Error or Jwt is required", errs[2].Error(), t)
}

func TestAuthorizationResponse_SubjMustBeServer(t *testing.T) {
	rc := NewAuthorizationResponseClaims(publicKey(createUserNKey(t), t))
	rc.Error = "bad"
	vr := CreateValidationResults()
	rc.Validate(vr)
	if vr.IsEmpty() || !vr.IsBlocking(false) {
		t.Fatal("Expected blocking errors")
	}
	errs := vr.Errors()
	AssertEquals(1, len(errs), t)
	AssertEquals(`Audience "" must be a server ID`, errs[0].Error(), t)

	rc = NewAuthorizationResponseClaims(publicKey(createUserNKey(t), t))
	rc.Audience = publicKey(createServerNKey(t), t)
	rc.Error = "bad"
	vr = CreateValidationResults()
	rc.Validate(vr)
	AssertEquals(true, vr.IsEmpty(), t)
}

func TestAuthorizationResponse_OneOfErrOrJwt(t *testing.T) {
	rc := NewAuthorizationResponseClaims(publicKey(createUserNKey(t), t))
	rc.Audience = publicKey(createServerNKey(t), t)
	rc.Error = "bad"
	rc.Jwt = "jwt"
	vr := CreateValidationResults()
	rc.Validate(vr)
	if vr.IsEmpty() || !vr.IsBlocking(false) {
		t.Fatal("Expected blocking errors")
	}
	errs := vr.Errors()
	AssertEquals(1, len(errs), t)
	AssertEquals("Only Error or Jwt can be set", errs[0].Error(), t)
}

func TestAuthorizationResponse_IssuerAccount(t *testing.T) {
	rc := NewAuthorizationResponseClaims(publicKey(createUserNKey(t), t))
	rc.Audience = publicKey(createServerNKey(t), t)
	rc.Jwt = "jwt"
	rc.IssuerAccount = rc.Subject
	vr := CreateValidationResults()
	rc.Validate(vr)
	if vr.IsEmpty() || !vr.IsBlocking(false) {
		t.Fatal("Expected blocking errors")
	}
	errs := vr.Errors()
	AssertEquals(1, len(errs), t)
	AssertEquals(fmt.Sprintf("issuer_account %q is not an account ID", rc.Subject), errs[0].Error(), t)

	akp := createAccountNKey(t)
	rc.IssuerAccount = publicKey(akp, t)
	vr = CreateValidationResults()
	rc.Validate(vr)
	AssertEquals(true, vr.IsEmpty(), t)
}

func TestAuthorizationResponse_Decode(t *testing.T) {
	rc := NewAuthorizationResponseClaims(publicKey(createUserNKey(t), t))
	rc.Audience = publicKey(createServerNKey(t), t)
	rc.Jwt = "jwt"
	akp := createAccountNKey(t)
	tok, err := rc.Encode(akp)
	AssertNoError(err, t)

	r, err := DecodeAuthorizationResponseClaims(tok)
	AssertNoError(err, t)
	vr := CreateValidationResults()
	r.Validate(vr)
	AssertEquals(true, vr.IsEmpty(), t)
	AssertEquals("jwt", r.Jwt, t)
	AssertTrue(nkeys.IsValidPublicUserKey(r.Subject), t)
	AssertTrue(nkeys.IsValidPublicServerKey(r.Audience), t)
}

func TestNewAuthorizationRequestSignerFn(t *testing.T) {
	skp, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteServer, nkeys.AlgEd25519)

	kp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteUser, nkeys.AlgEd25519)
	if err != nil {
		t.Fatalf("Error creating user: %v", err)
	}

	// the subject of the claim is the user we are generating an authorization response
	ac := NewAuthorizationRequestClaims(publicKey(kp, t))
	ac.Server.Name = "NATS-1"
	ac.UserNkey = publicKey(kp, t)

	ok := false
	ar, err := ac.EncodeWithSigner(skp, func(pub string, data []byte) ([]byte, error) {
		ok = true
		return skp.Sign(data)
	})
	if err != nil {
		t.Fatal("error signing request")
	}
	if !ok {
		t.Fatal("not signed by signer function")
	}

	ac2, err := DecodeAuthorizationRequestClaims(ar)
	if err != nil {
		t.Fatal("error decoding authorization request jwt", err)
	}

	vr := CreateValidationResults()
	ac2.Validate(vr)
	if !vr.IsEmpty() {
		t.Fatalf("claims validation should not have failed, got %+v", vr.Issues)
	}
}

func TestPQAuthorizationRequestAndResponse(t *testing.T) {
	// PQ Server signing an AuthorizationRequest with X-Wing XKey and both Ed25519 and PQ UserNkey.
	srvKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteServer, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	srvID, _ := srvKP.ID()
	srvPub, _ := srvKP.PublicKey()

	xkp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteCurve, nkeys.AlgXWingMLDSA44)
	AssertNoError(err, t)
	xpub, _ := xkp.PublicKey()

	uKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteUser, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	uPub, _ := uKP.PublicKey()
	uID, _ := uKP.ID()

	accKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	accPub, _ := accKP.PublicKey()
	accID, _ := accKP.ID()

	// Auth request with PQ server auto-populates Server.ID & Server.PublicKey and self-verifies!
	req := NewAuthorizationRequestClaims(accPub)
	AssertEquals(accID, req.Subject, t)
	req.Server.Name = "NATS-PQ-1"
	req.Server.XKey = xpub
	req.UserNkey = uPub

	reqTok, err := req.Encode(srvKP)
	AssertNoError(err, t)
	AssertEquals(srvID, req.Server.ID, t)
	AssertEquals(srvPub, req.Server.PublicKey, t)

	reqDec, err := DecodeAuthorizationRequestClaims(reqTok)
	AssertNoError(err, t)
	AssertEquals(srvID, reqDec.Issuer, t)
	AssertEquals(srvID, reqDec.Server.ID, t)
	AssertEquals(srvPub, reqDec.Server.PublicKey, t)
	AssertEquals(uPub, reqDec.UserNkey, t)

	vr := CreateValidationResults()
	reqDec.Validate(vr)
	AssertTrue(vr.IsEmpty(), t)

	// One-time classical Ed25519 UserNkey in PQ server request also validates.
	edUKP := createUserNKey(t)
	req.UserNkey = publicKey(edUKP, t)
	vr = CreateValidationResults()
	req.Validate(vr)
	AssertTrue(vr.IsEmpty(), t)

	// Mismatched Server.ID on PQ Encode must fail.
	otherSrv, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteServer, nkeys.AlgMLDSA44)
	otherSrvID, _ := otherSrv.ID()
	badReq := NewAuthorizationRequestClaims(accID)
	badReq.Server.ID = otherSrvID
	badReq.UserNkey = uPub
	if _, err := badReq.Encode(srvKP); err == nil {
		t.Fatal("expected mismatched server_id.id to fail encode")
	}

	// PQ AuthorizationResponse: fails closed on Decode, verifies with Account resolver.
	resp := NewAuthorizationResponseClaims(uPub)
	AssertEquals(uID, resp.Subject, t)
	resp.Audience = srvPub // normalized on Encode
	resp.IssuerAccount = accPub
	resp.Jwt = "user-jwt"

	respTok, err := resp.Encode(accKP)
	AssertNoError(err, t)
	AssertEquals(srvID, resp.Audience, t)
	AssertEquals(accID, resp.IssuerAccount, t)

	if _, err := DecodeAuthorizationResponseClaims(respTok); !errors.Is(err, ErrIssuerKeyRequired) {
		t.Fatalf("expected ErrIssuerKeyRequired on PQ auth response Decode, got: %v", err)
	}
	ac := NewAccountClaims(accPub)
	verifiedResp, err := DecodeWithResolver(respTok, ac.ResolveKey)
	AssertNoError(err, t)
	respDec := verifiedResp.(*AuthorizationResponseClaims)
	vr = CreateValidationResults()
	respDec.Validate(vr)
	AssertTrue(vr.IsEmpty(), t)
}
