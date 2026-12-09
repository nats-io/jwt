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
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nkeys"
)

func TestNewUserClaims(t *testing.T) {
	akp := createAccountNKey(t)
	ukp := createUserNKey(t)

	uc := NewUserClaims(publicKey(ukp, t))
	if !uc.Limits.IsUnlimited() {
		t.Fatal("unlimited after creation")
	}

	uc.Expires = time.Now().Add(time.Hour).Unix()
	uJwt := encode(uc, akp, t)

	uc2, err := DecodeUserClaims(uJwt)
	if err != nil {
		t.Fatal("failed to decode uc", err)
	}

	AssertEquals(uc.String(), uc2.String(), t)

	AssertEquals(uc.Claims() != nil, true, t)
	AssertEquals(uc.Payload() != nil, true, t)
}

func TestUserClaimIssuer(t *testing.T) {
	akp := createAccountNKey(t)
	ukp := createUserNKey(t)

	uc := NewUserClaims(publicKey(ukp, t))
	uc.Expires = time.Now().Add(time.Hour).Unix()
	uJwt := encode(uc, akp, t)

	temp, err := DecodeGeneric(uJwt)
	if err != nil {
		t.Fatal("failed to decode", err)
	}

	type kpInputs struct {
		name string
		kp   nkeys.KeyPair
		ok   bool
	}

	inputs := []kpInputs{
		{"account", createAccountNKey(t), true},
		{"user", createUserNKey(t), false},
		{"operator", createOperatorNKey(t), false},
		{"server", createServerNKey(t), false},
		{"cluster", createClusterNKey(t), false},
	}

	for _, i := range inputs {
		bad := encode(temp, i.kp, t)
		_, err = DecodeUserClaims(bad)
		if i.ok && err != nil {
			t.Fatalf("unexpected error for %q: %v", i.name, err)
		}
		if !i.ok && err == nil {
			t.Logf("should have failed to decode user signed by %q", i.name)
			t.Fail()
		}
	}
}

func TestUserSubjects(t *testing.T) {
	type kpInputs struct {
		name string
		kp   nkeys.KeyPair
		ok   bool
	}

	inputs := []kpInputs{
		{"account", createAccountNKey(t), false},
		{"cluster", createClusterNKey(t), false},
		{"operator", createOperatorNKey(t), false},
		{"server", createServerNKey(t), false},
		{"user", createUserNKey(t), true},
	}

	for _, i := range inputs {
		c := NewUserClaims(publicKey(i.kp, t))
		_, err := c.Encode(createAccountNKey(t))
		if i.ok && err != nil {
			t.Fatalf("unexpected error for %q: %v", i.name, err)
		}
		if !i.ok && err == nil {
			t.Logf("should have failed to encode user with with %q subject", i.name)
			t.Fail()
		}
	}
}

func TestNewNilUserClaim(t *testing.T) {
	v := NewUserClaims("")
	if v != nil {
		t.Fatal("expected nil user claim")
	}
}

func TestUserType(t *testing.T) {
	c := NewUserClaims(publicKey(createUserNKey(t), t))
	s := encode(c, createAccountNKey(t), t)
	u, err := DecodeUserClaims(s)
	if err != nil {
		t.Fatalf("failed to decode user claim: %v", err)
	}

	if UserClaim != u.Type {
		t.Fatalf("user type is unexpected %q", u.Type)
	}
}

func TestSubjects(t *testing.T) {
	s := StringList{}
	if len(s) != 0 {
		t.Fatalf("expected len 0")
	}
	if s.Contains("a") {
		t.Fatalf("didn't expect 'a'")
	}
	s.Add("a")
	if !s.Contains("a") {
		t.Fatalf("expected 'a'")
	}
	s.Remove("a")
	if s.Contains("a") {
		t.Fatalf("didn't expect 'a' after removing")
	}
}

func TestUserValidation(t *testing.T) {
	ukp := createUserNKey(t)

	uc := NewUserClaims(publicKey(ukp, t))
	uc.Permissions.Pub.Allow.Add("a")
	uc.Permissions.Pub.Deny.Add("b")
	uc.Permissions.Sub.Allow.Add("a")
	uc.Permissions.Sub.Deny.Add("b")
	uc.Permissions.Resp = &ResponsePermission{
		MaxMsgs: 10,
		Expires: 50 * time.Minute,
	}
	uc.Limits.Payload = 10
	uc.Limits.Src.Set("192.0.2.0/24")
	uc.Limits.Times = []TimeRange{
		{
			Start: "01:15:00",
			End:   "03:15:00",
		},
		{
			Start: "06:15:00",
			End:   "09:15:00",
		},
	}
	uc.Limits.Locale = "Europe/Berlin"

	vr := CreateValidationResults()
	uc.Validate(vr)

	if !vr.IsEmpty() {
		t.Error("valid user permissions should be valid")
	}

	uc.Limits.Src.Set("hello world")
	vr = CreateValidationResults()
	uc.Validate(vr)

	if vr.IsEmpty() || len(vr.Issues) != 1 || !vr.IsBlocking(true) {
		t.Error("bad limit should be invalid")
	}

	uc.Limits.Payload = 10
	uc.Limits.Src.Set("hello world")
	vr = CreateValidationResults()
	uc.Validate(vr)

	if vr.IsEmpty() || len(vr.Issues) != 1 || !vr.IsBlocking(true) {
		t.Error("bad limit should be invalid")
	}

	tr := TimeRange{
		Start: "hello",
		End:   "03:15:00",
	}
	uc.Limits.Src.Set("192.0.2.0/24")
	uc.Limits.Times = append(uc.Limits.Times, tr)
	vr = CreateValidationResults()
	uc.Validate(vr)

	if vr.IsEmpty() || len(vr.Issues) != 1 || !vr.IsBlocking(true) {
		t.Error("bad limit should be invalid")
	}

	uc.Limits.Times = []TimeRange{{
		Start: "02:15:00",
		End:   "03:15:00",
	}}
	uc.Limits.Locale = "foo"
	vr = CreateValidationResults()
	uc.Validate(vr)

	if vr.IsEmpty() || len(vr.Issues) != 1 || !vr.IsBlocking(true) {
		t.Error("bad location should be invalid")
	}
}

func TestUserAccountID(t *testing.T) {
	akp := createAccountNKey(t)
	apk := publicKey(akp, t)
	a2kp := createAccountNKey(t)
	ac := NewAccountClaims(apk)
	ac.SigningKeys.Add(publicKey(a2kp, t))

	token, err := ac.Encode(akp)
	if err != nil {
		t.Fatal(err)
	}
	ac, err = DecodeAccountClaims(token)
	if err != nil {
		t.Fatal(err)
	}

	uc := NewUserClaims(publicKey(createUserNKey(t), t))
	uc.IssuerAccount = apk
	userToken, err := uc.Encode(a2kp)
	if err != nil {
		t.Fatal(err)
	}

	uc, err = DecodeUserClaims(userToken)
	if err != nil {
		t.Fatal(err)
	}

	if uc.IssuerAccount != apk {
		t.Fatalf("expected AccountID to be set to %s - got %s", apk, uc.IssuerAccount)
	}

	signed := ac.DidSign(uc)
	if !signed {
		t.Fatal("expected user signed by account")
	}
}

func TestUserAccountIDValidation(t *testing.T) {
	uc := NewUserClaims(publicKey(createUserNKey(t), t))
	uc.IssuerAccount = publicKey(createAccountNKey(t), t)
	var vr ValidationResults
	uc.Validate(&vr)
	if len(vr.Issues) != 0 {
		t.Fatal("expected no issues")
	}

	uc.IssuerAccount = publicKey(createUserNKey(t), t)
	uc.Validate(&vr)
	if len(vr.Issues) != 1 {
		t.Fatal("expected validation issues")
	}
}

func TestSourceNetworkValidation(t *testing.T) {
	ukp := createUserNKey(t)
	uc := NewUserClaims(publicKey(ukp, t))

	uc.Limits.Src = CIDRList{"192.0.2.0/24"}
	vr := CreateValidationResults()
	uc.Validate(vr)

	if !vr.IsEmpty() {
		t.Error("limits should be valid")
	}

	uc.Limits.Src = CIDRList{"192.0.2.0/24"}
	vr = CreateValidationResults()
	uc.Validate(vr)

	if !vr.IsEmpty() {
		t.Error("limits should be valid")
	}

	uc.Limits.Src = CIDRList{"192.0.2.0/24", "2001:db8:a0b:12f0::1/32"}
	vr = CreateValidationResults()
	uc.Validate(vr)

	if !vr.IsEmpty() {
		t.Error("limits should be valid")
	}

	uc.Limits.Src.Set("192.0.2.0/24, \t2001:db8:a0b:12f0::1/32 ,  192.168.1.1/1")
	vr = CreateValidationResults()
	uc.Validate(vr)

	if !vr.IsEmpty() {
		t.Error("limits should be valid")
	}

	uc.Limits.Src.Set("192.0.2.0/24,2001:db8:a0b:12f0::1/32,192.168.1.1/1")
	vr = CreateValidationResults()
	uc.Validate(vr)

	if !vr.IsEmpty() {
		t.Error("limits should be valid")
	}

	uc.Limits.Src = CIDRList{"foo"}
	vr = CreateValidationResults()
	uc.Validate(vr)

	if vr.IsEmpty() || len(vr.Issues) != 1 {
		t.Error("limits should be invalid")
	}

	uc.Limits.Src = CIDRList{"192.0.2.0/24", "foo"}
	vr = CreateValidationResults()
	uc.Validate(vr)

	if vr.IsEmpty() || len(vr.Issues) != 1 {
		t.Error("limits should be invalid")
	}

	uc.Limits.Src = CIDRList{"bloo", "foo"}
	vr = CreateValidationResults()
	uc.Validate(vr)

	if vr.IsEmpty() || len(vr.Issues) != 2 {
		t.Error("limits should be invalid")
	}
}

func TestUserAllowedConnectionTypes(t *testing.T) {
	akp := createAccountNKey(t)
	ukp := createUserNKey(t)

	uc := NewUserClaims(publicKey(ukp, t))
	uc.AllowedConnectionTypes.Add(ConnectionTypeStandard)
	uc.AllowedConnectionTypes.Add(ConnectionTypeWebsocket)
	uc.AllowedConnectionTypes.Add(ConnectionTypeLeafnode)
	uc.AllowedConnectionTypes.Add(ConnectionTypeLeafnodeWS)
	uc.AllowedConnectionTypes.Add(ConnectionTypeMqtt)
	uc.AllowedConnectionTypes.Add(ConnectionTypeMqttWS)
	uc.AllowedConnectionTypes.Add(ConnectionTypeInProcess)
	uJwt := encode(uc, akp, t)

	uc2, err := DecodeUserClaims(uJwt)
	if err != nil {
		t.Fatal("failed to decode uc", err)
	}
	AssertTrue(uc2.AllowedConnectionTypes.Contains(ConnectionTypeStandard), t)
	AssertTrue(uc2.AllowedConnectionTypes.Contains(ConnectionTypeWebsocket), t)
	AssertTrue(uc2.AllowedConnectionTypes.Contains(ConnectionTypeLeafnode), t)
	AssertTrue(uc2.AllowedConnectionTypes.Contains(ConnectionTypeLeafnodeWS), t)
	AssertTrue(uc2.AllowedConnectionTypes.Contains(ConnectionTypeMqtt), t)
	AssertTrue(uc2.AllowedConnectionTypes.Contains(ConnectionTypeMqttWS), t)
	AssertTrue(uc2.AllowedConnectionTypes.Contains(ConnectionTypeInProcess), t)
}

func TestUserClaimRevocation(t *testing.T) {
	akp := createAccountNKey(t)
	apk := publicKey(akp, t)
	account := NewAccountClaims(apk)

	u := publicKey(createUserNKey(t), t)
	aminAgo := time.Now().Add(-time.Minute)
	if account.Revocations.IsRevoked(u, aminAgo) {
		t.Fatal("shouldn't be revoked")
	}
	account.RevokeAt(u, aminAgo)
	if !account.Revocations.IsRevoked(u, aminAgo) {
		t.Fatal("should be revoked")
	}

	u2 := publicKey(createUserNKey(t), t)
	if account.Revocations.IsRevoked(u2, aminAgo) {
		t.Fatal("should not be revoked")
	}
	account.RevokeAt("*", aminAgo)
	if !account.Revocations.IsRevoked(u2, time.Now().Add(-time.Hour)) {
		t.Fatal("should be revoked")
	}

	vr := ValidationResults{}
	account.Validate(&vr)
	if !vr.IsEmpty() {
		t.Fatal("account validation shouldn't have failed")
	}
}

func TestUserClaims_GetTags(t *testing.T) {
	akp := createAccountNKey(t)
	ukp := createUserNKey(t)
	upk := publicKey(ukp, t)

	uc := NewUserClaims(upk)
	uc.User.Tags.Add("foo", "bar")
	tags := uc.GetTags()
	if len(tags) != 2 {
		t.Fatal("expected 2 tags")
	}
	if tags[0] != "foo" {
		t.Fatal("expected tag foo")
	}
	if tags[1] != "bar" {
		t.Fatal("expected tag bar")
	}

	token, err := uc.Encode(akp)
	if err != nil {
		t.Fatal("error encoding")
	}
	uc, err = DecodeUserClaims(token)
	if err != nil {
		t.Fatal("error decoding")
	}
	tags = uc.GetTags()
	if len(tags) != 2 {
		t.Fatal("expected 2 tags")
	}
	if tags[0] != "foo" {
		t.Fatal("expected tag foo")
	}
	if tags[1] != "bar" {
		t.Fatal("expected tag bar")
	}
}

func TestUserClaimsSignerFn(t *testing.T) {
	akp := createAccountNKey(t)
	ukp := createUserNKey(t)

	uc := NewUserClaims(publicKey(ukp, t))
	if !uc.Limits.IsUnlimited() {
		t.Fatal("unlimited after creation")
	}

	ok := false
	tok, err := uc.EncodeWithSigner(akp, func(pub string, data []byte) ([]byte, error) {
		ok = true
		return akp.Sign(data)
	})
	if err != nil {
		t.Fatal("error encoding")
	}
	if !ok {
		t.Fatal("fn didn't sign")
	}

	uc2, err := DecodeUserClaims(tok)
	if err != nil {
		t.Fatal("failed to decode uc", err)
	}

	vr := CreateValidationResults()
	uc2.Validate(vr)
	if !vr.IsEmpty() {
		t.Fatalf("claims validation should not have failed, got %+v", vr.Issues)
	}
}

func TestPQTrustChainAndKeyBinding(t *testing.T) {
	// PQ Operator (ML-DSA-87) -> PQ Account (ML-DSA-65) -> PQ User (ML-DSA-44)
	opKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA87)
	AssertNoError(err, t)
	opPub, _ := opKP.PublicKey()
	opID, _ := opKP.ID()

	opSK, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA65)
	AssertNoError(err, t)
	opSKPub, _ := opSK.PublicKey()
	opSKID, _ := opSK.ID()

	// encode does not fill in public_key: an ID-only PQ operator is refused
	ocID := NewOperatorClaims(opID)
	_, err = ocID.Encode(opKP)
	if !errors.Is(err, errPQSubjectRequiresPublicKey) || !strings.Contains(err.Error(), "ChangeIdentity") {
		t.Fatalf("expected missing public_key error naming ChangeIdentity, got %v", err)
	}
	AssertEquals("", ocID.PublicKey, t)

	// a PQ operator created from its full public key carries it
	oc := NewOperatorClaims(opPub)
	oc.SigningKeys.Add(opSKPub)
	opTok, err := oc.Encode(opKP)
	AssertNoError(err, t)
	AssertEquals(opPub, oc.PublicKey, t)

	// Self-signed PQ Operator decodes directly via DecodeOperatorClaims.
	ocDec, err := DecodeOperatorClaims(opTok)
	AssertNoError(err, t)
	AssertEquals(opID, ocDec.Subject, t)
	AssertEquals(opPub, ocDec.SubjectPublicKey(), t)
	AssertTrue(ocDec.HasSigningKey(opSKID), t)
	AssertTrue(ocDec.HasSigningKey(opSKPub), t)

	// Delegated PQ Operator JWT (signed by operator signing key, iss != sub) must NOT self-verify via Decode.
	delegatedOpTok, err := oc.Encode(opSK)
	AssertNoError(err, t)
	if _, err := DecodeOperatorClaims(delegatedOpTok); err == nil {
		t.Fatal("expected delegated PQ operator JWT to require resolver")
	}
	_, err = DecodeWithResolver(delegatedOpTok, ocDec.ResolveKey)
	AssertNoError(err, t)

	// PQ Account constructed from full public key normalizes Subject=ID, PublicKey=full.
	accKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA65)
	AssertNoError(err, t)
	accPub, _ := accKP.PublicKey()
	accID, _ := accKP.ID()

	accSK, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	accSKPub, _ := accSK.PublicKey()
	accSKID, _ := accSK.ID()

	ac := NewAccountClaims(accPub)
	AssertEquals(accID, ac.Subject, t)
	AssertEquals(accPub, ac.PublicKey, t)
	ac.SigningKeys.Add(accSKPub)

	// Self-signed PQ Account decodes directly and triggers self-signed limits warning.
	selfAccTok, err := ac.Encode(accKP)
	AssertNoError(err, t)
	selfAcc, err := DecodeAccountClaims(selfAccTok)
	AssertNoError(err, t)
	vr := CreateValidationResults()
	selfAcc.Validate(vr)
	AssertFalse(vr.IsBlocking(false), t)
	AssertTrue(len(vr.Warnings()) > 0, t)

	// Operator-signed PQ Account requires operator resolver.
	accTok, err := ac.Encode(opSK)
	AssertNoError(err, t)
	if _, err := DecodeAccountClaims(accTok); err == nil {
		t.Fatal("expected operator-signed PQ account JWT to require issuer key")
	}
	accClaim, err := DecodeWithResolver(accTok, ocDec.ResolveKey)
	AssertNoError(err, t)
	acDec := accClaim.(*AccountClaims)
	AssertTrue(ocDec.DidSign(acDec), t)
	AssertEquals(accPub, acDec.SubjectPublicKey(), t)

	// PQ User signed by PQ Account signing key (IssuerAccount normalized from full key to ID).
	uKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteUser, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	uPub, _ := uKP.PublicKey()
	uID, _ := uKP.ID()
	uc := NewUserClaims(uPub)
	uc.IssuerAccount = accPub // full key normalized to ID on Encode
	uTok, err := uc.Encode(accSK)
	AssertNoError(err, t)
	AssertEquals(accID, uc.IssuerAccount, t)
	if _, err := DecodeUserClaims(uTok); err == nil {
		t.Fatal("expected PQ user JWT to require issuer key")
	}
	ut, err := ParseUnverified(uTok)
	AssertNoError(err, t)
	AssertEquals(accSKID, ut.Issuer(), t)
	AssertEquals(accID, ut.IssuerAccount(), t)
	AssertEquals(uID, ut.Subject(), t)
	verifiedUser, err := ut.Verify(acDec.ResolveKey)
	AssertNoError(err, t)
	ucDec := verifiedUser.(*UserClaims)
	AssertTrue(acDec.DidSign(ucDec), t)
	AssertEquals(uPub, ucDec.SubjectPublicKey(), t)

	// Classical User signed by PQ Account is allowed (top-down migration).
	edUKP := createUserNKey(t)
	edUPub := publicKey(edUKP, t)
	edUC := NewUserClaims(edUPub)
	edUTok, err := edUC.Encode(accKP)
	AssertNoError(err, t)
	edVerified, err := DecodeWithResolver(edUTok, acDec.ResolveKey)
	AssertNoError(err, t)
	AssertEquals("", edVerified.(*UserClaims).PublicKey, t)
	AssertEquals(edUPub, edVerified.(*UserClaims).SubjectPublicKey(), t)

	// Monotonic rule violations must fail on Encode and Validate.
	edOpKP := createOperatorNKey(t)
	edAccKP := createAccountNKey(t)
	// Classical operator cannot have PQ signing key.
	badOp := NewOperatorClaims(publicKey(edOpKP, t))
	badOp.SigningKeys.Add(opSKPub)
	if _, err := badOp.Encode(edOpKP); err == nil {
		t.Fatal("expected classical operator with PQ signing key to fail encode")
	}
	// Classical account cannot have PQ signing key.
	badAcc := NewAccountClaims(publicKey(edAccKP, t))
	badAcc.SigningKeys.Add(accSKPub)
	if _, err := badAcc.Encode(edOpKP); err == nil {
		t.Fatal("expected classical account with PQ signing key to fail encode")
	}
	// Classical operator cannot sign PQ account.
	pqAcc2 := NewAccountClaims(accPub)
	if _, err := pqAcc2.Encode(edOpKP); err == nil {
		t.Fatal("expected classical operator signing PQ account to fail encode")
	}
	// Classical account cannot sign PQ user.
	pqUser2 := NewUserClaims(uPub)
	if _, err := pqUser2.Encode(edAccKP); err == nil {
		t.Fatal("expected classical account signing PQ user to fail encode")
	}
	// Mismatched PublicKey on PQ user fails encode and parse.
	otherUKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteUser, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	otherUPub, _ := otherUKP.PublicKey()
	badUser := NewUserClaims(uID)
	badUser.PublicKey = otherUPub
	if _, err := badUser.Encode(accKP); err == nil {
		t.Fatal("expected mismatched PublicKey to fail encode")
	}
	// Tampered unbound PublicKey in raw JWT fails ParseUnverified immediately.
	hdr := encodeToString([]byte(`{"typ":"JWT","alg":"ML-DSA-44"}`))
	badPayload := encodeToString([]byte(
		`{"iss":"` + accID + `","sub":"` + uID + `","nats":{"public_key":"` + otherUPub + `","type":"user","version":2}}`,
	))
	fakeSig, err := accKP.Sign([]byte(hdr + "." + badPayload))
	AssertNoError(err, t)
	if _, err := ParseUnverified(hdr + "." + badPayload + "." + encodeToString(fakeSig)); err == nil {
		t.Fatal("expected ParseUnverified to reject unbound public_key")
	}
	// ExternalAuthorization accepts PQ user/account IDs and X-Wing XKey, rejects curve ID.
	xwingKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteCurve, nkeys.AlgXWingMLDSA44)
	AssertNoError(err, t)
	xwingPub, _ := xwingKP.PublicKey()
	xwingID, _ := xwingKP.ID()
	acDec.Authorization.AuthUsers.Add(uID)
	acDec.Authorization.AllowedAccounts.Add(accID)
	acDec.Authorization.XKey = xwingPub
	vr = CreateValidationResults()
	acDec.Validate(vr)
	AssertFalse(vr.IsBlocking(false), t)
	acDec.Authorization.XKey = xwingID
	vr = CreateValidationResults()
	acDec.Validate(vr)
	AssertTrue(vr.IsBlocking(false), t)
}

// TestUserPermissionLimitsClone checks that Clone copies every field, that
// the copy shares nothing with the original, and that a cloned template can
// be given to a new scope for another signing key, classical or post-quantum.
func TestUserPermissionLimitsClone(t *testing.T) {
	var tpl UserPermissionLimits
	tpl.Pub.Allow.Add("jobs.>")
	tpl.Pub.Deny.Add("jobs.admin")
	tpl.Sub.Allow.Add("_INBOX.>")
	tpl.Sub.Deny.Add("secret.>")
	tpl.Resp = &ResponsePermission{MaxMsgs: 1, Expires: time.Second}
	tpl.Src.Add("10.0.0.0/8")
	tpl.Times = []TimeRange{{Start: "08:00:00", End: "17:00:00"}}
	tpl.Locale = "UTC"
	tpl.Subs = 10
	tpl.Data = 1024
	tpl.Payload = 512
	tpl.BearerToken = true
	tpl.ProxyRequired = true
	tpl.AllowedConnectionTypes.Add(ConnectionTypeStandard)

	c := tpl.Clone()
	if !reflect.DeepEqual(c, tpl) {
		t.Fatalf("clone differs:\n%+v\n%+v", c, tpl)
	}
	if empty := (UserPermissionLimits{}).Clone(); !reflect.DeepEqual(empty, UserPermissionLimits{}) {
		t.Fatalf("clone of empty limits = %+v", empty)
	}

	// changing the copy leaves the original alone
	c.Pub.Allow[0] = "changed"
	c.Pub.Deny[0] = "changed"
	c.Sub.Allow[0] = "changed"
	c.Sub.Deny[0] = "changed"
	c.Resp.MaxMsgs = 99
	c.Src[0] = "changed"
	c.Times[0].Start = "00:00:00"
	c.AllowedConnectionTypes[0] = "changed"
	if tpl.Pub.Allow[0] != "jobs.>" || tpl.Pub.Deny[0] != "jobs.admin" || tpl.Sub.Allow[0] != "_INBOX.>" ||
		tpl.Sub.Deny[0] != "secret.>" || tpl.Resp.MaxMsgs != 1 || tpl.Src[0] != "10.0.0.0/8" ||
		tpl.Times[0].Start != "08:00:00" || tpl.AllowedConnectionTypes[0] != ConnectionTypeStandard {
		t.Fatalf("changing the clone changed the original: %+v", tpl)
	}

	// a scope for x.y: clone its template and modify the copy, appending in
	// place where a shared list would write into the original
	xy := NewUserScope()
	xy.Template.Pub.Allow = make(StringList, 0, 4)
	xy.Template.Pub.Allow.Add("x.y")
	mod := xy.Template.Clone()
	mod.Pub.Allow.Add("x.z")
	mod.Pub.Allow[0] = "x.w"
	mod.Sub.Allow.Add("x.>")
	if !reflect.DeepEqual(xy.Template.Pub.Allow, StringList{"x.y"}) || len(xy.Template.Sub.Allow) != 0 {
		t.Fatalf("modifying the clone changed the original: pub %v sub %v", xy.Template.Pub.Allow, xy.Template.Sub.Allow)
	}
	if !reflect.DeepEqual(mod.Pub.Allow, StringList{"x.w", "x.z"}) {
		t.Fatalf("clone pub allow = %v", mod.Pub.Allow)
	}

	// the same template for scopes on different signers, classical or
	// post-quantum
	opKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	opPub, _ := opKP.PublicKey()
	accKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	accPub, _ := accKP.PublicKey()
	ac := NewAccountClaims(accPub)
	var keys []string
	for _, alg := range []nkeys.Alg{nkeys.AlgEd25519, nkeys.AlgMLDSA44, nkeys.AlgEd25519} {
		kp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, alg)
		AssertNoError(err, t)
		pub, _ := kp.PublicKey()
		s := NewUserScope()
		s.Key = pub
		s.Role = "workers"
		s.Template = tpl.Clone()
		ac.SigningKeys.AddScopedSigner(s)
		keys = append(keys, pub)
	}
	tok, err := ac.Encode(opKP)
	AssertNoError(err, t)
	dec, err := DecodeWithKey(tok, opPub)
	AssertNoError(err, t)
	for _, k := range keys {
		s, ok := dec.(*AccountClaims).SigningKeys.GetScope(k)
		if !ok {
			t.Fatalf("no scope for %s", k)
		}
		if us := s.(*UserScope); us.Role != "workers" || !reflect.DeepEqual(us.Template, tpl) {
			t.Fatalf("scope for %s differs after encode and decode: %+v", k, us)
		}
	}
}
