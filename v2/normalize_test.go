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
	"testing"

	"github.com/nats-io/nkeys"
)

func pqIDAndPub(t *testing.T, prefix nkeys.PrefixByte) (string, string) {
	t.Helper()
	kp, pub := pqPair(t, prefix)
	id, err := kp.ID()
	if err != nil {
		t.Fatal(err)
	}
	return id, pub
}

func TestAccountNormalize(t *testing.T) {
	accID, accPub := pqIDAndPub(t, nkeys.PrefixByteAccount)
	usrID, usrPub := pqIDAndPub(t, nkeys.PrefixByteUser)
	impID, impPub := pqIDAndPub(t, nkeys.PrefixByteAccount)
	_, edUsr := edPair(t, nkeys.PrefixByteUser)

	ac := NewAccountClaims(accID)
	ac.Subject = accPub // full key as subject
	ac.PublicKey = ""
	ac.Imports = append(ac.Imports, nil, &Import{Account: impPub, Subject: "a.>", Type: Stream})
	ac.Authorization.AuthUsers = StringList{usrPub, edUsr, "not-a-key"}
	ac.Authorization.AllowedAccounts = StringList{impPub, AnyAccount}

	ac.Normalize()

	AssertEquals(ac.Subject, accID, t)
	AssertEquals(ac.PublicKey, accPub, t)
	AssertEquals(ac.Imports[1].Account, impID, t)
	AssertEquals(ac.Authorization.AuthUsers[0], usrID, t)
	AssertEquals(ac.Authorization.AuthUsers[1], edUsr, t)       // classical: ID is the key
	AssertEquals(ac.Authorization.AuthUsers[2], "not-a-key", t) // left for Validate
	AssertEquals(ac.Authorization.AllowedAccounts[0], impID, t)
	AssertEquals(ac.Authorization.AllowedAccounts[1], AnyAccount, t)

	// idempotent
	before := *ac
	ac.Normalize()
	AssertEquals(ac.Subject, before.Subject, t)
	AssertEquals(ac.PublicKey, before.PublicKey, t)
	AssertEquals(ac.Authorization.AuthUsers[0], usrID, t)
}

func TestAccountNormalizeClearsClassicalPublicKey(t *testing.T) {
	_, edAcc := edPair(t, nkeys.PrefixByteAccount)
	ac := NewAccountClaims(edAcc)
	ac.PublicKey = edAcc
	ac.Normalize()
	AssertEquals(ac.PublicKey, "", t)
}

func TestNormalizeWrongPrefixLeftForValidate(t *testing.T) {
	_, accPub := pqIDAndPub(t, nkeys.PrefixByteAccount)
	_, edAcc := edPair(t, nkeys.PrefixByteAccount)
	ac := NewAccountClaims(edAcc)
	// an account key where a user key is expected is not rewritten
	ac.Authorization.AuthUsers = StringList{accPub}
	ac.Normalize()
	AssertEquals(ac.Authorization.AuthUsers[0], accPub, t)
	vr := CreateValidationResults()
	ac.Validate(vr)
	AssertTrue(vr.IsBlocking(false), t)
}

func TestOperatorUserActivationResponseNormalize(t *testing.T) {
	sysID, sysPub := pqIDAndPub(t, nkeys.PrefixByteAccount)
	opID, opPub := pqIDAndPub(t, nkeys.PrefixByteOperator)
	usrID, usrPub := pqIDAndPub(t, nkeys.PrefixByteUser)
	accID, accPub := pqIDAndPub(t, nkeys.PrefixByteAccount)
	srvID, srvPub := pqIDAndPub(t, nkeys.PrefixByteServer)

	oc := NewOperatorClaims(opID)
	oc.Subject = opPub
	oc.SystemAccount = sysPub
	oc.Normalize()
	AssertEquals(oc.Subject, opID, t)
	AssertEquals(oc.PublicKey, opPub, t)
	AssertEquals(oc.SystemAccount, sysID, t)

	uc := NewUserClaims(usrID)
	uc.Subject = usrPub
	uc.IssuerAccount = accPub
	uc.Normalize()
	AssertEquals(uc.Subject, usrID, t)
	AssertEquals(uc.PublicKey, usrPub, t)
	AssertEquals(uc.IssuerAccount, accID, t)

	act := NewActivationClaims(accID)
	act.Subject = accPub
	act.IssuerAccount = sysPub
	act.Normalize()
	AssertEquals(act.Subject, accID, t)
	AssertEquals(act.IssuerAccount, sysID, t)

	ar := NewAuthorizationResponseClaims(usrID)
	ar.Subject = usrPub
	ar.Audience = srvPub
	ar.IssuerAccount = accPub
	ar.Normalize()
	AssertEquals(ar.Subject, usrID, t)
	AssertEquals(ar.Audience, srvID, t)
	AssertEquals(ar.IssuerAccount, accID, t)
}

func TestExternalAuthorizationHelpersAcceptEitherForm(t *testing.T) {
	usrID, usrPub := pqIDAndPub(t, nkeys.PrefixByteUser)
	accID, accPub := pqIDAndPub(t, nkeys.PrefixByteAccount)

	var ea ExternalAuthorization
	ea.AddAuthUsers(usrPub)
	ea.AddAuthUsers(usrID) // same user, not added twice
	AssertEquals(len(ea.AuthUsers), 1, t)
	AssertEquals(ea.AuthUsers[0], usrID, t)
	AssertTrue(ea.HasAuthUser(usrPub), t)
	AssertTrue(ea.HasAuthUser(usrID), t)

	ea.AddAllowedAccounts(accPub, AnyAccount)
	AssertEquals(ea.AllowedAccounts[0], accID, t)
	AssertTrue(ea.HasAllowedAccount(accPub), t)
	AssertTrue(ea.HasAllowedAccount(AnyAccount), t)

	ea.RemoveAuthUsers(usrPub)
	AssertEquals(len(ea.AuthUsers), 0, t)
	ea.RemoveAllowedAccounts(accID, AnyAccount)
	AssertEquals(len(ea.AllowedAccounts), 0, t)
}

func TestRemoveByFullKeyAfterEncode(t *testing.T) {
	// the case tools hit: add a full key, encode (stored as ID), remove by full key
	opKP, _ := edPair(t, nkeys.PrefixByteOperator)
	_, accPub := edPair(t, nkeys.PrefixByteAccount)
	usrID, usrPub := pqIDAndPub(t, nkeys.PrefixByteUser)

	ac := NewAccountClaims(accPub)
	ac.Authorization.AuthUsers.Add(usrPub) // raw add, not normalized
	tok, err := ac.Encode(opKP)
	AssertNoError(err, t)
	dec, err := DecodeAccountClaims(tok)
	AssertNoError(err, t)
	AssertEquals(dec.Authorization.AuthUsers[0], usrID, t)

	dec.Authorization.RemoveAuthUsers(usrPub)
	AssertEquals(len(dec.Authorization.AuthUsers), 0, t)
}

func TestEnableExternalAuthorizationNormalizes(t *testing.T) {
	usrID, usrPub := pqIDAndPub(t, nkeys.PrefixByteUser)
	_, edAcc := edPair(t, nkeys.PrefixByteAccount)
	ac := NewAccountClaims(edAcc)
	ac.EnableExternalAuthorization(usrPub)
	AssertEquals(ac.Authorization.AuthUsers[0], usrID, t)
}
