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
	"encoding/base64"
	"fmt"
	"testing"
	"time"

	"github.com/nats-io/nkeys"
)

func TestAccountIdentityVsPrincipalAndStrictSigning(t *testing.T) {
	opPQ, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	opPQPub, _ := opPQ.PublicKey()

	accOld, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgEd25519)
	AssertNoError(err, t)
	accOldPub, _ := accOld.PublicKey()

	accP1, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	accP1ID, _ := accP1.ID()
	accP1Pub, _ := accP1.PublicKey()

	accP2, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA87)
	AssertNoError(err, t)
	accP2ID, _ := accP2.ID()
	accP2Pub, _ := accP2.PublicKey()

	accSK, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	accSKID, _ := accSK.ID()
	accSKPub, _ := accSK.PublicKey()

	uPQ, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteUser, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	uPQPub, _ := uPQ.PublicKey()

	uEd, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteUser, nkeys.AlgEd25519)
	AssertNoError(err, t)
	uEdPub, _ := uEd.PublicKey()

	// 1. Migrated account: sub = A_old (immutable), PublicKey = P1, A_old temporarily in SigningKeys, plus PQ SK.
	ac := NewAccountClaims(accOldPub)
	ac.Name = "MIGRATED"
	AssertNoError(ac.SetPrincipal(accP1Pub), t)
	ac.SigningKeys.Add(accOldPub, accSKPub)
	acTok, err := ac.Encode(opPQ)
	AssertNoError(err, t)

	decClaims, err := DecodeWithKey(acTok, opPQPub)
	AssertNoError(err, t)
	decAC := decClaims.(*AccountClaims)
	AssertEquals(accOldPub, decAC.AccountID(), t)
	AssertEquals(accP1ID, decAC.PrincipalID(), t)
	AssertEquals(accP1Pub, decAC.PrincipalPublicKey(), t)
	AssertFalse(decAC.IsSelfSigned(), t)

	vr := CreateValidationResults()
	decAC.Validate(vr)
	AssertFalse(vr.IsBlocking(false), t)

	// ResolveKey resolves P1, A_old (in SigningKeys), and SK.
	pub, ok := decAC.ResolveKey(accP1ID)
	AssertTrue(ok, t)
	AssertEquals(accP1Pub, pub, t)
	pub, ok = decAC.ResolveKey(accOldPub)
	AssertTrue(ok, t)
	AssertEquals(accOldPub, pub, t)
	pub, ok = decAC.ResolveKey(accSKID)
	AssertTrue(ok, t)
	AssertEquals(accSKPub, pub, t)

	// Legacy Ed25519 user (iss = A_old, issuer_account = "") is accepted while A_old is in SigningKeys.
	uLegacy := NewUserClaims(uEdPub)
	uLegacyTok, err := uLegacy.Encode(accOld)
	AssertNoError(err, t)
	uLegacyDec, err := DecodeUserClaims(uLegacyTok)
	AssertNoError(err, t)
	AssertTrue(decAC.DidSign(uLegacyDec), t)
	AssertTrue(decAC.DidSignWithStrict(uLegacyDec, true), t) // A_old is explicitly in SigningKeys

	// User signed by P1 WITH issuer_account = A_old succeeds when non-strict, fails when strict.
	uP1 := NewUserClaims(uPQPub)
	uP1.IssuerAccount = accOldPub
	uP1Tok, err := uP1.Encode(accP1)
	AssertNoError(err, t)
	uP1Claims, err := DecodeWithResolver(uP1Tok, decAC.ResolveKey)
	AssertNoError(err, t)
	AssertTrue(decAC.DidSign(uP1Claims), t)
	AssertFalse(decAC.DidSignWithStrict(uP1Claims, true), t)

	// User signed by P1 WITHOUT issuer_account must fail DidSign.
	uP1NoHint := NewUserClaims(uPQPub)
	uP1NoHintTok, err := uP1NoHint.Encode(accP1)
	AssertNoError(err, t)
	uP1NoHintClaims, err := DecodeWithResolver(uP1NoHintTok, decAC.ResolveKey)
	AssertNoError(err, t)
	AssertFalse(decAC.DidSign(uP1NoHintClaims), t)

	// User signed by PQ SK with issuer_account = A_old succeeds under both strict and non-strict.
	uSK := NewUserClaims(uPQPub)
	uSK.IssuerAccount = accOldPub
	uSKTok, err := uSK.Encode(accSK)
	AssertNoError(err, t)
	uSKClaims, err := DecodeWithResolver(uSKTok, decAC.ResolveKey)
	AssertNoError(err, t)
	AssertTrue(decAC.DidSign(uSKClaims), t)
	AssertTrue(decAC.DidSignWithStrict(uSKClaims, true), t)

	// 2. Remove A_old from SigningKeys & enable Account.StrictSigningKeyUsage.
	decAC.SigningKeys.Remove(accOldPub)
	decAC.StrictSigningKeyUsage = true
	acFinalTok, err := decAC.Encode(opPQ)
	AssertNoError(err, t)
	finalClaims, err := DecodeWithKey(acFinalTok, opPQPub)
	AssertNoError(err, t)
	finalAC := finalClaims.(*AccountClaims)

	// A_old is now completely dead in ResolveKey AND DidSign (even for legacy users & activations!).
	_, ok = finalAC.ResolveKey(accOldPub)
	AssertFalse(ok, t)
	AssertFalse(finalAC.DidSign(uLegacyDec), t)

	actLegacy := NewActivationClaims(accP2ID)
	actLegacy.ImportSubject = "foo.>"
	actLegacy.ImportType = Stream
	actLegacyTok, err := actLegacy.Encode(accOld)
	AssertNoError(err, t)
	actLegacyDec, err := DecodeActivationClaims(actLegacyTok)
	AssertNoError(err, t)
	AssertFalse(finalAC.DidSign(actLegacyDec), t)

	// Account.StrictSigningKeyUsage blocks P1 directly, while SK still works!
	AssertFalse(finalAC.DidSign(uP1Claims), t)
	AssertTrue(finalAC.DidSign(uSKClaims), t)

	// 3. PQ-born account rotated P1 -> P2 keeps sub = ID(P1), PrincipalID = ID(P2).
	pqBorn := NewAccountClaims(accP1Pub)
	AssertNoError(pqBorn.SetPrincipal(accP2Pub), t)
	pqBornTok, err := pqBorn.Encode(opPQ)
	AssertNoError(err, t)
	pqBornDecClaims, err := DecodeWithKey(pqBornTok, opPQPub)
	AssertNoError(err, t)
	pqBornDec := pqBornDecClaims.(*AccountClaims)
	AssertEquals(accP1ID, pqBornDec.AccountID(), t)
	AssertEquals(accP2ID, pqBornDec.PrincipalID(), t)
	AssertEquals(accP2Pub, pqBornDec.PrincipalPublicKey(), t)
	_, ok = pqBornDec.ResolveKey(accP1ID)
	AssertFalse(ok, t) // P1 no longer principal!
	pub, ok = pqBornDec.ResolveKey(accP2ID)
	AssertTrue(ok, t)
	AssertEquals(accP2Pub, pub, t)

	// 4. X-Wing XKey rejected when all AuthUsers are classical Ed25519; allowed with PQ AuthUser.
	xwingKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteCurve, nkeys.AlgXWingMLDSA44)
	AssertNoError(err, t)
	xwingPub, _ := xwingKP.PublicKey()
	acCallout := NewAccountClaims(accOldPub)
	AssertNoError(acCallout.SetPrincipal(accP1Pub), t)
	acCallout.Authorization.AuthUsers.Add(uEdPub)
	acCallout.Authorization.XKey = xwingPub
	vr = CreateValidationResults()
	acCallout.Validate(vr)
	AssertTrue(vr.IsBlocking(false), t)

	uPQID, _ := uPQ.ID()
	acCallout.Authorization.AuthUsers.Add(uPQID)
	vr = CreateValidationResults()
	acCallout.Validate(vr)
	AssertFalse(vr.IsBlocking(false), t)
}

func TestIdentityAndPrincipalSetters(t *testing.T) {
	// AccountClaims.SetPrincipal
	accEd, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgEd25519)
	AssertNoError(err, t)
	accEdPub, _ := accEd.PublicKey()
	accEd2, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgEd25519)
	AssertNoError(err, t)
	accEd2Pub, _ := accEd2.PublicKey()
	accPQ, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	accPQPub, _ := accPQ.PublicKey()
	accPQID, _ := accPQ.ID()

	var nilAC *AccountClaims
	AssertError(nilAC.SetPrincipal(accPQPub), t)

	ac := NewAccountClaims(accEdPub)
	AssertError(ac.SetPrincipal("not-a-key"), t)
	AssertError(ac.SetPrincipal(accPQID), t)   // ID, not full public key
	AssertError(ac.SetPrincipal(accEd2Pub), t) // different classical key
	AssertNoError(ac.SetPrincipal(accEdPub), t)
	AssertEquals("", ac.PublicKey, t)
	AssertNoError(ac.SetPrincipal(accPQPub), t)
	AssertEquals(accEdPub, ac.Subject, t)
	AssertEquals(accPQPub, ac.PublicKey, t)
	AssertEquals(accPQID, ac.PrincipalID(), t)

	// OperatorClaims.ChangeIdentity
	opEd, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgEd25519)
	AssertNoError(err, t)
	opEdPub, _ := opEd.PublicKey()
	opPQ, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA65)
	AssertNoError(err, t)
	opPQPub, _ := opPQ.PublicKey()
	opPQID, _ := opPQ.ID()

	var nilOC *OperatorClaims
	_, err = nilOC.ChangeIdentity(opPQPub)
	AssertError(err, t)

	oc := NewOperatorClaims(opEdPub)
	oc.Name = "OP"
	oc.SystemAccount = accEdPub
	oc.StrictSigningKeyUsage = true
	oc.SigningKeys.Add(opEdPub)
	oc.OperatorServiceURLs.Add("nats://127.0.0.1:4222")
	oc.Tags.Add("prod")

	_, err = oc.ChangeIdentity("bad")
	AssertError(err, t)
	_, err = oc.ChangeIdentity(opPQID) // ID, not full public key
	AssertError(err, t)

	nextOC, err := oc.ChangeIdentity(opPQPub)
	AssertNoError(err, t)
	AssertEquals(opPQID, nextOC.Subject, t)
	AssertEquals(opPQID, nextOC.Issuer, t)
	AssertEquals(opPQPub, nextOC.PublicKey, t)
	AssertEquals("OP", nextOC.Name, t)
	AssertEquals(accEdPub, nextOC.SystemAccount, t)
	AssertTrue(nextOC.StrictSigningKeyUsage, t)
	AssertEquals(1, len(nextOC.SigningKeys), t)
	AssertEquals(1, len(nextOC.OperatorServiceURLs), t)
	AssertEquals(1, len(nextOC.Tags), t)
	// Mutating returned slices does not alias the original.
	nextOC.Tags.Add("extra")
	AssertEquals(1, len(oc.Tags), t)
	_, err = nextOC.Encode(opPQ)
	AssertNoError(err, t)

	// UserClaims.ChangeIdentity
	uEd, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteUser, nkeys.AlgEd25519)
	AssertNoError(err, t)
	uEdPub, _ := uEd.PublicKey()
	uPQ, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteUser, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	uPQPub, _ := uPQ.PublicKey()
	uPQID, _ := uPQ.ID()

	var nilUC *UserClaims
	_, err = nilUC.ChangeIdentity(uPQPub)
	AssertError(err, t)

	uc := NewUserClaims(uEdPub)
	uc.Name = "alice"
	uc.IssuerAccount = accEdPub
	uc.Pub.Allow.Add("orders.>")
	uc.Sub.Deny.Add("$SYS.>")
	uc.Tags.Add("tier:gold")
	uc.Resp = &ResponsePermission{MaxMsgs: 5, Expires: time.Minute}

	_, err = uc.ChangeIdentity("bad")
	AssertError(err, t)
	_, err = uc.ChangeIdentity(uPQID) // ID, not full public key
	AssertError(err, t)

	nextUC, err := uc.ChangeIdentity(uPQPub)
	AssertNoError(err, t)
	AssertEquals(uPQID, nextUC.Subject, t)
	AssertEquals(uPQPub, nextUC.PublicKey, t)
	AssertEquals("alice", nextUC.Name, t)
	AssertEquals(accEdPub, nextUC.IssuerAccount, t)
	AssertEquals(1, len(nextUC.Pub.Allow), t)
	AssertEquals(1, len(nextUC.Sub.Deny), t)
	AssertEquals(5, nextUC.Resp.MaxMsgs, t)
	// Mutating returned slices/pointers does not alias the original.
	nextUC.Pub.Allow.Add("extra.>")
	nextUC.Resp.MaxMsgs = 10
	AssertEquals(1, len(uc.Pub.Allow), t)
	AssertEquals(5, uc.Resp.MaxMsgs, t)
	_, err = nextUC.Encode(accPQ)
	AssertNoError(err, t)
}

func TestReviewerAuditRegressions(t *testing.T) {
	now := time.Now().UTC()

	opEd, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgEd25519)
	opEdPub := publicKey(opEd, t)
	opPQ, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA44)
	opPQPub := publicKey(opPQ, t)

	accOld, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgEd25519)
	accOldPub := publicKey(accOld, t)
	accOther, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgEd25519)
	accOtherPub := publicKey(accOther, t)
	accP1, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	accP1Pub := publicKey(accP1, t)
	accSK, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	accSKPub := publicKey(accSK, t)

	// 1. Global Encode resets stale/future IssuedAt back to time.Now().
	futureIat := now.Add(24 * time.Hour).Unix()
	acNormal := NewAccountClaims(accOldPub)
	acNormal.IssuedAt = futureIat
	acNormalTok, err := acNormal.Encode(opEd)
	AssertNoError(err, t)
	acNormalDec, err := DecodeAccountClaims(acNormalTok)
	AssertNoError(err, t)
	AssertTrue(acNormalDec.IssuedAt < futureIat, t)

	ucNormal := NewUserClaims(publicKey(createTestUser(t), t))
	ucNormal.IssuedAt = futureIat
	ucNormalTok, err := ucNormal.Encode(accOld)
	AssertNoError(err, t)
	ucNormalDec, err := DecodeUserClaims(ucNormalTok)
	AssertNoError(err, t)
	AssertTrue(ucNormalDec.IssuedAt < futureIat, t)

	// 2. Strict IsSelfSigned() vs IsSignedByPrincipal().
	selfEdTok, err := NewAccountClaims(accOldPub).Encode(accOld)
	AssertNoError(err, t)
	selfEdDec, err := DecodeAccountClaims(selfEdTok)
	AssertNoError(err, t)
	AssertTrue(selfEdDec.IsSelfSigned(), t)
	AssertTrue(selfEdDec.IsSignedByPrincipal(), t)

	selfPQTok, err := NewAccountClaims(accP1Pub).Encode(accP1)
	AssertNoError(err, t)
	selfPQDec, err := DecodeAccountClaims(selfPQTok)
	AssertNoError(err, t)
	AssertTrue(selfPQDec.IsSelfSigned(), t)
	AssertTrue(selfPQDec.IsSignedByPrincipal(), t)

	csrMig := NewAccountClaims(accOldPub)
	AssertNoError(csrMig.SetPrincipal(accP1Pub), t)
	csrMigTok, err := csrMig.Encode(accP1)
	AssertNoError(err, t)
	csrMigDec, err := DecodeAccountClaims(csrMigTok)
	AssertNoError(err, t)
	AssertFalse(csrMigDec.IsSelfSigned(), t)
	AssertTrue(csrMigDec.IsSignedByPrincipal(), t)

	// 3. DidSignWithStrict for non-child AccountClaims:
	//    Only the account's PrincipalID() with matching Subject passes (even when strict == true);
	//    subordinate SigningKeys and mismatched Subjects are rejected.
	migratedAC := NewAccountClaims(accOldPub)
	AssertNoError(migratedAC.SetPrincipal(accP1Pub), t)
	migratedAC.SigningKeys.Add(accSKPub)
	migratedAC.StrictSigningKeyUsage = true
	migratedTok, err := migratedAC.Encode(opPQ)
	AssertNoError(err, t)
	migratedDecClaims, err := DecodeWithKey(migratedTok, opPQPub)
	AssertNoError(err, t)
	migratedDec := migratedDecClaims.(*AccountClaims)

	AssertTrue(migratedDec.DidSignWithStrict(csrMigDec, true), t)
	csrOther := NewAccountClaims(accOtherPub)
	AssertNoError(csrOther.SetPrincipal(accP1Pub), t)
	csrOtherTok, err := csrOther.Encode(accP1)
	AssertNoError(err, t)
	csrOtherDec, err := DecodeAccountClaims(csrOtherTok)
	AssertNoError(err, t)
	AssertFalse(migratedDec.DidSignWithStrict(csrOtherDec, false), t)

	csrBySK := NewAccountClaims(accOldPub)
	AssertNoError(csrBySK.SetPrincipal(accSKPub), t)
	csrBySKTok, err := csrBySK.Encode(accSK)
	AssertNoError(err, t)
	csrBySKDec, err := DecodeAccountClaims(csrBySKTok)
	AssertNoError(err, t)
	AssertFalse(migratedDec.DidSignWithStrict(csrBySKDec, false), t)

	// 4. Classical v2.8.3 backward-compatibility quirks (warnings on classical, blocking on PQ).
	acRedundantPub := NewAccountClaims(accOldPub)
	acRedundantPub.PublicKey = accOldPub
	acRedundantPub.SigningKeys.Add(accOldPub)
	AssertFalse(acRedundantPub.hasPQPrincipal(), t)
	vr := CreateValidationResults()
	acRedundantPub.Validate(vr)
	AssertFalse(vr.IsBlocking(false), t)
	AssertTrue(len(vr.Warnings()) > 0, t)

	acPQSelfSK := NewAccountClaims(accOldPub)
	AssertNoError(acPQSelfSK.SetPrincipal(accP1Pub), t)
	acPQSelfSK.SigningKeys.Add(accP1Pub)
	AssertTrue(acPQSelfSK.hasPQPrincipal(), t)
	vrPQ := CreateValidationResults()
	acPQSelfSK.Validate(vrPQ)
	AssertTrue(vrPQ.IsBlocking(false), t)

	signRawEd := func(payloadJSON string, signer nkeys.KeyPair) string {
		hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"typ":"JWT","alg":"ed25519-nkey"}`))
		pay := base64.RawURLEncoding.EncodeToString([]byte(payloadJSON))
		input := hdr + "." + pay
		sig, e := signer.Sign([]byte(input))
		AssertNoError(e, t)
		return input + "." + base64.RawURLEncoding.EncodeToString(sig)
	}

	legacyClassicalTok := signRawEd(fmt.Sprintf(
		`{"jti":"LEG1","iat":%d,"iss":%q,"sub":%q,"nats":{"limits":{"exports":-1},"signing_keys":[%q,%q],"revocations":{"not-a-user-key":%d},"exports":[{"name":"e","subject":"foo.>","type":"stream","revocations":{"not-an-acc-key":%d}}],"type":"account","version":2}}`,
		now.Unix(), opEdPub, accOldPub, accOldPub, accOldPub, now.Unix(), now.Unix()), opEd)
	legacyDec, err := DecodeAccountClaims(legacyClassicalTok)
	AssertNoError(err, t)
	vrLeg := CreateValidationResults()
	legacyDec.Validate(vrLeg)
	AssertFalse(vrLeg.IsBlocking(false), t)
	AssertTrue(len(vrLeg.Warnings()) >= 3, t)

	pqBadRev := NewAccountClaims(accP1Pub)
	pqBadRev.Revocations = RevocationList{"not-a-user-key": now.Unix()}
	pqBadRev.Exports.Add(&Export{Name: "e", Subject: "foo.>", Type: Stream, Revocations: RevocationList{"not-an-acc-key": now.Unix()}})
	vrPQRev := CreateValidationResults()
	pqBadRev.Validate(vrPQRev)
	AssertTrue(vrPQRev.IsBlocking(false), t)
}

func createTestUser(t *testing.T) nkeys.KeyPair {
	t.Helper()
	kp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteUser, nkeys.AlgEd25519)
	AssertNoError(err, t)
	return kp
}

// TestNewAccountClaimsSetsPrincipal checks that the account constructor sets
// the principal through SetPrincipal: an account key is kept, any other key
// is not copied into public_key.
func TestNewAccountClaimsSetsPrincipal(t *testing.T) {
	akp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	apub, _ := akp.PublicKey()
	aid, _ := akp.ID()
	ac := NewAccountClaims(apub)
	AssertEquals(aid, ac.Subject, t)
	AssertEquals(apub, ac.PublicKey, t)

	ukp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteUser, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	upub, _ := ukp.PublicKey()
	uid, _ := ukp.ID()
	bad := NewAccountClaims(upub)
	AssertEquals(uid, bad.Subject, t)
	AssertEquals("", bad.PublicKey, t)
	okp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	if _, err := bad.Encode(okp); err == nil {
		t.Fatal("expected an account built from a user key to fail encode")
	}
	requireIdentity(t, "PQ constructor", roundTripAccount(t, "PQ constructor", ac, okp), aid, apub)

	ckp, _ := nkeys.CreateAccount()
	cpub, _ := ckp.PublicKey()
	cac := NewAccountClaims(cpub)
	AssertEquals(cpub, cac.Subject, t)
	AssertEquals("", cac.PublicKey, t)
	requireIdentity(t, "classical constructor", roundTripAccount(t, "classical constructor", cac, okp), cpub, "")

	// a classical key of another type is not an account
	cukp, _ := nkeys.CreateUser()
	cupub, _ := cukp.PublicKey()
	cbad := NewAccountClaims(cupub)
	AssertEquals("", cbad.PublicKey, t)
	if _, err := cbad.Encode(okp); err == nil {
		t.Fatal("expected an account built from a classical user key to fail encode")
	}
}

// requireIdentity checks the identity a decoded claim carries: its subject,
// and its public_key, which is empty when the subject is a classical key. For
// an account it also checks the principal those resolve to.
func requireIdentity(t *testing.T, what string, c Claims, wantSubject, wantPublicKey string) {
	t.Helper()
	var sub, pub string
	switch cl := c.(type) {
	case *AccountClaims:
		sub, pub = cl.Subject, cl.PublicKey
		wantID, wantKey := wantSubject, wantSubject
		if wantPublicKey != "" {
			id, err := nkeys.IDFromPublicKey(wantPublicKey)
			if err != nil {
				t.Fatalf("%s: %v", what, err)
			}
			wantID, wantKey = id, wantPublicKey
		}
		if got := cl.PrincipalID(); got != wantID {
			t.Fatalf("%s: principal ID = %q, want %q", what, got, wantID)
		}
		if got := cl.PrincipalPublicKey(); got != wantKey {
			t.Fatalf("%s: principal public key = %q, want %q", what, got, wantKey)
		}
	case *OperatorClaims:
		sub, pub = cl.Subject, cl.PublicKey
	case *UserClaims:
		sub, pub = cl.Subject, cl.PublicKey
	default:
		t.Fatalf("%s: unexpected claim type %T", what, c)
	}
	if sub != wantSubject {
		t.Fatalf("%s: subject = %q, want %q", what, sub, wantSubject)
	}
	if pub != wantPublicKey {
		t.Fatalf("%s: public_key = %q, want %q", what, pub, wantPublicKey)
	}
}

// roundTripAccount encodes ac with the operator key and decodes it with the
// operator public key.
func roundTripAccount(t *testing.T, what string, ac *AccountClaims, op nkeys.KeyPair) *AccountClaims {
	t.Helper()
	tok, err := ac.Encode(op)
	if err != nil {
		t.Fatalf("%s: encode: %v", what, err)
	}
	opPub, err := op.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	dec, err := DecodeWithKey(tok, opPub)
	if err != nil {
		t.Fatalf("%s: decode: %v", what, err)
	}
	return dec.(*AccountClaims)
}

// TestSetPrincipalClassicalKeys checks SetPrincipal with Ed25519 keys: a
// classical account may only use its own key, refused calls leave the claim
// unchanged, and a PQ account cannot take a classical key. Every step is
// encoded and decoded, and the decoded identity is checked.
func TestSetPrincipalClassicalKeys(t *testing.T) {
	okp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	ckp, _ := nkeys.CreateAccount()
	cpub, _ := ckp.PublicKey()
	otherKP, _ := nkeys.CreateAccount()
	otherPub, _ := otherKP.PublicKey()
	pqKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	pqPub, _ := pqKP.PublicKey()
	pqID, _ := pqKP.ID()

	// a classical account set to its own key carries no public_key
	ac := NewAccountClaims(cpub)
	AssertNoError(ac.SetPrincipal(cpub), t)
	ac = roundTripAccount(t, "classical, own key", ac, okp)
	requireIdentity(t, "classical, own key", ac, cpub, "")

	// another classical key is refused and nothing changes
	if err := ac.SetPrincipal(otherPub); err == nil {
		t.Fatal("expected another classical key to be refused")
	}
	ac = roundTripAccount(t, "classical, other key refused", ac, okp)
	requireIdentity(t, "classical, other key refused", ac, cpub, "")

	// to PQ: the subject stays, public_key is the PQ key
	AssertNoError(ac.SetPrincipal(pqPub), t)
	ac = roundTripAccount(t, "to PQ", ac, okp)
	requireIdentity(t, "to PQ", ac, cpub, pqPub)

	// another classical key is refused and the PQ principal is kept
	if err := ac.SetPrincipal(otherPub); err == nil {
		t.Fatal("expected another classical key to be refused")
	}
	ac = roundTripAccount(t, "PQ, other classical key refused", ac, okp)
	requireIdentity(t, "PQ, other classical key refused", ac, cpub, pqPub)

	// back to the account's own classical key
	AssertNoError(ac.SetPrincipal(cpub), t)
	ac = roundTripAccount(t, "back to classical", ac, okp)
	requireIdentity(t, "back to classical", ac, cpub, "")

	// an account created PQ cannot take a classical key
	pqAC := roundTripAccount(t, "created PQ", NewAccountClaims(pqPub), okp)
	requireIdentity(t, "created PQ", pqAC, pqID, pqPub)
	if err := pqAC.SetPrincipal(cpub); err == nil {
		t.Fatal("expected a classical key to be refused on a PQ account")
	}
	pqAC = roundTripAccount(t, "created PQ, classical key refused", pqAC, okp)
	requireIdentity(t, "created PQ, classical key refused", pqAC, pqID, pqPub)
}
