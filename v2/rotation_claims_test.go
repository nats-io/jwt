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
	"strings"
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
	ac.PublicKey = accP1Pub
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

	// User signed by P1 WITHOUT issuer_account MUST fail DidSign (Guardrail 1).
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
	pqBorn.PublicKey = accP2Pub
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
	acCallout.PublicKey = accP1Pub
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

func TestApplyAccountRotationFullLifecycleAndGuardrails(t *testing.T) {
	opEd, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgEd25519)
	AssertNoError(err, t)
	opPQ, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	opPQID, _ := opPQ.ID()
	opPQPub, _ := opPQ.PublicKey()
	opClaims := NewOperatorClaims(opPQPub)
	opClaims.SigningKeys.Add(publicKey(opEd, t))

	accOld, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgEd25519)
	AssertNoError(err, t)
	accOldPub, _ := accOld.PublicKey()

	accP1, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	accP1ID, _ := accP1.ID()
	accP1Pub, _ := accP1.PublicKey()

	accP2, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA87)
	AssertNoError(err, t)
	accP2Pub, _ := accP2.PublicKey()

	accSK, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	accSKPub, _ := accSK.PublicKey()

	// Original classical account signed by classical operator with operator-enforced limits & tags.
	orig := NewAccountClaims(accOldPub)
	orig.Name = "TENANT"
	orig.Limits.Conn = 100
	orig.Limits.DiskStorage = 1024 * 1024
	orig.Tags.Add("tier:starter")
	orig.SigningKeys.Add(accSKPub) // Note: only valid under PQ op, so sign orig with opPQ after adding PQ SK; keep orig pure classical first.
	orig.SigningKeys = make(SigningKeys)
	origTok, err := orig.Encode(opEd)
	AssertNoError(err, t)

	now := time.Now().UTC()

	// Tenant crafts CSR attempting to SMUGGLE unlimited JetStream & drop operator tags!
	csr1 := NewAccountClaims(accOldPub)
	csr1.Name = "SMUGGLED"
	csr1.PublicKey = accP1Pub
	csr1.Limits.Conn = NoLimit
	csr1.Limits.DiskStorage = NoLimit
	csr1.Tags.Add("tier:enterprise")
	csr1Tok, err := csr1.Encode(accP1)
	AssertNoError(err, t)

	// Verify CSR self-decodes cleanly via DecodeAccountClaims.
	// Note: IsSelfSigned() stays strictly FALSE (protects legacy ownership checks!),
	// while IsSignedByPrincipal() is TRUE for the rotation CSR.
	decCSR1, err := DecodeAccountClaims(csr1Tok)
	AssertNoError(err, t)
	AssertFalse(decCSR1.IsSelfSigned(), t)
	AssertTrue(decCSR1.IsSignedByPrincipal(), t)
	AssertEquals(accOldPub, decCSR1.AccountID(), t)
	AssertEquals(accP1ID, decCSR1.PrincipalID(), t)

	// Build RotationClaims signed by A_old (also test uppercase hex normalization in Prev).
	rot1 := NewAccountRotationClaims(accOldPub)
	rot1.Audience = opPQID
	rot1.Prev = strings.ToUpper(TokenDigest(origTok))
	rot1.AccountJWT = csr1Tok
	rot1.KeepPreviousSigningKey = true
	rot1.NotBefore = now.Add(-time.Minute).Unix()
	rot1.Expires = now.Add(10 * time.Minute).Unix()
	rot1Tok, err := rot1.Encode(accOld)
	AssertNoError(err, t)
	AssertEquals(TokenDigest(origTok), rot1.Prev, t)

	// ApplyAccountRotation succeeds even with PQ-only opts (opts apply to incoming PQ key, not outgoing Ed25519!).
	next1, gotRC1, err := ApplyAccountRotation(origTok, rot1Tok, opClaims, now, WithAllowedAlgorithms(AlgorithmMLDSA44, AlgorithmMLDSA87))
	AssertNoError(err, t)
	AssertEquals(accOldPub, next1.Subject, t)
	AssertEquals(accP1Pub, next1.PublicKey, t)
	AssertEquals(accP1ID, next1.PrincipalID(), t)
	AssertTrue(next1.SigningKeys.Contains(accOldPub), t)
	AssertEquals("TENANT", next1.Name, t)
	AssertEquals(int64(100), next1.Limits.Conn, t)
	AssertEquals(int64(1024*1024), next1.Limits.DiskStorage, t)
	AssertTrue(next1.Tags.Contains("tier:starter"), t)
	AssertFalse(next1.Tags.Contains("tier:enterprise"), t)
	AssertTrue(next1.IssuedAt >= orig.IssuedAt+1, t)
	AssertEquals("", next1.Issuer, t)
	AssertEquals(TokenDigest(origTok), gotRC1.Prev, t)

	// Calling next1.Validate() BEFORE Operator signing must pass (no stale classical Issuer).
	vrNext := CreateValidationResults()
	next1.Validate(vrNext)
	AssertFalse(vrNext.IsBlocking(false), t)

	// Operator signs next1 with PQ key; check monotonic IssuedAt is preserved in Encode!
	hop1Tok, err := next1.Encode(opPQ)
	AssertNoError(err, t)
	hop1DecClaims, err := DecodeWithResolver(hop1Tok, opClaims.ResolveKey)
	AssertNoError(err, t)
	hop1Dec := hop1DecClaims.(*AccountClaims)
	AssertTrue(hop1Dec.IssuedAt >= orig.IssuedAt+1, t)

	// Replaying rot1 against hop1Tok MUST fail (wrong principal + wrong prev digest).
	_, _, err = ApplyAccountRotation(hop1Tok, rot1Tok, opClaims, now)
	AssertError(err, t)

	// Hop 2: PQ -> PQ rotation (P1 -> P2) within the same second bumps iat again!
	csr2 := NewAccountClaims(accOldPub)
	csr2.PublicKey = accP2Pub
	csr2Tok, err := csr2.Encode(accP2)
	AssertNoError(err, t)

	rot2 := NewAccountRotationClaims(accOldPub)
	rot2.Audience = opPQID
	rot2.Prev = TokenDigest(hop1Tok)
	rot2.AccountJWT = csr2Tok
	rot2.KeepPreviousSigningKey = false
	rot2.Expires = now.Add(10 * time.Minute).Unix()
	rot2Tok, err := rot2.Encode(accP1)
	AssertNoError(err, t)

	next2, _, err := ApplyAccountRotation(hop1Tok, rot2Tok, opClaims, now)
	AssertNoError(err, t)
	AssertEquals(accOldPub, next2.Subject, t)
	AssertEquals(accP2Pub, next2.PublicKey, t)
	AssertFalse(next2.SigningKeys.Contains(accP1ID), t)
	AssertTrue(next2.IssuedAt >= hop1Dec.IssuedAt+1, t)

	// Negative cases for ApplyAccountRotation:
	// - Nil or classical operator rejected
	_, _, err = ApplyAccountRotation(origTok, rot1Tok, nil, now)
	AssertError(err, t)
	classicalOpClaims := NewOperatorClaims(publicKey(opEd, t))
	_, _, err = ApplyAccountRotation(origTok, rot1Tok, classicalOpClaims, now)
	AssertError(err, t)
	// - Stored JWT signed by unrelated operator or account key rejected
	selfTok, err := NewAccountClaims(accOldPub).Encode(accOld)
	AssertNoError(err, t)
	_, _, err = ApplyAccountRotation(selfTok, rot1Tok, opClaims, now)
	AssertError(err, t)
	// - Wrong operator / audience
	otherOp, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA44)
	otherOpPub, _ := otherOp.PublicKey()
	otherOpClaims := NewOperatorClaims(otherOpPub)
	otherOpClaims.SigningKeys.Add(publicKey(opEd, t))
	_, _, err = ApplyAccountRotation(origTok, rot1Tok, otherOpClaims, now)
	AssertError(err, t)
	// - Expired or not yet valid rotation request
	_, _, err = ApplyAccountRotation(origTok, rot1Tok, opClaims, now.Add(time.Hour))
	AssertError(err, t)
	_, _, err = ApplyAccountRotation(origTok, rot1Tok, opClaims, now.Add(-5*time.Minute))
	AssertError(err, t)
	// - Expired or not-yet-valid embedded CSR rejected
	csrExp := NewAccountClaims(accOldPub)
	csrExp.PublicKey = accP1Pub
	csrExp.Expires = now.Add(-time.Second).Unix()
	csrExpTok, err := csrExp.Encode(accP1)
	AssertNoError(err, t)
	rotEmbExp := NewAccountRotationClaims(accOldPub)
	rotEmbExp.Audience = opPQID
	rotEmbExp.Prev = TokenDigest(origTok)
	rotEmbExp.AccountJWT = csrExpTok
	rotEmbExp.Expires = now.Add(10 * time.Minute).Unix()
	rotEmbExpTok, err := rotEmbExp.Encode(accOld)
	AssertNoError(err, t)
	_, _, err = ApplyAccountRotation(origTok, rotEmbExpTok, opClaims, now)
	AssertError(err, t)
	// - KeepPreviousSigningKey rejected under Operator.StrictSigningKeyUsage or Account.StrictSigningKeyUsage
	strictOp := NewOperatorClaims(opPQPub)
	strictOp.SigningKeys.Add(publicKey(opEd, t))
	strictOp.StrictSigningKeyUsage = true
	_, _, err = ApplyAccountRotation(origTok, rot1Tok, strictOp, now)
	AssertError(err, t)
	// - Preserves UserScope and AccountLimits across rotation (no extra JSON round-trip clobber)
	scopedAC := NewAccountClaims(accOldPub)
	scopedAC.Name = "SCOPED"
	scopedAC.Limits.Conn = 0
	scopedAC.Limits.Subs = 42
	us := NewUserScope()
	us.Key = accSKPub
	us.Role = "limited-subs"
	us.Template.Limits.Subs = 10
	us.Template.Pub.Allow.Add("orders.>")
	scopedAC.SigningKeys.AddScopedSigner(us)
	scopedTok, err := scopedAC.Encode(opPQ)
	AssertNoError(err, t)
	rotScoped := NewAccountRotationClaims(accOldPub)
	rotScoped.Audience = opPQID
	rotScoped.Prev = TokenDigest(scopedTok)
	rotScoped.AccountJWT = csr1Tok
	rotScoped.Expires = now.Add(10 * time.Minute).Unix()
	rotScopedTok, err := rotScoped.Encode(accOld)
	AssertNoError(err, t)
	nextScoped, _, err := ApplyAccountRotation(scopedTok, rotScopedTok, opClaims, now)
	AssertNoError(err, t)
	AssertEquals(int64(0), nextScoped.Limits.Conn, t)
	AssertEquals(int64(42), nextScoped.Limits.Subs, t)
	gotScope, hasScope := nextScoped.SigningKeys.GetScope(accSKPub)
	AssertTrue(hasScope && gotScope != nil, t)
	gotUS := gotScope.(*UserScope)
	AssertEquals("limited-subs", gotUS.Role, t)
	AssertEquals(int64(10), gotUS.Template.Limits.Subs, t)
	AssertTrue(gotUS.Template.Pub.Allow.Contains("orders.>"), t)
	// - Wrong prev digest (CAS failure)
	rotBadPrev := NewAccountRotationClaims(accOldPub)
	rotBadPrev.Audience = opPQID
	rotBadPrev.Prev = TokenDigest("stale.jwt")
	rotBadPrev.AccountJWT = csr1Tok
	rotBadPrev.Expires = now.Add(10 * time.Minute).Unix()
	rotBadPrevTok, err := rotBadPrev.Encode(accOld)
	AssertNoError(err, t)
	_, _, err = ApplyAccountRotation(origTok, rotBadPrevTok, opClaims, now)
	AssertError(err, t)
	// - Forged outer signature (signed by attacker, not stored principal)
	attacker, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	rotForged := NewAccountRotationClaims(accOldPub)
	rotForged.Audience = opPQID
	rotForged.Prev = TokenDigest(origTok)
	rotForged.AccountJWT = csr1Tok
	rotForged.Expires = now.Add(10 * time.Minute).Unix()
	rotForgedTok, err := rotForged.Encode(attacker)
	AssertNoError(err, t)
	_, _, err = ApplyAccountRotation(origTok, rotForgedTok, opClaims, now)
	AssertError(err, t)
	// - No-op rotation (P1 -> P1)
	csrNoOp := NewAccountClaims(accOldPub)
	csrNoOp.PublicKey = accP1Pub
	csrNoOpTok, err := csrNoOp.Encode(accP1)
	AssertNoError(err, t)
	rotNoOp := NewAccountRotationClaims(accOldPub)
	rotNoOp.Audience = opPQID
	rotNoOp.Prev = TokenDigest(hop1Tok)
	rotNoOp.AccountJWT = csrNoOpTok
	rotNoOp.Expires = now.Add(10 * time.Minute).Unix()
	rotNoOpTok, err := rotNoOp.Encode(accP1)
	AssertNoError(err, t)
	_, _, err = ApplyAccountRotation(hop1Tok, rotNoOpTok, opClaims, now)
	AssertError(err, t)
	// - Promoting a key already in SigningKeys is rejected
	hopWithSK := next1
	hopWithSK.SigningKeys.Add(accSKPub)
	hopWithSKTok, err := hopWithSK.Encode(opPQ)
	AssertNoError(err, t)
	csrSK := NewAccountClaims(accOldPub)
	csrSK.PublicKey = accSKPub
	csrSKTok, err := csrSK.Encode(accSK)
	AssertNoError(err, t)
	rotSK := NewAccountRotationClaims(accOldPub)
	rotSK.Audience = opPQID
	rotSK.Prev = TokenDigest(hopWithSKTok)
	rotSK.AccountJWT = csrSKTok
	rotSK.Expires = now.Add(10 * time.Minute).Unix()
	rotSKTok, err := rotSK.Encode(accP1)
	AssertNoError(err, t)
	_, _, err = ApplyAccountRotation(hopWithSKTok, rotSKTok, opClaims, now)
	AssertError(err, t)
}

func TestVerifyOperatorRotationAndEdgeCases(t *testing.T) {
	opOld, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgEd25519)
	AssertNoError(err, t)
	opOldPub, _ := opOld.PublicKey()

	opNew, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	opNewID, _ := opNew.ID()
	opNewPub, _ := opNew.PublicKey()

	opNew2, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA87)
	AssertNoError(err, t)
	opNew2ID, _ := opNew2.ID()
	opNew2Pub, _ := opNew2.PublicKey()

	sysAcc, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgEd25519)
	AssertNoError(err, t)
	sysAccPub, _ := sysAcc.PublicKey()

	curOp := NewOperatorClaims(opOldPub)
	curOp.Name = "OP"
	curOp.SystemAccount = sysAccPub
	curOpTok, err := curOp.Encode(opOld)
	AssertNoError(err, t)

	// Build rotated PQ operator retaining O_old in SigningKeys and keeping SystemAccount.
	nextOp := NewOperatorClaims(opNewPub)
	nextOp.Name = "OP"
	nextOp.SystemAccount = sysAccPub
	nextOp.SigningKeys.Add(opOldPub)
	nextOpTok, err := nextOp.Encode(opNew)
	AssertNoError(err, t)

	now := time.Now().UTC()
	rot := NewOperatorRotationClaims(opOldPub)
	rot.Prev = TokenDigest(curOpTok)
	rot.OperatorJWT = nextOpTok
	rot.NotBefore = now.Add(-time.Minute).Unix()
	rot.Expires = now.Add(15 * time.Minute).Unix()
	rotTok, err := rot.Encode(opOld)
	AssertNoError(err, t)

	gotOp, gotRC, err := VerifyOperatorRotation(curOpTok, rotTok, now)
	AssertNoError(err, t)
	AssertEquals(opNewID, gotOp.Subject, t)
	AssertEquals(opNewPub, gotOp.PublicKey, t)
	AssertEquals(opOldPub, gotRC.Issuer, t)

	// PQ -> PQ operator rotation works too!
	nextOp2 := NewOperatorClaims(opNew2Pub)
	nextOp2.Name = "OP"
	nextOp2.SystemAccount = sysAccPub
	nextOp2.SigningKeys.Add(opNewPub)
	nextOp2Tok, err := nextOp2.Encode(opNew2)
	AssertNoError(err, t)

	rot2 := NewOperatorRotationClaims(opNewPub)
	rot2.Prev = TokenDigest(nextOpTok)
	rot2.OperatorJWT = nextOp2Tok
	rot2.Expires = now.Add(15 * time.Minute).Unix()
	rot2Tok, err := rot2.Encode(opNew)
	AssertNoError(err, t)

	gotOp2, _, err := VerifyOperatorRotation(nextOpTok, rot2Tok, now)
	AssertNoError(err, t)
	AssertEquals(opNew2ID, gotOp2.Subject, t)

	// Negative cases:
	// - Missing O_old in SigningKeys rejected
	opNoOld := NewOperatorClaims(opNewPub)
	opNoOld.Name = "OP"
	opNoOld.SystemAccount = sysAccPub
	opNoOldTok, err := opNoOld.Encode(opNew)
	AssertNoError(err, t)
	rotNoOld := NewOperatorRotationClaims(opOldPub)
	rotNoOld.Prev = TokenDigest(curOpTok)
	rotNoOld.OperatorJWT = opNoOldTok
	rotNoOld.Expires = now.Add(10 * time.Minute).Unix()
	rotNoOldTok, err := rotNoOld.Encode(opOld)
	AssertNoError(err, t)
	_, _, err = VerifyOperatorRotation(curOpTok, rotNoOldTok, now)
	AssertError(err, t)

	// - Changed SystemAccount rejected
	otherSys, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	otherSysID, _ := otherSys.ID()
	opDiffSys := NewOperatorClaims(opNewPub)
	opDiffSys.Name = "OP"
	opDiffSys.SystemAccount = otherSysID
	opDiffSys.SigningKeys.Add(opOldPub)
	opDiffSysTok, err := opDiffSys.Encode(opNew)
	AssertNoError(err, t)
	rotDiffSys := NewOperatorRotationClaims(opOldPub)
	rotDiffSys.Prev = TokenDigest(curOpTok)
	rotDiffSys.OperatorJWT = opDiffSysTok
	rotDiffSys.Expires = now.Add(10 * time.Minute).Unix()
	rotDiffSysTok, err := rotDiffSys.Encode(opOld)
	AssertNoError(err, t)
	_, _, err = VerifyOperatorRotation(curOpTok, rotDiffSysTok, now)
	AssertError(err, t)

	// - Wrong prev digest, expired, nbf, forged signer
	_, _, err = VerifyOperatorRotation(nextOpTok, rotTok, now)
	AssertError(err, t)
	_, _, err = VerifyOperatorRotation(curOpTok, rotTok, now.Add(time.Hour))
	AssertError(err, t)
	_, _, err = VerifyOperatorRotation(curOpTok, rotTok, now.Add(-5*time.Minute))
	AssertError(err, t)
	// - PQ -> classical operator downgrade rejected
	edDown, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgEd25519)
	edDownPub, _ := edDown.PublicKey()
	opDown := NewOperatorClaims(edDownPub)
	opDown.Name = "OP"
	opDown.SystemAccount = sysAccPub
	opDown.SigningKeys.Add(opNewPub)
	// Note: Encode blocks PQ SK on classical op anyway; test with classical-only SK
	opDown.SigningKeys = StringList{opOldPub}
	opDownTok, err := opDown.Encode(edDown)
	AssertNoError(err, t)
	rotDown := NewOperatorRotationClaims(opNewPub)
	rotDown.Prev = TokenDigest(nextOpTok)
	rotDown.OperatorJWT = opDownTok
	rotDown.Expires = now.Add(10 * time.Minute).Unix()
	rotDownTok, err := rotDown.Encode(opNew)
	AssertNoError(err, t)
	_, _, err = VerifyOperatorRotation(nextOpTok, rotDownTok, now)
	AssertError(err, t)
	// - Expired embedded operator JWT does not panic and returns error
	opExp := NewOperatorClaims(opNewPub)
	opExp.Name = "OP"
	opExp.SystemAccount = sysAccPub
	opExp.SigningKeys.Add(opOldPub)
	opExp.Expires = now.Add(-time.Second).Unix()
	opExpTok, err := opExp.Encode(opNew)
	AssertNoError(err, t)
	rotOpExp := NewOperatorRotationClaims(opOldPub)
	rotOpExp.Prev = TokenDigest(curOpTok)
	rotOpExp.OperatorJWT = opExpTok
	rotOpExp.Expires = now.Add(10 * time.Minute).Unix()
	rotOpExpTok, err := rotOpExp.Encode(opOld)
	AssertNoError(err, t)
	_, _, err = VerifyOperatorRotation(curOpTok, rotOpExpTok, now)
	AssertError(err, t)
	// - Promoting an existing subordinate signing key to root is rejected
	opSubSK, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA65)
	opSubSKPub, _ := opSubSK.PublicKey()
	curWithSub := NewOperatorClaims(opNewPub)
	curWithSub.Name = "OP"
	curWithSub.SystemAccount = sysAccPub
	curWithSub.SigningKeys.Add(opSubSKPub)
	curWithSubTok, err := curWithSub.Encode(opNew)
	AssertNoError(err, t)
	promOp := NewOperatorClaims(opSubSKPub)
	promOp.Name = "OP"
	promOp.SystemAccount = sysAccPub
	promOp.SigningKeys.Add(opNewPub)
	promOpTok, err := promOp.Encode(opSubSK)
	AssertNoError(err, t)
	rotProm := NewOperatorRotationClaims(opNewPub)
	rotProm.Prev = TokenDigest(curWithSubTok)
	rotProm.OperatorJWT = promOpTok
	rotProm.Expires = now.Add(10 * time.Minute).Unix()
	rotPromTok, err := rotProm.Encode(opNew)
	AssertNoError(err, t)
	_, _, err = VerifyOperatorRotation(curWithSubTok, rotPromTok, now)
	AssertError(err, t)

	// RotationClaims helper, EncodeWithSigner, & Validate coverage
	AssertTrue(NewAccountRotationClaims("") == nil, t)
	AssertTrue(NewOperatorRotationClaims("") == nil, t)
	_, err = loadRotation([]byte("{"), 2)
	AssertError(err, t)
	_, err = loadRotation([]byte("{}"), 1)
	AssertError(err, t)
	_, err = loadRotation([]byte(`{"sub":123}`), 2)
	AssertError(err, t)

	decRot, err := DecodeRotationClaims(rotTok)
	AssertNoError(err, t)
	AssertTrue(decRot.Payload() != nil, t)
	AssertEquals(0, len(decRot.GetTags()), t)
	AssertTrue(strings.Contains(decRot.String(), opOldPub), t)
	vr := CreateValidationResults()
	decRot.Validate(vr)
	AssertFalse(vr.IsBlocking(false), t)

	_, err = DecodeRotationClaims(curOpTok)
	AssertError(err, t)

	// EncodeWithSigner error branches
	encBadCases := []struct {
		rc   *RotationClaims
		pair nkeys.KeyPair
	}{
		{&RotationClaims{}, opOld},
		{&RotationClaims{Rotation: Rotation{AccountJWT: "a", OperatorJWT: "b"}}, opOld},
		{&RotationClaims{Rotation: Rotation{AccountJWT: "a", Prev: "bad"}}, opOld},
		{&RotationClaims{Rotation: Rotation{AccountJWT: "a", Prev: TokenDigest("x")}}, opOld},
		{&RotationClaims{ClaimsData: ClaimsData{Subject: "bad", Audience: opNewID, Expires: 100}, Rotation: Rotation{AccountJWT: "a", Prev: TokenDigest("x")}}, sysAcc},
		{&RotationClaims{ClaimsData: ClaimsData{Subject: sysAccPub, Audience: opOldPub, Expires: 100}, Rotation: Rotation{AccountJWT: "a", Prev: TokenDigest("x")}}, sysAcc},
		{&RotationClaims{ClaimsData: ClaimsData{Subject: "bad", Expires: 100}, Rotation: Rotation{OperatorJWT: "a", Prev: TokenDigest("x")}}, opOld},
		{&RotationClaims{ClaimsData: ClaimsData{Subject: opOldPub, Expires: 100}, Rotation: Rotation{OperatorJWT: "a", Prev: TokenDigest("x"), KeepPreviousSigningKey: true}}, opOld},
		{&RotationClaims{ClaimsData: ClaimsData{Subject: sysAccPub, Audience: opNewID, Expires: 100}, Rotation: Rotation{AccountJWT: "a", Prev: TokenDigest("x")}}, opOld},
		{&RotationClaims{ClaimsData: ClaimsData{Subject: opOldPub, Expires: 100}, Rotation: Rotation{OperatorJWT: "a", Prev: TokenDigest("x")}}, sysAcc},
		{&RotationClaims{ClaimsData: ClaimsData{Subject: opOldPub, Expires: 100}, Rotation: Rotation{OperatorJWT: "a", Prev: TokenDigest("x")}}, opNew},
		{&RotationClaims{ClaimsData: ClaimsData{Subject: opNewID, Expires: 100}, Rotation: Rotation{OperatorJWT: "a", Prev: TokenDigest("x"), IssuerPublicKey: opNew2Pub}}, opNew},
		{&RotationClaims{ClaimsData: ClaimsData{Subject: opOldPub, Expires: 100}, Rotation: Rotation{OperatorJWT: "a", Prev: TokenDigest("x"), IssuerPublicKey: opNewPub}}, opOld},
	}
	for _, tc := range encBadCases {
		_, err = tc.rc.Encode(tc.pair)
		AssertError(err, t)
	}
	// Classical signer with IssuerPublicKey == issuerID gets normalized to ""
	rotNorm := NewOperatorRotationClaims(opOldPub)
	rotNorm.Prev = TokenDigest(curOpTok)
	rotNorm.OperatorJWT = nextOpTok
	rotNorm.IssuerPublicKey = opOldPub
	rotNorm.Expires = now.Add(10 * time.Minute).Unix()
	_, err = rotNorm.Encode(opOld)
	AssertNoError(err, t)
	AssertEquals("", rotNorm.IssuerPublicKey, t)

	// Validate error branches
	badCases := []*RotationClaims{
		{},
		{ClaimsData: ClaimsData{Subject: "bad", Audience: "bad", Issuer: "bad"}, Rotation: Rotation{Prev: "short", AccountJWT: "x"}},
		{ClaimsData: ClaimsData{Subject: "bad", Issuer: opOldPub, Expires: 100}, Rotation: Rotation{Prev: TokenDigest("a"), OperatorJWT: "x", KeepPreviousSigningKey: true}},
		{ClaimsData: ClaimsData{Subject: opNewID, Issuer: opNewID, Expires: 100}, Rotation: Rotation{Prev: TokenDigest("a"), OperatorJWT: "x"}},
		{ClaimsData: ClaimsData{Subject: opNewID, Issuer: opNewID, Expires: 100}, Rotation: Rotation{Prev: TokenDigest("a"), OperatorJWT: "x", IssuerPublicKey: opNew2Pub}},
		{ClaimsData: ClaimsData{Subject: opOldPub, Issuer: opOldPub, Expires: 100}, Rotation: Rotation{Prev: TokenDigest("a"), OperatorJWT: "x", IssuerPublicKey: opNewPub}},
	}
	for _, bc := range badCases {
		vr := CreateValidationResults()
		bc.Validate(vr)
		AssertTrue(vr.IsBlocking(false), t)
	}

	// Non-child claim DidSignWithStrict (AccountClaims, RotationClaims, GenericClaims) + StrictSigningKeyUsage validation
	acStrictEmpty := NewAccountClaims(sysAccPub)
	acStrictEmpty.StrictSigningKeyUsage = true
	vr = CreateValidationResults()
	acStrictEmpty.Validate(vr)
	AssertTrue(vr.IsBlocking(false), t)

	// Malformed PublicKey on unvalidated AccountClaims returns empty PrincipalID & PrincipalPublicKey
	acMalformed := &AccountClaims{ClaimsData: ClaimsData{Subject: sysAccPub}, Account: Account{PublicKey: "not-a-valid-key"}}
	AssertEquals("", acMalformed.PrincipalID(), t)
	AssertEquals("", acMalformed.PrincipalPublicKey(), t)
	_, ok := acMalformed.ResolveKey(sysAccPub)
	AssertFalse(ok, t)

	// GenericClaims never passes AccountClaims.DidSign even if signed by a signing key
	gc := NewGenericClaims(sysAccPub)
	gc.Issuer = sysAccPub
	AssertFalse(acStrictEmpty.DidSign(gc), t)
}

func TestRotationClaimsErrorBranches(t *testing.T) {
	now := time.Now().UTC()

	opOld, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgEd25519)
	opOldPub := publicKey(opOld, t)
	opPQ, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA65)
	opPQPub := publicKey(opPQ, t)
	opPQID, _ := opPQ.ID()
	opPQ2, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA65)
	opPQ2Pub := publicKey(opPQ2, t)

	opClaims := NewOperatorClaims(opPQPub)
	opClaims.Name = "OP"
	opClaims.SigningKeys.Add(opOldPub)
	opTok, err := opClaims.Encode(opPQ)
	AssertNoError(err, t)

	otherOp, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA65)
	otherOpPub := publicKey(otherOp, t)
	otherOpClaims := NewOperatorClaims(otherOpPub)
	otherOpClaims.Name = "OTHER"

	accOld, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgEd25519)
	accOldPub := publicKey(accOld, t)
	accOther, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgEd25519)
	accOtherPub := publicKey(accOther, t)
	accP1, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	accP1Pub := publicKey(accP1, t)

	ac := NewAccountClaims(accOldPub)
	ac.Name = "ACC"
	acTok, err := ac.Encode(opPQ)
	AssertNoError(err, t)

	csr1 := NewAccountClaims(accOldPub)
	csr1.PublicKey = accP1Pub
	csr1Tok, err := csr1.Encode(accP1)
	AssertNoError(err, t)

	goodRot := NewAccountRotationClaims(accOldPub)
	goodRot.Audience = opPQID
	goodRot.Prev = TokenDigest(acTok)
	goodRot.AccountJWT = csr1Tok
	goodRot.Expires = now.Add(10 * time.Minute).Unix()
	goodRotTok, err := goodRot.Encode(accOld)
	AssertNoError(err, t)

	// ApplyAccountRotation error branches:
	// - storedJWT is not an account claim (operator JWT signed by opPQ)
	_, _, err = ApplyAccountRotation(opTok, goodRotTok, opClaims, now)
	AssertError(err, t)
	// - storedJWT signed by different operator (fails DecodeWithResolver / op.DidSign)
	acOtherOp, err := ac.Encode(otherOp)
	AssertNoError(err, t)
	_, _, err = ApplyAccountRotation(acOtherOp, goodRotTok, opClaims, now)
	AssertError(err, t)
	// - rotationJWT malformed / wrong claim type
	_, _, err = ApplyAccountRotation(acTok, "not-a-jwt", opClaims, now)
	AssertError(err, t)
	_, _, err = ApplyAccountRotation(acTok, acTok, opClaims, now)
	AssertError(err, t)
	// - rotationJWT embeds operator_jwt instead of account_jwt (signed by accOld cannot encode operator_jwt,
	//   so test account rotation with mismatched subject & mismatched embedded CSR)
	csrOtherSub := NewAccountClaims(accOtherPub)
	csrOtherSub.PublicKey = accP1Pub
	csrOtherSubTok, err := csrOtherSub.Encode(accP1)
	AssertNoError(err, t)
	rotWrongEmbSub := NewAccountRotationClaims(accOldPub)
	rotWrongEmbSub.Audience = opPQID
	rotWrongEmbSub.Prev = TokenDigest(acTok)
	rotWrongEmbSub.AccountJWT = csrOtherSubTok
	rotWrongEmbSub.Expires = now.Add(10 * time.Minute).Unix()
	rotWrongEmbSubTok, err := rotWrongEmbSub.Encode(accOld)
	AssertNoError(err, t)
	_, _, err = ApplyAccountRotation(acTok, rotWrongEmbSubTok, opClaims, now)
	AssertError(err, t)
	// - rotationJWT subject != stored account subject
	rotWrongSub := NewAccountRotationClaims(accOtherPub)
	rotWrongSub.Audience = opPQID
	rotWrongSub.Prev = TokenDigest(acTok)
	rotWrongSub.AccountJWT = csr1Tok
	rotWrongSub.Expires = now.Add(10 * time.Minute).Unix()
	rotWrongSubTok, err := rotWrongSub.Encode(accOld)
	AssertNoError(err, t)
	_, _, err = ApplyAccountRotation(acTok, rotWrongSubTok, opClaims, now)
	AssertError(err, t)
	// - embedded account_jwt invalid / wrong type / not self-signed by new principal / not-yet-valid / classical
	csrNotYet := NewAccountClaims(accOldPub)
	csrNotYet.PublicKey = accP1Pub
	csrNotYet.NotBefore = now.Add(time.Hour).Unix()
	csrNotYetTok, err := csrNotYet.Encode(accP1)
	AssertNoError(err, t)
	csrClassical := NewAccountClaims(accOldPub)
	csrClassicalTok, err := csrClassical.Encode(accOld)
	AssertNoError(err, t)
	for _, badEmb := range []string{"not-a-jwt", opTok, acTok, csrNotYetTok, csrClassicalTok} {
		r := NewAccountRotationClaims(accOldPub)
		r.Audience = opPQID
		r.Prev = TokenDigest(acTok)
		r.AccountJWT = badEmb
		r.Expires = now.Add(10 * time.Minute).Unix()
		rt, e := r.Encode(accOld)
		AssertNoError(e, t)
		_, _, e = ApplyAccountRotation(acTok, rt, opClaims, now)
		AssertError(e, t)
	}
	// - embedded account_jwt rejected by VerifyOption (e.g. Disallowed ML-DSA-44)
	_, _, err = ApplyAccountRotation(acTok, goodRotTok, opClaims, now, WithAllowedAlgorithms(AlgorithmMLDSA65))
	AssertError(err, t)
	// - Account.StrictSigningKeyUsage rejects KeepPreviousSigningKey
	acStrict := NewAccountClaims(accOldPub)
	acStrict.Name = "STRICT"
	acStrict.StrictSigningKeyUsage = true
	acStrict.SigningKeys.Add(accP1Pub) // wait, use a different sk
	accSK, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	acStrict.SigningKeys = SigningKeys{publicKey(accSK, t): nil}
	acStrictTok, err := acStrict.Encode(opPQ)
	AssertNoError(err, t)
	rotKeep := NewAccountRotationClaims(accOldPub)
	rotKeep.Audience = opPQID
	rotKeep.Prev = TokenDigest(acStrictTok)
	rotKeep.AccountJWT = csr1Tok
	rotKeep.KeepPreviousSigningKey = true
	rotKeep.Expires = now.Add(10 * time.Minute).Unix()
	rotKeepTok, err := rotKeep.Encode(accOld)
	AssertNoError(err, t)
	_, _, err = ApplyAccountRotation(acStrictTok, rotKeepTok, opClaims, now)
	AssertError(err, t)
	// - PQ principal already set: verify operator rotation JWT rejected by ApplyAccountRotation
	opOldClaims := NewOperatorClaims(opOldPub)
	opOldClaims.Name = "OLD"
	opOldTok, err := opOldClaims.Encode(opOld)
	AssertNoError(err, t)

	opNextClaims := NewOperatorClaims(opPQPub)
	opNextClaims.Name = "NEW"
	opNextClaims.SigningKeys.Add(opOldPub)
	opNextTok, err := opNextClaims.Encode(opPQ)
	AssertNoError(err, t)

	opRot := NewOperatorRotationClaims(opOldPub)
	opRot.Prev = TokenDigest(opOldTok)
	opRot.OperatorJWT = opNextTok
	opRot.Expires = now.Add(10 * time.Minute).Unix()
	opRotTok, err := opRot.Encode(opOld)
	AssertNoError(err, t)

	// VerifyOperatorRotation error branches:
	// - invalid currentOpJWT / non-operator currentOpJWT
	_, _, err = VerifyOperatorRotation("not-a-jwt", opRotTok, now)
	AssertError(err, t)
	_, _, err = VerifyOperatorRotation(acTok, opRotTok, now)
	AssertError(err, t)
	// - invalid rotationJWT / non-rotation rotationJWT
	_, _, err = VerifyOperatorRotation(opOldTok, "not-a-jwt", now)
	AssertError(err, t)
	_, _, err = VerifyOperatorRotation(opOldTok, opOldTok, now)
	AssertError(err, t)
	// - wrong Prev digest
	opRotBadPrev := NewOperatorRotationClaims(opOldPub)
	opRotBadPrev.Prev = TokenDigest("stale")
	opRotBadPrev.OperatorJWT = opNextTok
	opRotBadPrev.Expires = now.Add(10 * time.Minute).Unix()
	opRotBadPrevTok, err := opRotBadPrev.Encode(opOld)
	AssertNoError(err, t)
	_, _, err = VerifyOperatorRotation(opOldTok, opRotBadPrevTok, now)
	AssertError(err, t)
	// - invalid / wrong type / no-op / not-yet-valid / invalid Validate embedded operator_jwt
	opNotYet := NewOperatorClaims(opPQPub)
	opNotYet.Name = "NEW"
	opNotYet.SigningKeys.Add(opOldPub)
	opNotYet.NotBefore = now.Add(time.Hour).Unix()
	opNotYetTok, err := opNotYet.Encode(opPQ)
	AssertNoError(err, t)

	opInvalidValidate := NewOperatorClaims(opPQPub)
	opInvalidValidate.Name = "NEW"
	opInvalidValidate.SigningKeys.Add(opOldPub)
	opInvalidValidate.AssertServerVersion = "not-a-semver"
	opInvalidValidateTok, err := opInvalidValidate.Encode(opPQ)
	AssertNoError(err, t)

	for _, badEmb := range []string{"not-a-jwt", acTok, opOldTok, opNotYetTok, opInvalidValidateTok} {
		r := NewOperatorRotationClaims(opOldPub)
		r.Prev = TokenDigest(opOldTok)
		r.OperatorJWT = badEmb
		r.Expires = now.Add(10 * time.Minute).Unix()
		rt, e := r.Encode(opOld)
		AssertNoError(e, t)
		_, _, e = VerifyOperatorRotation(opOldTok, rt, now)
		AssertError(e, t)
	}
	// - PQ -> PQ operator rotation where SigningKeys omits curOp (rejected)
	opPQNextMissing := NewOperatorClaims(opPQ2Pub)
	opPQNextMissing.Name = "OP2"
	opPQNextMissingTok, err := opPQNextMissing.Encode(opPQ2)
	AssertNoError(err, t)
	rotPQMissing := NewOperatorRotationClaims(opPQPub)
	rotPQMissing.Prev = TokenDigest(opTok)
	rotPQMissing.OperatorJWT = opPQNextMissingTok
	rotPQMissing.Expires = now.Add(10 * time.Minute).Unix()
	rotPQMissingTok, err := rotPQMissing.Encode(opPQ)
	AssertNoError(err, t)
	_, _, err = VerifyOperatorRotation(opTok, rotPQMissingTok, now)
	AssertError(err, t)

	// - DecodeRotationClaims / DecodeRotationClaimsWithOptions on account rotation JWT
	dec, err := DecodeRotationClaims(goodRotTok)
	AssertNoError(err, t)
	AssertEquals(accOldPub, dec.Subject, t)
	_, err = DecodeRotationClaimsWithOptions(goodRotTok, WithAllowedAlgorithms(AlgorithmMLDSA65))
	AssertError(err, t)
	_, err = DecodeRotationClaimsWithOptions("bad-jwt")
	AssertError(err, t)
	// Suppress unused
	_ = otherOpClaims
}

// TestReviewerAuditRegressions explicitly covers every security and edge-case
// regression identified during the 3-reviewer pq2 audit.
func TestReviewerAuditRegressions(t *testing.T) {
	now := time.Now().UTC()

	opEd, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgEd25519)
	opEdPub := publicKey(opEd, t)
	opPQ, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA44)
	opPQPub := publicKey(opPQ, t)
	opPQID, _ := opPQ.ID()

	accOld, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgEd25519)
	accOldPub := publicKey(accOld, t)
	accOther, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgEd25519)
	accOtherPub := publicKey(accOther, t)
	accP1, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	accP1Pub := publicKey(accP1, t)
	accSK, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	accSKPub := publicKey(accSK, t)

	// 1. Global Encode resets stale/future IssuedAt back to time.Now() for normal claims
	//    (only AccountClaims produced by ApplyAccountRotation honors the minIssuedAt floor).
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

	// 2. Strict IsSelfSigned() vs IsSignedByPrincipal():
	//    - Classical self-signed account: both true.
	//    - Brand-new PQ-born self-signed account (sub == ID(PublicKey)): both true.
	//    - Migrated CSR (sub = A_old, PublicKey = P1, iss = ID(P1)): IsSelfSigned == false, IsSignedByPrincipal == true.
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
	csrMig.PublicKey = accP1Pub
	csrMigTok, err := csrMig.Encode(accP1)
	AssertNoError(err, t)
	csrMigDec, err := DecodeAccountClaims(csrMigTok)
	AssertNoError(err, t)
	AssertFalse(csrMigDec.IsSelfSigned(), t)
	AssertTrue(csrMigDec.IsSignedByPrincipal(), t)

	// 3. VerifyOperatorRotation applies VerifyOptions ONLY to incoming newOp (classical->PQ succeeds
	//    under PQ-only allowlist for newOp, while disallowing newOp's algorithm fails), and evaluates
	//    time bounds against the caller-supplied `now` without panicking on wall-clock time warnings.
	curOp := NewOperatorClaims(opEdPub)
	curOp.Name = "OP"
	curOpTok, err := curOp.Encode(opEd)
	AssertNoError(err, t)

	nextOp := NewOperatorClaims(opPQPub)
	nextOp.Name = "OP"
	nextOp.SigningKeys.Add(opEdPub)
	// Expired relative to wall-clock time.Now(), but valid relative to historical `pastNow`!
	pastNow := now.Add(-2 * time.Hour)
	nextOp.Expires = pastNow.Add(30 * time.Minute).Unix()
	nextOpTok, err := nextOp.Encode(opPQ)
	AssertNoError(err, t)

	opRot := NewOperatorRotationClaims(opEdPub)
	opRot.Prev = TokenDigest(curOpTok)
	opRot.OperatorJWT = nextOpTok
	opRot.Expires = pastNow.Add(15 * time.Minute).Unix()
	opRotTok, err := opRot.Encode(opEd)
	AssertNoError(err, t)

	// Succeeds at `pastNow` even though wall-clock time.Now() is past Expires, AND with PQ-only opts for ML-DSA-44.
	gotOp, _, err := VerifyOperatorRotation(curOpTok, opRotTok, pastNow, WithAllowedAlgorithms(AlgorithmMLDSA44))
	AssertNoError(err, t)
	AssertEquals(opPQID, gotOp.Subject, t)
	// Rejects when caller opts forbid newOp's ML-DSA-44 algorithm.
	_, _, err = VerifyOperatorRotation(curOpTok, opRotTok, pastNow, WithAllowedAlgorithms(AlgorithmMLDSA65))
	AssertError(err, t)
	// Rejects at wall-clock `now` (expired).
	_, _, err = VerifyOperatorRotation(curOpTok, opRotTok, now)
	AssertError(err, t)

	// 4. DidSignWithStrict for non-child claims (AccountClaims & RotationClaims):
	//    Only the account's PrincipalID() with matching Subject passes (even when strict == true);
	//    subordinate SigningKeys and mismatched Subjects are rejected.
	migratedAC := NewAccountClaims(accOldPub)
	migratedAC.PublicKey = accP1Pub
	migratedAC.SigningKeys.Add(accSKPub)
	migratedAC.StrictSigningKeyUsage = true
	migratedTok, err := migratedAC.Encode(opPQ)
	AssertNoError(err, t)
	migratedDecClaims, err := DecodeWithKey(migratedTok, opPQPub)
	AssertNoError(err, t)
	migratedDec := migratedDecClaims.(*AccountClaims)

	// AccountClaims CSR signed by PrincipalID with matching Subject -> true even when strict!
	AssertTrue(migratedDec.DidSignWithStrict(csrMigDec, true), t)
	// AccountClaims CSR with mismatched Subject -> false
	csrOther := NewAccountClaims(accOtherPub)
	csrOther.PublicKey = accP1Pub
	csrOtherTok, err := csrOther.Encode(accP1)
	AssertNoError(err, t)
	csrOtherDec, err := DecodeAccountClaims(csrOtherTok)
	AssertNoError(err, t)
	AssertFalse(migratedDec.DidSignWithStrict(csrOtherDec, false), t)
	// AccountClaims signed by subordinate SigningKey (not PrincipalID) -> false
	csrBySK := NewAccountClaims(accOldPub)
	csrBySK.PublicKey = accSKPub
	csrBySKTok, err := csrBySK.Encode(accSK)
	AssertNoError(err, t)
	csrBySKDec, err := DecodeAccountClaims(csrBySKTok)
	AssertNoError(err, t)
	AssertFalse(migratedDec.DidSignWithStrict(csrBySKDec, false), t)

	// RotationClaims signed by PrincipalID with matching Subject -> true even when strict!
	rotByP1 := NewAccountRotationClaims(accOldPub)
	rotByP1.Audience = opPQID
	rotByP1.Prev = TokenDigest(migratedTok)
	rotByP1.AccountJWT = csrMigTok
	rotByP1.Expires = now.Add(10 * time.Minute).Unix()
	rotByP1Tok, err := rotByP1.Encode(accP1)
	AssertNoError(err, t)
	rotByP1Dec, err := DecodeRotationClaims(rotByP1Tok)
	AssertNoError(err, t)
	AssertTrue(migratedDec.DidSignWithStrict(rotByP1Dec, true), t)
	// RotationClaims with mismatched Subject -> false
	rotOtherSub := NewAccountRotationClaims(accOtherPub)
	rotOtherSub.Audience = opPQID
	rotOtherSub.Prev = TokenDigest(migratedTok)
	rotOtherSub.AccountJWT = csrOtherTok
	rotOtherSub.Expires = now.Add(10 * time.Minute).Unix()
	rotOtherSubTok, err := rotOtherSub.Encode(accP1)
	AssertNoError(err, t)
	rotOtherSubDec, err := DecodeRotationClaims(rotOtherSubTok)
	AssertNoError(err, t)
	AssertFalse(migratedDec.DidSignWithStrict(rotOtherSubDec, false), t)
	// RotationClaims signed by subordinate SigningKey (not PrincipalID) -> false
	rotBySK := NewAccountRotationClaims(accOldPub)
	rotBySK.Audience = opPQID
	rotBySK.Prev = TokenDigest(migratedTok)
	rotBySK.AccountJWT = csrMigTok
	rotBySK.Expires = now.Add(10 * time.Minute).Unix()
	rotBySKTok, err := rotBySK.Encode(accSK)
	AssertNoError(err, t)
	rotBySKDec, err := DecodeRotationClaims(rotBySKTok)
	AssertNoError(err, t)
	AssertFalse(migratedDec.DidSignWithStrict(rotBySKDec, false), t)

	// 5. hasPQPrincipal on classical Account with redundant classical PublicKey == Subject:
	//    Must NOT treat PublicKey == A_old as a PQ principal. Classical accounts listing
	//    their own key in SigningKeys emit a non-blocking warning (v2.8.3 compat),
	//    while PQ accounts listing their active principal in SigningKeys are blocked.
	acRedundantPub := NewAccountClaims(accOldPub)
	acRedundantPub.PublicKey = accOldPub
	acRedundantPub.SigningKeys.Add(accOldPub)
	AssertFalse(acRedundantPub.hasPQPrincipal(), t)
	vr := CreateValidationResults()
	acRedundantPub.Validate(vr)
	AssertFalse(vr.IsBlocking(false), t)
	AssertTrue(len(vr.Warnings()) > 0, t)

	acPQSelfSK := NewAccountClaims(accOldPub)
	acPQSelfSK.PublicKey = accP1Pub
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

	// Classical account with legacy self-in-signing_keys, duplicate signing keys,
	// and invalid revocation keys decodes and validates without blocking (warnings only).
	legacyClassicalTok := signRawEd(fmt.Sprintf(
		`{"jti":"LEG1","iat":%d,"iss":%q,"sub":%q,"nats":{"limits":{"exports":-1},"signing_keys":[%q,%q],"revocations":{"not-a-user-key":%d},"exports":[{"name":"e","subject":"foo.>","type":"stream","revocations":{"not-an-acc-key":%d}}],"type":"account","version":2}}`,
		now.Unix(), opEdPub, accOldPub, accOldPub, accOldPub, now.Unix(), now.Unix()), opEd)
	legacyDec, err := DecodeAccountClaims(legacyClassicalTok)
	AssertNoError(err, t)
	vrLeg := CreateValidationResults()
	legacyDec.Validate(vrLeg)
	AssertFalse(vrLeg.IsBlocking(false), t)
	AssertTrue(len(vrLeg.Warnings()) >= 3, t)

	// PQ account with invalid revocation keys still produces blocking errors.
	pqBadRev := NewAccountClaims(accP1Pub)
	pqBadRev.Revocations = RevocationList{"not-a-user-key": now.Unix()}
	pqBadRev.Exports.Add(&Export{Name: "e", Subject: "foo.>", Type: Stream, Revocations: RevocationList{"not-an-acc-key": now.Unix()}})
	vrPQRev := CreateValidationResults()
	pqBadRev.Validate(vrPQRev)
	AssertTrue(vrPQRev.IsBlocking(false), t)

	// 6. Decoder-level checkClaimBindings rejects hand-crafted RotationClaims JWTs that
	//    bypass EncodeWithSigner (invalid prev digest, classical aud, keep_previous_signing_key on operator).
	validPrev := TokenDigest(migratedTok)
	expUnix := now.Add(10 * time.Minute).Unix()

	// 6a. Invalid prev (not 64 hex chars) rejected by DecodeRotationClaims
	rawBadPrev := signRawEd(fmt.Sprintf(
		`{"jti":"J1","iat":%d,"exp":%d,"iss":%q,"sub":%q,"aud":%q,"nats":{"prev":"not-sha256","account_jwt":"x","type":"rotation","version":2}}`,
		now.Unix(), expUnix, accOldPub, accOldPub, opPQID), accOld)
	_, err = DecodeRotationClaims(rawBadPrev)
	AssertError(err, t)

	// 6b. Account rotation targeting classical Ed25519 operator audience rejected by DecodeRotationClaims
	rawClassicalAud := signRawEd(fmt.Sprintf(
		`{"jti":"J2","iat":%d,"exp":%d,"iss":%q,"sub":%q,"aud":%q,"nats":{"prev":%q,"account_jwt":"x","type":"rotation","version":2}}`,
		now.Unix(), expUnix, accOldPub, accOldPub, opEdPub, validPrev), accOld)
	_, err = DecodeRotationClaims(rawClassicalAud)
	AssertError(err, t)

	// 6c. Operator rotation with keep_previous_signing_key=true rejected by DecodeRotationClaims
	rawOpKeepPrev := signRawEd(fmt.Sprintf(
		`{"jti":"J3","iat":%d,"exp":%d,"iss":%q,"sub":%q,"nats":{"prev":%q,"operator_jwt":"x","keep_previous_signing_key":true,"type":"rotation","version":2}}`,
		now.Unix(), expUnix, opEdPub, opEdPub, validPrev), opEd)
	_, err = DecodeRotationClaims(rawOpKeepPrev)
	AssertError(err, t)

	// 7. Monotonic iat floor from ApplyAccountRotation is preserved after a transient
	//    external-signer failure so a same-second retry still encodes iat > stored.IssuedAt.
	origAC := NewAccountClaims(accOldPub)
	origAC.Name = "RETRY-IAT"
	origTok, err := origAC.Encode(opEd)
	AssertNoError(err, t)
	origDec, err := DecodeAccountClaims(origTok)
	AssertNoError(err, t)

	opRetry := NewOperatorClaims(opPQPub)
	opRetry.Name = "OP-RETRY"
	opRetry.SigningKeys.Add(opEdPub)
	_, err = opRetry.Encode(opPQ)
	AssertNoError(err, t)

	csrRetry := NewAccountClaims(accOldPub)
	csrRetry.PublicKey = accP1Pub
	csrRetryTok, err := csrRetry.Encode(accP1)
	AssertNoError(err, t)

	rotRetry := NewAccountRotationClaims(accOldPub)
	rotRetry.Audience = opPQID
	rotRetry.Prev = TokenDigest(origTok)
	rotRetry.AccountJWT = csrRetryTok
	rotRetry.Expires = now.Add(10 * time.Minute).Unix()
	rotRetryTok, err := rotRetry.Encode(accOld)
	AssertNoError(err, t)

	nextAC, _, err := ApplyAccountRotation(origTok, rotRetryTok, opRetry, now)
	AssertNoError(err, t)
	// First attempt fails with transient external signer error.
	_, err = nextAC.EncodeWithSigner(opPQ, func(pub string, data []byte) ([]byte, error) {
		return nil, fmt.Errorf("transient HSM timeout")
	})
	AssertError(err, t)
	// Immediate same-second retry must still honor nextAC.minIssuedAt (> origDec.IssuedAt).
	retriedTok, err := nextAC.Encode(opPQ)
	AssertNoError(err, t)
	retriedClaims, err := DecodeWithResolver(retriedTok, opRetry.ResolveKey)
	AssertNoError(err, t)
	retriedDec := retriedClaims.(*AccountClaims)
	AssertTrue(retriedDec.IssuedAt > origDec.IssuedAt, t)
}

func createTestUser(t *testing.T) nkeys.KeyPair {
	t.Helper()
	kp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteUser, nkeys.AlgEd25519)
	AssertNoError(err, t)
	return kp
}
