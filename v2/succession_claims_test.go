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
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nkeys"
)

func TestAccountRolloverSuccessionLifecycle(t *testing.T) {
	// PQ Operator O'
	opKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	opID, _ := opKP.ID()
	opPub, _ := opKP.PublicKey()

	// Old classical Ed25519 Account A and its signing key AS_old
	oldAccKP := createAccountNKey(t)
	oldAccPub := publicKey(oldAccKP, t)
	oldAccSK := createAccountNKey(t)
	oldAccSKPub := publicKey(oldAccSK, t)

	// New PQ Account N (ML-DSA-44) and new PQ signing key NS
	newAccKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	newAccPub, _ := newAccKP.PublicKey()
	newAccID, _ := newAccKP.ID()

	newAccSK, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	newAccSKPub, _ := newAccSK.PublicKey()

	now := time.Now().UTC()

	// Step 1: Old account principal A signs SuccessionClaims targeting N under O' with bounded exp.
	sc := NewSuccessionClaims(newAccPub)
	AssertEquals(newAccID, sc.Subject, t)
	sc.Audience = opID
	sc.NotBefore = now.Add(-time.Minute).Unix()
	sc.Expires = now.Add(24 * time.Hour).Unix()

	scTok, err := sc.Encode(oldAccKP)
	AssertNoError(err, t)
	AssertFalse(IsGenericClaimType(string(SuccessionClaim)), t)

	scDec, err := DecodeSuccessionClaims(scTok)
	AssertNoError(err, t)
	AssertEquals(oldAccPub, scDec.Issuer, t)
	AssertEquals(newAccID, scDec.Subject, t)
	AssertEquals(opID, scDec.Audience, t)
	vr := CreateValidationResults()
	scDec.Validate(vr)
	AssertTrue(vr.IsEmpty(), t)

	// Step 2: Account owner builds self-signed enrollment CSR for N proving possession of N.
	csr := NewAccountClaims(newAccPub)
	csr.Name = "APP"
	csr.Limits = OperatorLimits{}
	csr.SigningKeys.Add(oldAccPub, oldAccSKPub, newAccSKPub)
	csr.Predecessors = []AccountPredecessor{
		{
			Account: oldAccPub,
			Token:   scTok,
		},
	}
	csrTok, err := csr.Encode(newAccKP)
	AssertNoError(err, t)

	csrDec, err := DecodeAccountClaims(csrTok)
	AssertNoError(err, t)
	// Operator verifies enrollment consent (both N's self-signature and A's principal signature + aud + exp).
	scs, err := csrDec.VerifySuccession(opID, now)
	AssertNoError(err, t)
	AssertEquals(1, len(scs), t)

	// Self-signed CSR emits non-blocking warning in Validate.
	vr = CreateValidationResults()
	csrDec.Validate(vr)
	AssertFalse(vr.IsBlocking(false), t)
	AssertTrue(len(vr.Warnings()) > 0, t)

	// Step 3: PQ Operator stamps LinkedAt and signs the rolled Account JWT for N.
	linkedAt := now.Unix()
	csrDec.Predecessors[0].LinkedAt = linkedAt
	accTok, err := csrDec.Encode(opKP)
	AssertNoError(err, t)

	accClaim, err := DecodeWithKey(accTok, opPub)
	AssertNoError(err, t)
	ac := accClaim.(*AccountClaims)
	AssertEquals(oldAccPub, ac.CanonicalAccountID(), t)
	AssertTrue(ac.HasAccountID(oldAccPub), t)
	AssertTrue(ac.HasAccountID(newAccID), t)
	AssertFalse(ac.HasAccountID("AOTHER"), t)

	vr = CreateValidationResults()
	ac.Validate(vr)
	AssertTrue(vr.IsEmpty(), t)

	// Step 4: Verify DidSign across old and new user credentials.
	// Old user signed directly by old principal A (IssuerAccount == "").
	oldU1 := NewUserClaims(publicKey(createUserNKey(t), t))
	oldU1Tok, err := oldU1.Encode(oldAccKP)
	AssertNoError(err, t)
	oldU1Dec, err := DecodeUserClaims(oldU1Tok)
	AssertNoError(err, t)
	AssertTrue(ac.DidSign(oldU1Dec), t)

	// Old user signed by old signing key AS_old (IssuerAccount == A).
	oldU2 := NewUserClaims(publicKey(createUserNKey(t), t))
	oldU2.IssuerAccount = oldAccPub
	oldU2Tok, err := oldU2.Encode(oldAccSK)
	AssertNoError(err, t)
	oldU2Dec, err := DecodeUserClaims(oldU2Tok)
	AssertNoError(err, t)
	AssertTrue(ac.DidSign(oldU2Dec), t)

	// New PQ user signed by N.
	pqUKP, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteUser, nkeys.AlgMLDSA44)
	pqUPub, _ := pqUKP.PublicKey()
	newU1 := NewUserClaims(pqUPub)
	newU1Tok, err := newU1.Encode(newAccKP)
	AssertNoError(err, t)
	newU1Claims, err := DecodeWithResolver(newU1Tok, ac.ResolveKey)
	AssertNoError(err, t)
	AssertTrue(ac.DidSign(newU1Claims), t)

	// New PQ user signed by NS (IssuerAccount == N).
	newU2 := NewUserClaims(pqUPub)
	newU2.IssuerAccount = newAccID
	newU2Tok, err := newU2.Encode(newAccSK)
	AssertNoError(err, t)
	newU2Claims, err := DecodeWithResolver(newU2Tok, ac.ResolveKey)
	AssertNoError(err, t)
	AssertTrue(ac.DidSign(newU2Claims), t)

	// Step 5: Removing A from SigningKeys revokes A-signed old users while keeping alias & AS_old.
	ac.SigningKeys.Remove(oldAccPub)
	AssertFalse(ac.DidSign(oldU1Dec), t)
	AssertTrue(ac.DidSign(oldU2Dec), t)
	AssertEquals(oldAccPub, ac.CanonicalAccountID(), t)

	// Removing AS_old revokes AS_old-signed users too.
	ac.SigningKeys.Remove(oldAccSKPub)
	AssertFalse(ac.DidSign(oldU2Dec), t)
	AssertTrue(ac.DidSign(newU1Claims), t)
	AssertTrue(ac.DidSign(newU2Claims), t)

	// Cutoff verification.
	AssertNoError(ac.VerifySuccessionAtCutoff(now.Add(time.Hour)), t)
	if err := ac.VerifySuccessionAtCutoff(now.Add(-time.Hour)); err == nil {
		t.Fatal("expected VerifySuccessionAtCutoff to fail when LinkedAt > cutoff")
	}
}

func TestSuccessionExpiredTokenStillValidatesWhenLinkedInWindow(t *testing.T) {
	opKP, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA44)
	opID, _ := opKP.ID()
	opPub, _ := opKP.PublicKey()

	oldAccKP := createAccountNKey(t)
	oldAccPub := publicKey(oldAccKP, t)
	newAccKP, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	newAccPub, _ := newAccKP.PublicKey()

	// Enrollment token expired 1 year ago, but LinkedAt was inside its validity window!
	past := time.Now().UTC().Add(-365 * 24 * time.Hour)
	sc := NewSuccessionClaims(newAccPub)
	sc.Audience = opID
	sc.NotBefore = past.Add(-time.Hour).Unix()
	sc.Expires = past.Add(24 * time.Hour).Unix()
	scTok, err := sc.Encode(oldAccKP)
	AssertNoError(err, t)

	// Standalone Validate (wall clock) flags expired, as expected for fresh enrollment.
	scDec, err := DecodeSuccessionClaims(scTok)
	AssertNoError(err, t)
	vr := CreateValidationResults()
	scDec.Validate(vr)
	AssertTrue(vr.IsBlocking(true), t)

	// Embedded in Operator-signed Account JWT with LinkedAt inside [nbf, exp]: MUST pass Validate!
	ac := NewAccountClaims(newAccPub)
	ac.Predecessors = []AccountPredecessor{
		{
			Account:  oldAccPub,
			Token:    scTok,
			LinkedAt: past.Unix(),
		},
	}
	accTok, err := ac.Encode(opKP)
	AssertNoError(err, t)
	accClaim, err := DecodeWithKey(accTok, opPub)
	AssertNoError(err, t)
	vr = CreateValidationResults()
	accClaim.Validate(vr)
	AssertTrue(vr.IsEmpty(), t)

	// LinkedAt AFTER sc.Expires must fail!
	ac.Predecessors[0].LinkedAt = past.Add(48 * time.Hour).Unix()
	if _, err := ac.Encode(opKP); err == nil {
		t.Fatal("expected Encode to reject predecessor LinkedAt > token exp")
	}
}

func TestMultiHopPQSuccessionChain(t *testing.T) {
	opKP, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA87)
	opID, _ := opKP.ID()
	opPub, _ := opKP.PublicKey()

	// Hop 1: A (Ed25519) -> N (ML-DSA-44)
	accA := createAccountNKey(t)
	accAPub := publicKey(accA, t)
	accN, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	accNPub, _ := accN.PublicKey()
	accNID, _ := accN.ID()

	// Hop 2: N (ML-DSA-44) -> N2 (ML-DSA-87)
	accN2, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA87)
	accN2Pub, _ := accN2.PublicKey()
	accN2ID, _ := accN2.ID()

	t1 := time.Now().UTC().Add(-48 * time.Hour)
	t2 := time.Now().UTC()

	sc1 := NewSuccessionClaims(accNPub)
	sc1.Audience = opID
	sc1.Expires = t1.Add(24 * time.Hour).Unix()
	sc1Tok, err := sc1.Encode(accA)
	AssertNoError(err, t)

	sc2 := NewSuccessionClaims(accN2Pub)
	sc2.Audience = opID
	sc2.Expires = t2.Add(24 * time.Hour).Unix()
	sc2Tok, err := sc2.Encode(accN)
	AssertNoError(err, t)

	// PQ SuccessionClaims carries public_key and self-verifies.
	sc2Dec, err := DecodeSuccessionClaims(sc2Tok)
	AssertNoError(err, t)
	AssertEquals(accNPub, sc2Dec.PublicKey, t)
	AssertEquals(accNID, sc2Dec.Issuer, t)
	AssertEquals(accN2ID, sc2Dec.Subject, t)

	ac := NewAccountClaims(accN2Pub)
	ac.Predecessors = []AccountPredecessor{
		{Account: accAPub, Token: sc1Tok, LinkedAt: t1.Unix()},
		{Account: accNID, Token: sc2Tok, LinkedAt: t2.Unix()},
	}
	tok, err := ac.Encode(opKP)
	AssertNoError(err, t)
	claims, err := DecodeWithKey(tok, opPub)
	AssertNoError(err, t)
	acDec := claims.(*AccountClaims)

	AssertEquals(accAPub, acDec.CanonicalAccountID(), t)
	AssertTrue(acDec.HasAccountID(accAPub), t)
	AssertTrue(acDec.HasAccountID(accNID), t)
	AssertTrue(acDec.HasAccountID(accN2ID), t)

	vr := CreateValidationResults()
	acDec.Validate(vr)
	AssertTrue(vr.IsEmpty(), t)
}

func TestSuccessionImportsOnRolledAccounts(t *testing.T) {
	opKP, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA44)
	opID, _ := opKP.ID()

	// Exporter A rolls to N; Importer B rolls to M.
	expA := createAccountNKey(t)
	expAPub := publicKey(expA, t)
	expN, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)

	impB := createAccountNKey(t)
	impBPub := publicKey(impB, t)
	impM, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	impMPub, _ := impM.PublicKey()

	// Old private activation issued by A to B before either rolled.
	oldAct := NewActivationClaims(impBPub)
	oldAct.ImportSubject = "data.>"
	oldAct.ImportType = Stream
	oldActTok, err := oldAct.Encode(expA)
	AssertNoError(err, t)

	// New PQ private activation issued by rolled exporter N using canonical wire name issuer_account = A.
	newAct := NewActivationClaims(impBPub)
	newAct.IssuerAccount = expAPub
	newAct.ImportSubject = "svc.>"
	newAct.ImportType = Service
	newActTok, err := newAct.Encode(expN)
	AssertNoError(err, t)

	// Rolled importer M embeds succession B -> M and both imports!
	sc := NewSuccessionClaims(impMPub)
	sc.Audience = opID
	sc.Expires = time.Now().Add(time.Hour).Unix()
	scTok, err := sc.Encode(impB)
	AssertNoError(err, t)

	acM := NewAccountClaims(impMPub)
	acM.Predecessors = []AccountPredecessor{
		{Account: impBPub, Token: scTok, LinkedAt: time.Now().Unix()},
	}
	acM.Imports.Add(
		&Import{Name: "old-stream", Subject: "data.events", Account: expAPub, Type: Stream, Token: oldActTok},
		&Import{Name: "new-svc", Subject: "svc.ping", Account: expAPub, Type: Service, Token: newActTok},
	)
	vr := CreateValidationResults()
	acM.Validate(vr)
	if vr.IsBlocking(false) {
		t.Fatalf("expected rolled importer with predecessor activation tokens to validate, got: %+v", vr.Issues)
	}
}

func TestSuccessionAdversarialRejections(t *testing.T) {
	opKP, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA44)
	opID, _ := opKP.ID()
	otherOpKP, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA44)
	otherOpID, _ := otherOpKP.ID()
	edOpKP := createOperatorNKey(t)

	oldA := createAccountNKey(t)
	oldAPub := publicKey(oldA, t)
	oldASK := createAccountNKey(t)
	newN, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	newNPub, _ := newN.PublicKey()
	newNID, _ := newN.ID()

	now := time.Now().UTC()

	// 1. Missing exp or aud or classical successor or self-succession rejected at Encode.
	scNoExp := NewSuccessionClaims(newNPub)
	scNoExp.Audience = opID
	if _, err := scNoExp.Encode(oldA); err == nil {
		t.Fatal("expected missing exp to fail")
	}
	scNoAud := NewSuccessionClaims(newNPub)
	scNoAud.Expires = now.Add(time.Hour).Unix()
	if _, err := scNoAud.Encode(oldA); err == nil {
		t.Fatal("expected missing aud to fail")
	}
	scDowngrade := NewSuccessionClaims(publicKey(createAccountNKey(t), t))
	scDowngrade.Audience = opID
	scDowngrade.Expires = now.Add(time.Hour).Unix()
	if _, err := scDowngrade.Encode(oldA); err == nil {
		t.Fatal("expected downgrade to classical Ed25519 successor to fail")
	}
	scSelf := NewSuccessionClaims(newNPub)
	scSelf.Audience = opID
	scSelf.Expires = now.Add(time.Hour).Unix()
	if _, err := scSelf.Encode(newN); err == nil {
		t.Fatal("expected self-succession to fail")
	}

	// Valid consent token for remaining tests.
	validSC := NewSuccessionClaims(newNPub)
	validSC.Audience = opID
	validSC.Expires = now.Add(time.Hour).Unix()
	validSCTok, err := validSC.Encode(oldA)
	AssertNoError(err, t)

	// 2. Missing token on predecessor entry rejected.
	acMissingTok := NewAccountClaims(newNPub)
	acMissingTok.Predecessors = []AccountPredecessor{{Account: oldAPub, Token: ""}}
	if _, err := acMissingTok.Encode(opKP); err == nil {
		t.Fatal("expected empty predecessor token to fail")
	}

	// 3. ActivationClaims replayed as SuccessionClaims rejected.
	act := NewActivationClaims(newNPub)
	act.ImportSubject = "foo"
	act.ImportType = Service
	actTok, err := act.Encode(oldA)
	AssertNoError(err, t)
	acReplay := NewAccountClaims(newNPub)
	acReplay.Predecessors = []AccountPredecessor{{Account: oldAPub, Token: actTok}}
	if _, err := acReplay.Encode(opKP); err == nil {
		t.Fatal("expected ActivationClaims replayed as succession token to fail")
	}

	// 4. Signing key of A (not principal A) signing succession token rejected.
	skSC := NewSuccessionClaims(newNPub)
	skSC.Audience = opID
	skSC.Expires = now.Add(time.Hour).Unix()
	skSCTok, err := skSC.Encode(oldASK)
	AssertNoError(err, t)
	acBySK := NewAccountClaims(newNPub)
	acBySK.Predecessors = []AccountPredecessor{{Account: oldAPub, Token: skSCTok}}
	if _, err := acBySK.Encode(opKP); err == nil {
		t.Fatal("expected succession signed by non-principal key to fail")
	}

	// 5. Classical Ed25519 Operator cannot sign an account JWT with predecessors (C9).
	acByEdOp := NewAccountClaims(newNPub)
	acByEdOp.Predecessors = []AccountPredecessor{{Account: oldAPub, Token: validSCTok, LinkedAt: now.Unix()}}
	if _, err := acByEdOp.Encode(edOpKP); !errors.Is(err, ErrAlgorithmMismatch) {
		t.Fatalf("expected ErrAlgorithmMismatch when Ed25519 operator signs account with predecessors, got: %v", err)
	}

	// 6. Enrollment CSR not self-signed by N fails VerifySuccession (C10).
	opSignedTok, err := acByEdOp.Encode(opKP)
	AssertNoError(err, t)
	opPub, _ := opKP.PublicKey()
	opSignedClaim, err := DecodeWithKey(opSignedTok, opPub)
	AssertNoError(err, t)
	if _, err := opSignedClaim.(*AccountClaims).VerifySuccession(opID, now); err == nil {
		t.Fatal("expected non-self-signed account JWT to fail VerifySuccession")
	}

	// 7. Wrong audience at enrollment fails VerifySuccession.
	csr := NewAccountClaims(newNPub)
	csr.Predecessors = []AccountPredecessor{{Account: oldAPub, Token: validSCTok}}
	csrTok, err := csr.Encode(newN)
	AssertNoError(err, t)
	csrDec, err := DecodeAccountClaims(csrTok)
	AssertNoError(err, t)
	if _, err := csrDec.VerifySuccession(otherOpID, now); err == nil {
		t.Fatal("expected wrong operator audience to fail VerifySuccession")
	}
	// Expired at enrollment time fails VerifySuccession.
	if _, err := csrDec.VerifySuccession(opID, now.Add(2*time.Hour)); err == nil {
		t.Fatal("expected expired consent token to fail VerifySuccession")
	}

	// 8. Scoped signing key entry for predecessor A fails Account.Validate.
	acScopedPred := NewAccountClaims(newNPub)
	acScopedPred.Predecessors = []AccountPredecessor{{Account: oldAPub, Token: validSCTok, LinkedAt: now.Unix()}}
	badScope := NewUserScope()
	badScope.Key = oldAPub
	badScope.Role = "bad"
	acScopedPred.SigningKeys.AddScopedSigner(badScope)
	vr := CreateValidationResults()
	acScopedPred.Validate(vr)
	AssertTrue(vr.IsBlocking(false), t)

	// 9. Cycle (A -> N -> A) and chain exceeding MaxPredecessorChain rejected.
	acCycle := NewAccountClaims(newNPub)
	acCycle.Predecessors = []AccountPredecessor{
		{Account: oldAPub, Token: validSCTok},
		{Account: newNID, Token: validSCTok},
	}
	if _, err := acCycle.VerifySuccessionChain(); err == nil {
		t.Fatal("expected cycle in predecessor chain to fail")
	}
	acTooLong := NewAccountClaims(newNPub)
	for i := 0; i < MaxPredecessorChain+1; i++ {
		acTooLong.Predecessors = append(acTooLong.Predecessors, AccountPredecessor{Account: oldAPub, Token: validSCTok})
	}
	if _, err := acTooLong.VerifySuccessionChain(); err == nil || !strings.Contains(err.Error(), "exceeds maximum") {
		t.Fatalf("expected oversized predecessor chain error, got: %v", err)
	}

	// 10. Legacy v1 "ed25519" header on succession token rejected.
	v1Hdr := encodeToString([]byte(`{"typ":"jwt","alg":"ed25519"}`))
	parts := strings.Split(validSCTok, ".")
	v1Sig, err := oldA.Sign([]byte(parts[1]))
	AssertNoError(err, t)
	v1Tok := v1Hdr + "." + parts[1] + "." + encodeToString(v1Sig)
	if _, err := DecodeSuccessionClaims(v1Tok); err == nil {
		t.Fatal("expected legacy v1 ed25519 header on succession token to be rejected")
	}

	// 11. Scoped signing key for predecessor rejected on Encode (not just Validate).
	if _, err := acScopedPred.Encode(opKP); err == nil {
		t.Fatal("expected scoped predecessor signing key to fail AccountClaims.Encode")
	}

	// 12. Operator-signed Account JWT missing LinkedAt rejected on Encode, Validate, and DecodeWithKey.
	acNoLinkedAt := NewAccountClaims(newNPub)
	acNoLinkedAt.Predecessors = []AccountPredecessor{{Account: oldAPub, Token: validSCTok}}
	if _, err := acNoLinkedAt.Encode(opKP); err == nil {
		t.Fatal("expected operator-signed account JWT without LinkedAt to fail Encode")
	}
	acNoLinkedAt.Issuer = opID
	vrNoLA := CreateValidationResults()
	acNoLinkedAt.Validate(vrNoLA)
	AssertTrue(vrNoLA.IsBlocking(false), t)

	// Manually sign an Account JWT with a forged predecessor token and verify DecodeWithKey rejects it (Sanjay H1).
	forgedPredecessorPayload, err := json.Marshal(map[string]any{
		"jti": "FORGEDPRED",
		"iat": now.Unix(),
		"iss": opID,
		"sub": newNID,
		"nats": map[string]any{
			"public_key": newNPub,
			"predecessors": []map[string]any{
				{"account": oldAPub, "token": validSCTok + "A", "linked_at": now.Unix()},
			},
			"type":    "account",
			"version": 2,
		},
	})
	AssertNoError(err, t)
	pqHdr := encodeToString([]byte(`{"typ":"JWT","alg":"ML-DSA-44"}`))
	forgedPayEnc := encodeToString(forgedPredecessorPayload)
	forgedSig, err := opKP.Sign([]byte(pqHdr + "." + forgedPayEnc))
	AssertNoError(err, t)
	if _, err := DecodeWithKey(pqHdr+"."+forgedPayEnc+"."+encodeToString(forgedSig), opPub); err == nil {
		t.Fatal("expected DecodeWithKey to reject Account JWT containing forged predecessor token")
	}
	// Also reject an Operator-signed Account JWT missing LinkedAt at DecodeWithKey time.
	missingLAPayload, err := json.Marshal(map[string]any{
		"jti": "MISSINGLA",
		"iat": now.Unix(),
		"iss": opID,
		"sub": newNID,
		"nats": map[string]any{
			"public_key": newNPub,
			"predecessors": []map[string]any{
				{"account": oldAPub, "token": validSCTok},
			},
			"type":    "account",
			"version": 2,
		},
	})
	AssertNoError(err, t)
	missingLAPayEnc := encodeToString(missingLAPayload)
	missingLASig, err := opKP.Sign([]byte(pqHdr + "." + missingLAPayEnc))
	AssertNoError(err, t)
	if _, err := DecodeWithKey(pqHdr+"."+missingLAPayEnc+"."+encodeToString(missingLASig), opPub); err == nil {
		t.Fatal("expected DecodeWithKey to reject Operator-signed Account JWT missing LinkedAt")
	}

	// 13. RFC 7519 §4.1.4 exclusive exp boundary (now == exp and LinkedAt == exp must fail).
	if _, err := csrDec.VerifySuccession(opID, time.Unix(validSC.Expires, 0)); err == nil {
		t.Fatal("expected VerifySuccession to reject now == exp")
	}
	if _, _, err := VerifySuccessionRequest(csrTok, opID, time.Unix(validSC.Expires, 0)); err == nil {
		t.Fatal("expected VerifySuccessionRequest to reject now == exp")
	}
	acAtExp := NewAccountClaims(newNPub)
	acAtExp.Predecessors = []AccountPredecessor{{Account: oldAPub, Token: validSCTok, LinkedAt: validSC.Expires}}
	if _, err := acAtExp.VerifySuccessionChain(); err == nil {
		t.Fatal("expected VerifySuccessionChain to reject LinkedAt == exp")
	}

	// 14. Forbidden issuer_account in SuccessionClaims JSON (top-level and under nats) rejected.
	edHdr := encodeToString([]byte(`{"typ":"JWT","alg":"ed25519-nkey"}`))
	for _, rawPayload := range []string{
		fmt.Sprintf(`{"jti":"BAD1","iat":%d,"iss":%q,"sub":%q,"aud":%q,"exp":%d,"issuer_account":%q,"nats":{"type":"succession","version":2}}`,
			now.Unix(), oldAPub, newNID, opID, now.Add(time.Hour).Unix(), oldAPub),
		fmt.Sprintf(`{"jti":"BAD2","iat":%d,"iss":%q,"sub":%q,"aud":%q,"exp":%d,"nats":{"issuer_account":%q,"type":"succession","version":2}}`,
			now.Unix(), oldAPub, newNID, opID, now.Add(time.Hour).Unix(), oldAPub),
	} {
		pEnc := encodeToString([]byte(rawPayload))
		sBytes, err := oldA.Sign([]byte(edHdr + "." + pEnc))
		AssertNoError(err, t)
		if _, err := DecodeSuccessionClaims(edHdr + "." + pEnc + "." + encodeToString(sBytes)); err == nil {
			t.Fatalf("expected SuccessionClaims with issuer_account to be rejected: %s", rawPayload)
		}
	}

	// 15. AccountClaims.DidSign rejects issuer == a.Subject when IssuerAccount names a foreign account.
	foreignAccKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	foreignAccID, _ := foreignAccKP.ID()
	uKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteUser, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	uPub, _ := uKP.PublicKey()
	ucForeign := NewUserClaims(uPub)
	ucForeign.Issuer = newNID
	ucForeign.IssuerAccount = foreignAccID
	AssertFalse(opSignedClaim.(*AccountClaims).DidSign(ucForeign), t)

	// 16. Multi-hop VerifySuccessionRequest, VerifySuccessionRequestFrom, and VerifySuccessionFrom.
	hop2KP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA65)
	AssertNoError(err, t)
	hop2Pub, _ := hop2KP.PublicKey()

	// Prior Operator-signed Account N carrying hop 0 (A -> N, linked at now).
	priorAC := opSignedClaim.(*AccountClaims)
	// Later (after hop 0's consent token has expired!), N rolls to M (hop 1: N -> M).
	later := now.Add(2 * time.Hour)
	scNtoM := NewSuccessionClaims(hop2Pub)
	scNtoM.Audience = opID
	scNtoM.Expires = later.Add(time.Hour).Unix()
	scNtoMTok, err := scNtoM.Encode(newN)
	AssertNoError(err, t)

	csrHop2 := NewAccountClaims(hop2Pub)
	csrHop2.Predecessors = []AccountPredecessor{
		{Account: oldAPub, Token: validSCTok, LinkedAt: now.Unix()},
		{Account: newNID, Token: scNtoMTok},
	}
	csrHop2Tok, err := csrHop2.Encode(hop2KP)
	AssertNoError(err, t)
	csrHop2Dec, err := DecodeAccountClaims(csrHop2Tok)
	AssertNoError(err, t)

	// VerifySuccessionRequest (initial single-hop) rejects multi-hop CSR with expired hop 0.
	if _, _, err := VerifySuccessionRequest(csrHop2Tok, opID, later); err == nil {
		t.Fatal("expected VerifySuccessionRequest to reject multi-hop CSR without prior AccountClaims")
	}
	// VerifySuccession rejects expired hop 0 even if LinkedAt is set in the CSR.
	if _, err := csrHop2Dec.VerifySuccession(opID, later); err == nil {
		t.Fatal("expected VerifySuccession to reject expired hop 0")
	}
	// VerifySuccessionRequestFrom anchors hop 0 to priorAC and verifies live hop 1 cleanly!
	reqAC, chain, err := VerifySuccessionRequestFrom(csrHop2Tok, priorAC, opID, later)
	AssertNoError(err, t)
	AssertEquals(2, len(chain), t)
	AssertEquals(csrHop2Dec.Subject, reqAC.Subject, t)
	// VerifySuccessionFrom also works on an already-verified self-signed CSR.
	chainFrom, err := csrHop2Dec.VerifySuccessionFrom(priorAC, opID, later)
	AssertNoError(err, t)
	AssertEquals(2, len(chainFrom), t)

	// Tampering with prior hop's LinkedAt in the CSR must fail VerifySuccessionRequestFrom.
	csrTampered := NewAccountClaims(hop2Pub)
	csrTampered.Predecessors = []AccountPredecessor{
		{Account: oldAPub, Token: validSCTok, LinkedAt: now.Unix() + 1},
		{Account: newNID, Token: scNtoMTok},
	}
	csrTamperedTok, err := csrTampered.Encode(hop2KP)
	AssertNoError(err, t)
	if _, _, err := VerifySuccessionRequestFrom(csrTamperedTok, priorAC, opID, later); err == nil {
		t.Fatal("expected VerifySuccessionRequestFrom to reject tampered prior LinkedAt")
	}

	// Foreign audience on hop 0 must be rejected by VerifySuccession even when hop 1 has valid audience.
	scForeignHop0 := NewSuccessionClaims(newNPub)
	scForeignHop0.Audience = otherOpID
	scForeignHop0.Expires = later.Add(time.Hour).Unix()
	scForeignHop0Tok, err := scForeignHop0.Encode(oldA)
	AssertNoError(err, t)
	csrForeignHop0 := NewAccountClaims(hop2Pub)
	csrForeignHop0.Predecessors = []AccountPredecessor{
		{Account: oldAPub, Token: scForeignHop0Tok, LinkedAt: now.Unix()},
		{Account: newNID, Token: scNtoMTok},
	}
	csrForeignHop0Tok, err := csrForeignHop0.Encode(hop2KP)
	AssertNoError(err, t)
	csrForeignHop0Dec, err := DecodeAccountClaims(csrForeignHop0Tok)
	AssertNoError(err, t)
	if _, err := csrForeignHop0Dec.VerifySuccession(opID, later); err == nil {
		t.Fatal("expected VerifySuccession to reject foreign audience on hop 0")
	}
}

func TestAccountPredecessorAuthExpires(t *testing.T) {
	opKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	opID, _ := opKP.ID()
	opPub, _ := opKP.PublicKey()

	oldA := createAccountNKey(t)
	oldAPub := publicKey(oldA, t)
	newN, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	newNPub, _ := newN.PublicKey()

	past := time.Now().UTC().Add(-48 * time.Hour)
	sc := NewSuccessionClaims(newNPub)
	sc.Audience = opID
	sc.NotBefore = past.Add(-time.Hour).Unix()
	sc.Expires = past.Add(2 * time.Hour).Unix()
	scTok, err := sc.Encode(oldA)
	AssertNoError(err, t)

	// 1. AuthExpires in the past (still > LinkedAt) MUST still validate and decode cleanly
	// so AccountClaims never becomes invalid at cutover.
	ac := NewAccountClaims(newNPub)
	ac.Predecessors = []AccountPredecessor{
		{
			Account:     oldAPub,
			Token:       scTok,
			LinkedAt:    past.Unix(),
			AuthExpires: past.Add(24 * time.Hour).Unix(),
		},
	}
	tok, err := ac.Encode(opKP)
	AssertNoError(err, t)
	dec, err := DecodeWithKey(tok, opPub)
	AssertNoError(err, t)
	decAC := dec.(*AccountClaims)
	AssertEquals(past.Add(24*time.Hour).Unix(), decAC.Predecessors[0].AuthExpires, t)
	vr := CreateValidationResults()
	decAC.Validate(vr)
	AssertTrue(vr.IsEmpty(), t)

	// 2. Negative AuthExpires rejected.
	acNeg := NewAccountClaims(newNPub)
	acNeg.Predecessors = []AccountPredecessor{
		{Account: oldAPub, Token: scTok, LinkedAt: past.Unix(), AuthExpires: -1},
	}
	if _, err := acNeg.Encode(opKP); err == nil {
		t.Fatal("expected negative auth_expires to be rejected")
	}

	// 3. AuthExpires <= LinkedAt rejected.
	acEq := NewAccountClaims(newNPub)
	acEq.Predecessors = []AccountPredecessor{
		{Account: oldAPub, Token: scTok, LinkedAt: past.Unix(), AuthExpires: past.Unix()},
	}
	if _, err := acEq.Encode(opKP); err == nil {
		t.Fatal("expected auth_expires == linked_at to be rejected")
	}
	acBefore := NewAccountClaims(newNPub)
	acBefore.Predecessors = []AccountPredecessor{
		{Account: oldAPub, Token: scTok, LinkedAt: past.Unix(), AuthExpires: past.Unix() - 10},
	}
	if _, err := acBefore.Encode(opKP); err == nil {
		t.Fatal("expected auth_expires < linked_at to be rejected")
	}

	// 4. Multi-hop VerifySuccessionFrom preserves prior AuthExpires and rejects tampering.
	hop2, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA65)
	AssertNoError(err, t)
	hop2Pub, _ := hop2.PublicKey()
	now := time.Now().UTC()
	sc2 := NewSuccessionClaims(hop2Pub)
	sc2.Audience = opID
	sc2.Expires = now.Add(time.Hour).Unix()
	sc2Tok, err := sc2.Encode(newN)
	AssertNoError(err, t)

	csrHop2 := NewAccountClaims(hop2Pub)
	csrHop2.Predecessors = []AccountPredecessor{
		decAC.Predecessors[0],
		{Account: decAC.Subject, Token: sc2Tok},
	}
	csrTok, err := csrHop2.Encode(hop2)
	AssertNoError(err, t)
	_, _, err = VerifySuccessionRequestFrom(csrTok, decAC, opID, now)
	AssertNoError(err, t)

	// Tampering with prior AuthExpires must fail VerifySuccessionRequestFrom.
	csrTampered := NewAccountClaims(hop2Pub)
	tampered := decAC.Predecessors[0]
	tampered.AuthExpires += 3600
	csrTampered.Predecessors = []AccountPredecessor{
		tampered,
		{Account: decAC.Subject, Token: sc2Tok},
	}
	tamperedTok, err := csrTampered.Encode(hop2)
	AssertNoError(err, t)
	if _, _, err := VerifySuccessionRequestFrom(tamperedTok, decAC, opID, now); err == nil {
		t.Fatal("expected VerifySuccessionRequestFrom to reject tampered prior AuthExpires")
	}
}
