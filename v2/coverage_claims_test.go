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
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nkeys"
)

func TestAccountClaimsCoverage(t *testing.T) {
	// JetStreamLimits.IsUnlimited with negative workaround values
	jsLim := JetStreamLimits{
		MemoryStorage:        NoLimit,
		DiskStorage:          NoLimit,
		Streams:              NoLimit,
		Consumer:             NoLimit,
		MemoryMaxStreamBytes: NoLimit,
		DiskMaxStreamBytes:   NoLimit,
		MaxAckPending:        NoLimit,
	}
	AssertTrue(jsLim.IsUnlimited(), t)
	jsLim.MaxBytesRequired = true
	AssertFalse(jsLim.IsUnlimited(), t)

	// OperatorLimits.IsJSEnabled (tiered enabled/disabled), IsUnlimited, Validate blank tier
	opLim := OperatorLimits{
		NatsLimits:    NatsLimits{NoLimit, NoLimit, NoLimit},
		AccountLimits: AccountLimits{NoLimit, NoLimit, true, false, NoLimit, NoLimit},
		JetStreamLimits: JetStreamLimits{
			MemoryStorage: NoLimit, DiskStorage: NoLimit, Streams: NoLimit, Consumer: NoLimit,
		},
	}
	AssertTrue(opLim.IsUnlimited(), t)
	AssertTrue(opLim.IsJSEnabled(), t)

	tieredDisabled := OperatorLimits{
		JetStreamTieredLimits: JetStreamTieredLimits{
			"R1": {MemoryStorage: 0, DiskStorage: 0},
		},
	}
	AssertFalse(tieredDisabled.IsJSEnabled(), t)
	tieredEnabled := OperatorLimits{
		JetStreamTieredLimits: JetStreamTieredLimits{
			"R1": {MemoryStorage: 1024},
		},
	}
	AssertTrue(tieredEnabled.IsJSEnabled(), t)

	vr := CreateValidationResults()
	blankTier := OperatorLimits{
		JetStreamTieredLimits: JetStreamTieredLimits{
			"": {MemoryStorage: 1024},
		},
	}
	blankTier.Validate(vr)
	AssertTrue(vr.IsBlocking(false), t)

	// Account.Validate: imports limit exceeded and invalid ClusterTraffic
	opKP := createOperatorNKey(t)
	accKP := createAccountNKey(t)
	accPub := publicKey(accKP, t)
	otherAccKP := createAccountNKey(t)
	otherAccPub := publicKey(otherAccKP, t)

	ac := NewAccountClaims(accPub)
	ac.Limits.Imports = 1
	ac.Imports.Add(
		&Import{Name: "i1", Subject: "a", Account: otherAccPub, Type: Stream},
		&Import{Name: "i2", Subject: "b", Account: otherAccPub, Type: Stream},
	)
	ac.ClusterTraffic = "invalid"
	vr = CreateValidationResults()
	ac.Validate(vr)
	AssertTrue(vr.IsBlocking(false), t)

	// PQ self-signed account auto-populates PublicKey when constructed from ID
	pqOpKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	pqOpID, _ := pqOpKP.ID()
	pqOpPub, _ := pqOpKP.PublicKey()

	pqAccKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	pqAccID, _ := pqAccKP.ID()
	pqAccPub, _ := pqAccKP.PublicKey()

	pqUsrKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteUser, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	pqUsrID, _ := pqUsrKP.ID()
	pqUsrPub, _ := pqUsrKP.PublicKey()

	acPQSelf := NewAccountClaims(pqAccID)
	AssertEquals("", acPQSelf.PublicKey, t)
	tokSelf, err := acPQSelf.Encode(pqAccKP)
	AssertNoError(err, t)
	AssertEquals(pqAccPub, acPQSelf.PublicKey, t)
	decSelf, err := DecodeAccountClaims(tokSelf)
	AssertNoError(err, t)
	AssertEquals(pqAccID, decSelf.Subject, t)

	// Classical account clears redundant PublicKey == Subject and normalizes AuthUsers / AllowedAccounts
	acNorm := NewAccountClaims(accPub)
	acNorm.PublicKey = accPub
	acNorm.Authorization.AuthUsers.Add(pqUsrPub)
	acNorm.Authorization.AllowedAccounts.Add(pqAccPub, AnyAccount)
	_, err = acNorm.Encode(opKP)
	AssertNoError(err, t)
	AssertEquals("", acNorm.PublicKey, t)
	AssertTrue(acNorm.Authorization.AuthUsers.Contains(pqUsrID), t)
	AssertTrue(acNorm.Authorization.AllowedAccounts.Contains(pqAccID), t)
	AssertTrue(acNorm.Authorization.AllowedAccounts.Contains(AnyAccount), t)

	// EncodeWithSigner error branches
	acBadPub := NewAccountClaims(accPub)
	acBadPub.PublicKey = pqAccPub
	_, err = acBadPub.Encode(opKP)
	AssertError(err, t)

	acBadScope := NewAccountClaims(accPub)
	us := NewUserScope()
	us.Key = otherAccPub
	acBadScope.SigningKeys[accPub] = us
	_, err = acBadScope.Encode(opKP)
	AssertError(err, t)

	acBadPQSK := NewAccountClaims(pqAccPub)
	acBadPQSK.SigningKeys.Add(pqOpPub) // operator PQ key in account signing keys
	_, err = acBadPQSK.Encode(pqOpKP)
	AssertError(err, t)

	acClassicPred := NewAccountClaims(accPub)
	acClassicPred.Predecessors = []AccountPredecessor{{Account: otherAccPub, Token: "tok"}}
	_, err = acClassicPred.Encode(opKP)
	AssertError(err, t)

	// DecodeAccountClaims with wrong claim type
	opTok, err := NewOperatorClaims(publicKey(opKP, t)).Encode(opKP)
	AssertNoError(err, t)
	_, err = DecodeAccountClaims(opTok)
	AssertError(err, t)

	// AccountClaims.Validate PQ / monotonic / predecessor error branches
	vr = CreateValidationResults()
	acVal := &AccountClaims{
		ClaimsData: ClaimsData{Subject: pqAccID, Issuer: publicKey(opKP, t)},
		Account: Account{
			Predecessors: []AccountPredecessor{{Account: accPub, Token: "bad"}},
		},
	}
	acVal.Validate(vr)
	AssertTrue(vr.IsBlocking(false), t)

	vr = CreateValidationResults()
	acClassicVal := &AccountClaims{
		ClaimsData: ClaimsData{Subject: accPub, Issuer: publicKey(opKP, t)},
		Account: Account{
			SigningKeys:  SigningKeys{pqAccPub: nil},
			Predecessors: []AccountPredecessor{{Account: otherAccPub, Token: "bad"}},
		},
	}
	acClassicVal.Validate(vr)
	AssertTrue(vr.IsBlocking(false), t)

	// SubjectPublicKey, ResolveKey, CanonicalAccountID, isPredecessor, HasAccountID edge cases
	var nilAC *AccountClaims
	AssertEquals("", nilAC.CanonicalAccountID(), t)
	AssertFalse(nilAC.isPredecessor(accPub), t)
	AssertFalse(nilAC.HasAccountID(accPub), t)
	_, ok := nilAC.ResolveKey(accPub)
	AssertFalse(ok, t)

	acNoPub := &AccountClaims{ClaimsData: ClaimsData{Subject: pqAccID}}
	AssertEquals("", acNoPub.SubjectPublicKey(), t)
	_, ok = acNoPub.ResolveKey(pqAccID)
	AssertFalse(ok, t)
	_, ok = acNoPub.ResolveKey("")
	AssertFalse(ok, t)
	AssertEquals(pqAccID, acNoPub.CanonicalAccountID(), t)
	AssertFalse(acNoPub.isPredecessor(""), t)
	AssertFalse(acNoPub.HasAccountID(""), t)

	// DidSign nil claim & OperatorClaims (non-issuer-account claim type signed by other key)
	AssertFalse(acNorm.DidSign(nil), t)
	opClaim := NewOperatorClaims(publicKey(opKP, t))
	AssertFalse(acNorm.DidSign(opClaim), t)

	// Revoke & IsClaimRevoked edge cases
	acNorm.Revoke(pqUsrID)
	AssertTrue(acNorm.IsClaimRevoked(nil), t)
	AssertTrue(acNorm.IsClaimRevoked(&UserClaims{}), t)
	AssertTrue(acNorm.IsClaimRevoked(&UserClaims{ClaimsData: ClaimsData{Subject: pqUsrID}}), t)

	// VerifySuccession* edge cases
	now := time.Now().UTC()
	sc := NewSuccessionClaims(pqAccID)
	sc.Audience = pqOpID
	sc.NotBefore = now.Add(-10 * time.Minute).Unix()
	sc.Expires = now.Add(time.Hour).Unix()
	scTok, err := sc.Encode(accKP)
	AssertNoError(err, t)

	// verifySuccessionChain nil/empty and error paths
	scs, err := nilAC.verifySuccessionChain(true)
	AssertNoError(err, t)
	AssertTrue(scs == nil, t)

	_, err = (&AccountClaims{
		ClaimsData: ClaimsData{Subject: accPub},
		Account:    Account{Predecessors: []AccountPredecessor{{Account: otherAccPub, Token: scTok}}},
	}).verifySuccessionChain(false)
	AssertError(err, t)

	_, err = (&AccountClaims{
		ClaimsData: ClaimsData{Subject: pqAccID},
		Account:    Account{Predecessors: []AccountPredecessor{{Account: "not-valid-id", Token: scTok}}},
	}).verifySuccessionChain(false)
	AssertError(err, t)

	_, err = (&AccountClaims{
		ClaimsData: ClaimsData{Subject: pqAccID},
		Account: Account{Predecessors: []AccountPredecessor{
			{Account: accPub, Token: scTok, LinkedAt: now.Unix()},
			{Account: accPub, Token: scTok, LinkedAt: now.Unix()},
		}},
	}).verifySuccessionChain(false)
	AssertError(err, t)

	// Subject mismatch in chain
	pqAcc2, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	pqAcc2ID, _ := pqAcc2.ID()
	pqAcc2Pub, _ := pqAcc2.PublicKey()
	_, err = (&AccountClaims{
		ClaimsData: ClaimsData{Subject: pqAcc2ID},
		Account:    Account{Predecessors: []AccountPredecessor{{Account: accPub, Token: scTok}}},
	}).verifySuccessionChain(false)
	AssertError(err, t)

	// Negative linked_at and linked_at < nbf
	_, err = (&AccountClaims{
		ClaimsData: ClaimsData{Subject: pqAccID},
		Account:    Account{Predecessors: []AccountPredecessor{{Account: accPub, Token: scTok, LinkedAt: -1}}},
	}).verifySuccessionChain(false)
	AssertError(err, t)

	_, err = (&AccountClaims{
		ClaimsData: ClaimsData{Subject: pqAccID},
		Account:    Account{Predecessors: []AccountPredecessor{{Account: accPub, Token: scTok, LinkedAt: now.Add(-time.Hour).Unix()}}},
	}).verifySuccessionChain(false)
	AssertError(err, t)

	// Non-monotonic linked_at across 2-hop chain
	sc2 := NewSuccessionClaims(pqAcc2ID)
	sc2.Audience = pqOpID
	sc2.NotBefore = now.Add(-10 * time.Minute).Unix()
	sc2.Expires = now.Add(time.Hour).Unix()
	sc2Tok, err := sc2.Encode(pqAccKP)
	AssertNoError(err, t)

	_, err = (&AccountClaims{
		ClaimsData: ClaimsData{Subject: pqAcc2ID},
		Account: Account{Predecessors: []AccountPredecessor{
			{Account: accPub, Token: scTok, LinkedAt: now.Unix()},
			{Account: pqAccID, Token: sc2Tok, LinkedAt: now.Add(-time.Minute).Unix()},
		}},
	}).verifySuccessionChain(true)
	AssertError(err, t)

	// VerifySuccessionRequest & VerifySuccessionRequestFrom error paths
	_, _, err = VerifySuccessionRequest("bad.token", pqOpID, now)
	AssertError(err, t)
	_, _, err = VerifySuccessionRequest(opTok, pqOpID, now)
	AssertError(err, t)

	csrAC := NewAccountClaims(pqAccPub)
	csrAC.Predecessors = []AccountPredecessor{{Account: accPub, Token: scTok}}
	csrTok, err := csrAC.Encode(pqAccKP)
	AssertNoError(err, t)
	gotAC, gotSCs, err := VerifySuccessionRequest(csrTok, pqOpID, now)
	AssertNoError(err, t)
	AssertEquals(pqAccID, gotAC.Subject, t)
	AssertEquals(1, len(gotSCs), t)

	_, _, err = VerifySuccessionRequestFrom("bad.token", nil, pqOpID, now)
	AssertError(err, t)
	_, _, err = VerifySuccessionRequestFrom(opTok, nil, pqOpID, now)
	AssertError(err, t)

	// VerifySuccession error paths: nil/empty, bad audience, chain error, not yet valid
	_, err = nilAC.VerifySuccession(pqOpID, now)
	AssertError(err, t)
	_, err = gotAC.VerifySuccession("bad-op", now)
	AssertError(err, t)
	_, err = gotAC.VerifySuccession(pqOpID, now.Add(-20*time.Minute))
	AssertError(err, t)

	badChainSelf := &AccountClaims{
		ClaimsData: ClaimsData{Subject: pqAccID, Issuer: pqAccID},
		Account:    Account{Predecessors: []AccountPredecessor{{Account: accPub, Token: "bad"}}},
	}
	_, err = badChainSelf.VerifySuccession(pqOpID, now)
	AssertError(err, t)

	// VerifySuccessionFrom error paths
	priorAC := NewAccountClaims(pqAccPub)
	priorAC.Predecessors = []AccountPredecessor{{Account: accPub, Token: scTok, LinkedAt: now.Unix()}}
	_, err = priorAC.Encode(pqOpKP)
	AssertNoError(err, t)

	csr2 := NewAccountClaims(pqAcc2Pub)
	csr2.Predecessors = []AccountPredecessor{
		{Account: accPub, Token: scTok, LinkedAt: now.Unix()},
		{Account: pqAccID, Token: sc2Tok},
	}
	csr2Tok, err := csr2.Encode(pqAcc2)
	AssertNoError(err, t)
	decCSR2, err := DecodeAccountClaims(csr2Tok)
	AssertNoError(err, t)

	_, err = decCSR2.VerifySuccessionFrom(nil, pqOpID, now)
	AssertError(err, t)
	_, err = nilAC.VerifySuccessionFrom(priorAC, pqOpID, now)
	AssertError(err, t)
	_, err = priorAC.VerifySuccessionFrom(priorAC, pqOpID, now) // not self-signed
	AssertError(err, t)
	_, err = decCSR2.VerifySuccessionFrom(priorAC, "bad-op", now)
	AssertError(err, t)

	// Length mismatch
	_, err = gotAC.VerifySuccessionFrom(priorAC, pqOpID, now)
	AssertError(err, t)

	// Newest predecessor account mismatch
	wrongPrior := NewAccountClaims(otherAccPub)
	wrongPrior.Predecessors = priorAC.Predecessors
	_, err = decCSR2.VerifySuccessionFrom(wrongPrior, pqOpID, now)
	AssertError(err, t)

	// Wrong audience, nbf, expired on VerifySuccessionFrom
	pqOp2, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	pqOp2ID, _ := pqOp2.ID()
	_, err = decCSR2.VerifySuccessionFrom(priorAC, pqOp2ID, now)
	AssertError(err, t)
	_, err = decCSR2.VerifySuccessionFrom(priorAC, pqOpID, now.Add(-20*time.Minute))
	AssertError(err, t)
	_, err = decCSR2.VerifySuccessionFrom(priorAC, pqOpID, now.Add(2*time.Hour))
	AssertError(err, t)

	// VerifySuccessionFrom chain failure
	badChainCSR2 := &AccountClaims{
		ClaimsData: ClaimsData{Subject: pqAcc2ID, Issuer: pqAcc2ID},
		Account: Account{Predecessors: []AccountPredecessor{
			{Account: accPub, Token: scTok, LinkedAt: now.Unix()},
			{Account: pqAccID, Token: "bad"},
		}},
	}
	_, err = badChainCSR2.VerifySuccessionFrom(priorAC, pqOpID, now)
	AssertError(err, t)

	// VerifySuccessionAtCutoff chain error
	AssertError(badChainSelf.VerifySuccessionAtCutoff(now), t)
}

func TestOperatorClaimsCoverage(t *testing.T) {
	// ParseServerVersion bad update segment
	_, _, _, err := ParseServerVersion("2.10.abc")
	AssertError(err, t)

	// ValidateOperatorServiceURL empty, parse error, ws, wss
	AssertNoError(ValidateOperatorServiceURL(""), t)
	AssertError(ValidateOperatorServiceURL("://bad-url"), t)
	AssertNoError(ValidateOperatorServiceURL("ws://localhost:8080"), t)
	AssertNoError(ValidateOperatorServiceURL("wss://localhost:8443"), t)

	// Operator.Validate bad account server URL (unparseable), bad service URL, invalid signing key
	opKP := createOperatorNKey(t)
	opPub := publicKey(opKP, t)
	pqOpKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	pqOpID, _ := pqOpKP.ID()
	pqOpPub, _ := pqOpKP.PublicKey()
	pqAccKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	pqAccPub, _ := pqAccKP.PublicKey()

	oc := NewOperatorClaims(opPub)
	oc.AccountServerURL = "://bad-url"
	oc.OperatorServiceURLs.Add("http://unsupported:4222")
	oc.SigningKeys.Add("not-a-key")
	vr := CreateValidationResults()
	oc.Validate(vr)
	AssertTrue(vr.IsBlocking(false), t)

	// SubjectPublicKey, HasSigningKey, ResolveKey, DidSign edge cases
	var nilOC *OperatorClaims
	AssertFalse(nilOC.HasSigningKey(opPub), t)
	_, ok := nilOC.ResolveKey(opPub)
	AssertFalse(ok, t)

	ocNoPub := &OperatorClaims{ClaimsData: ClaimsData{Subject: pqOpID}}
	AssertEquals("", ocNoPub.SubjectPublicKey(), t)
	_, ok = ocNoPub.ResolveKey(pqOpID)
	AssertFalse(ok, t)
	AssertFalse(ocNoPub.HasSigningKey(""), t)
	AssertFalse(ocNoPub.DidSign(nil), t)

	// EncodeWithSigner: classical clears PublicKey == Subject; invalid pubkey; classical signer on PQ op; bad PQ SK
	ocClassic := NewOperatorClaims(opPub)
	ocClassic.PublicKey = opPub
	_, err = ocClassic.Encode(opKP)
	AssertNoError(err, t)
	AssertEquals("", ocClassic.PublicKey, t)

	ocBadPub := NewOperatorClaims(opPub)
	ocBadPub.PublicKey = pqOpPub
	_, err = ocBadPub.Encode(opKP)
	AssertError(err, t)

	ocPQ := NewOperatorClaims(pqOpPub)
	_, err = ocPQ.Encode(opKP)
	AssertTrue(errors.Is(err, ErrAlgorithmMismatch), t)

	ocPQBadSK := NewOperatorClaims(pqOpPub)
	ocPQBadSK.SigningKeys.Add(pqAccPub)
	_, err = ocPQBadSK.Encode(pqOpKP)
	AssertError(err, t)

	// DecodeOperatorClaims wrong type
	accKP := createAccountNKey(t)
	accTok, err := NewAccountClaims(publicKey(accKP, t)).Encode(opKP)
	AssertNoError(err, t)
	_, err = DecodeOperatorClaims(accTok)
	AssertError(err, t)

	// OperatorClaims.Validate PQ / monotonic branches
	vr = CreateValidationResults()
	(&OperatorClaims{
		ClaimsData: ClaimsData{Subject: pqOpID, Issuer: opPub},
	}).Validate(vr)
	AssertTrue(vr.IsBlocking(false), t)

	vr = CreateValidationResults()
	(&OperatorClaims{
		ClaimsData: ClaimsData{Subject: opPub, Issuer: opPub},
		Operator:   Operator{SigningKeys: StringList{pqOpPub}},
	}).Validate(vr)
	AssertTrue(vr.IsBlocking(false), t)
}

func TestAuthorizationClaimsCoverage(t *testing.T) {
	AssertTrue(NewAuthorizationRequestClaims("") == nil, t)
	AssertTrue(NewAuthorizationResponseClaims("") == nil, t)

	srvKP := createServerNKey(t)
	srvPub := publicKey(srvKP, t)
	srvKP2 := createServerNKey(t)
	srvPub2 := publicKey(srvKP2, t)
	usrKP := createUserNKey(t)
	usrPub := publicKey(usrKP, t)
	accKP := createAccountNKey(t)

	pqSrvKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteServer, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	pqSrvID, _ := pqSrvKP.ID()
	pqSrvPub, _ := pqSrvKP.PublicKey()
	pqSrvKP2, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteServer, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	pqSrvPub2, _ := pqSrvKP2.PublicKey()

	// AuthorizationRequestClaims.Validate error branches
	req := NewAuthorizationRequestClaims(srvPub)
	req.UserNkey = usrPub
	req.Server.ID = "bad-server-id"
	req.Server.XKey = "bad-xkey"
	vr := CreateValidationResults()
	req.Validate(vr)
	AssertTrue(vr.IsBlocking(false), t)

	// Server.ID != Issuer
	req2 := NewAuthorizationRequestClaims(srvPub)
	req2.UserNkey = usrPub
	req2.Issuer = srvPub
	req2.Server.ID = srvPub2
	vr = CreateValidationResults()
	req2.Validate(vr)
	AssertTrue(vr.IsBlocking(false), t)

	// Server.PublicKey with targetID from Server.ID (mismatched) and without targetID (invalid)
	req3 := NewAuthorizationRequestClaims(srvPub)
	req3.UserNkey = usrPub
	req3.Server.ID = pqSrvID
	req3.Server.PublicKey = pqSrvPub2
	vr = CreateValidationResults()
	req3.Validate(vr)
	AssertTrue(vr.IsBlocking(false), t)

	req4 := NewAuthorizationRequestClaims(srvPub)
	req4.UserNkey = usrPub
	req4.Server.PublicKey = "not-a-server-key"
	vr = CreateValidationResults()
	req4.Validate(vr)
	AssertTrue(vr.IsBlocking(false), t)

	// PQ issuer missing Server.ID match and missing Server.PublicKey
	req5 := NewAuthorizationRequestClaims(pqSrvID)
	req5.UserNkey = usrPub
	req5.Issuer = pqSrvID
	vr = CreateValidationResults()
	req5.Validate(vr)
	AssertTrue(vr.IsBlocking(false), t)

	// EncodeWithSigner PQ mismatched Server.PublicKey, classical Server.PublicKey == serverID clearing & mismatch
	reqPQBad := NewAuthorizationRequestClaims(pqSrvID)
	reqPQBad.UserNkey = usrPub
	reqPQBad.Server.PublicKey = pqSrvPub2
	_, err = reqPQBad.Encode(pqSrvKP)
	AssertError(err, t)

	reqClassic := NewAuthorizationRequestClaims(srvPub)
	reqClassic.UserNkey = usrPub
	reqClassic.Server.PublicKey = srvPub
	reqTok, err := reqClassic.Encode(srvKP)
	AssertNoError(err, t)
	AssertEquals("", reqClassic.Server.PublicKey, t)
	AssertTrue(reqClassic.Payload() != nil, t)

	reqClassicBad := NewAuthorizationRequestClaims(srvPub)
	reqClassicBad.UserNkey = usrPub
	reqClassicBad.Server.PublicKey = pqSrvPub
	_, err = reqClassicBad.Encode(srvKP)
	AssertError(err, t)

	// DecodeAuthorizationRequestClaims / DecodeAuthorizationResponseClaims wrong claim type
	resp := NewAuthorizationResponseClaims(usrPub)
	resp.Audience = srvPub
	resp.Error = "denied"
	respTok, err := resp.Encode(accKP)
	AssertNoError(err, t)
	AssertTrue(resp.Payload() != nil, t)
	AssertTrue(strings.Contains(resp.String(), usrPub), t)

	_, err = DecodeAuthorizationRequestClaims(respTok)
	AssertError(err, t)
	_, err = DecodeAuthorizationResponseClaims(reqTok)
	AssertError(err, t)
}

func TestCredsUtilsCoverage(t *testing.T) {
	accKP := createAccountNKey(t)
	accPub := publicKey(accKP, t)
	usrKP := createUserNKey(t)
	usrPub := publicKey(usrKP, t)
	usrSeed, _ := usrKP.Seed()
	usrKP2 := createUserNKey(t)
	usrSeed2, _ := usrKP2.Seed()

	pqAccKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	pqUsrKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteUser, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	pqUsrPub, _ := pqUsrKP.PublicKey()
	pqUsrSeed, _ := pqUsrKP.Seed()
	pqUsrKP2, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteUser, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	pqUsrSeed2, _ := pqUsrKP2.Seed()

	// DecorateJWT errors: unparseable & tampered Ed25519 signature
	_, err = DecorateJWT("bad.jwt")
	AssertError(err, t)
	uTok, err := NewUserClaims(usrPub).Encode(accKP)
	AssertNoError(err, t)
	parts := strings.Split(uTok, ".")
	tampered := parts[0] + "." + parts[1] + "." + encodeToString(make([]byte, 64))
	_, err = DecorateJWT(tampered)
	AssertError(err, t)

	// DecorateSeed invalid prefix
	_, err = DecorateSeed([]byte("SNINVALIDSEED"))
	AssertError(err, t)

	// FormatUserConfig errors: bad jwt, tampered sig, invalid seed, mismatched seed, PQ mismatch
	_, err = FormatUserConfig("bad.jwt", usrSeed)
	AssertError(err, t)
	_, err = FormatUserConfig(tampered, usrSeed)
	AssertError(err, t)
	_, err = FormatUserConfig(uTok, []byte("SUINVALIDCHECKSUM"))
	AssertError(err, t)
	_, err = FormatUserConfig(uTok, usrSeed2)
	AssertError(err, t)

	pqUTok, err := NewUserClaims(pqUsrPub).Encode(pqAccKP)
	AssertNoError(err, t)
	_, err = FormatUserConfig(pqUTok, pqUsrSeed2)
	AssertError(err, t)
	_, err = FormatUserConfigWithKey(pqUTok, pqUsrSeed, "bad-key")
	AssertError(err, t)

	// formatUserConfigFromClaims non-user claim
	accTok, err := NewAccountClaims(accPub).Encode(accKP)
	AssertNoError(err, t)
	_, err = FormatUserConfig(accTok, usrSeed)
	AssertError(err, t)

	// ParseDecoratedNKey fallback 2-block PEM without "NKEY SEED" label, bad prefix, invalid seed
	twoBlock := "-----BEGIN BLOCK1-----\n" + uTok + "\n-----END BLOCK1-----\n" +
		"-----BEGIN BLOCK2-----\n" + string(usrSeed) + "\n-----END BLOCK2-----\n"
	kp, err := ParseDecoratedNKey([]byte(twoBlock))
	AssertNoError(err, t)
	kp.Wipe()

	twoBlockBadPrefix := "-----BEGIN BLOCK1-----\n" + uTok + "\n-----END BLOCK1-----\n" +
		"-----BEGIN BLOCK2-----\nNOTASEED\n-----END BLOCK2-----\n"
	_, err = ParseDecoratedNKey([]byte(twoBlockBadPrefix))
	AssertError(err, t)

	_, err = ParseDecoratedNKey([]byte("-----BEGIN USER NKEY SEED-----\nSUINVALIDSEED\n------END USER NKEY SEED------\n"))
	AssertError(err, t)

	_, err = ParseDecoratedUserNKey([]byte("no seed here"))
	AssertError(err, t)

	// IssueUserJWT error paths and custom name
	_, err = IssueUserJWT(accKP, usrPub, usrPub, "alice", time.Hour)
	AssertError(err, t)
	_, err = IssueUserJWT(accKP, accPub, accPub, "alice", time.Hour)
	AssertError(err, t)
	issued, err := IssueUserJWT(accKP, accPub, usrPub, "alice", time.Hour, "t1")
	AssertNoError(err, t)
	decIssued, err := DecodeUserClaims(issued)
	AssertNoError(err, t)
	AssertEquals("alice", decIssued.Name, t)
	// Wrong signing key type triggers encode error
	_, err = IssueUserJWT(usrKP, accPub, usrPub, "", 0)
	AssertError(err, t)
}

func TestExportsImportsSigningKeysTypesUserCoverage(t *testing.T) {
	// SamplingRate MarshalJSON / UnmarshalJSON
	sr := SamplingRate(50)
	b, err := json.Marshal(&sr)
	AssertNoError(err, t)
	AssertEquals("50", string(b), t)

	var sr2 SamplingRate
	AssertNoError(json.Unmarshal(b, &sr2), t)
	AssertEquals(SamplingRate(50), sr2, t)

	badSR := SamplingRate(150)
	_, err = json.Marshal(&badSR)
	AssertError(err, t)
	AssertError(sr2.UnmarshalJSON(nil), t)
	AssertError(sr2.UnmarshalJSON([]byte(`"not-a-number"`)), t)

	// Export nil validate, Revoke, IsClaimRevoked nil/empty, Exports nil element & HasExportContainingSubject
	var nilExp *Export
	vr := CreateValidationResults()
	nilExp.Validate(vr)
	AssertTrue(vr.IsBlocking(false), t)

	exp := &Export{Name: "s", Subject: "foo.>", Type: Stream}
	accKP := createAccountNKey(t)
	accPub := publicKey(accKP, t)
	exp.Revoke(accPub)
	AssertTrue(exp.IsClaimRevoked(nil), t)
	AssertTrue(exp.IsClaimRevoked(&ActivationClaims{}), t)

	exps := Exports{nil, exp}
	vr = CreateValidationResults()
	exps.Validate(vr)
	AssertTrue(vr.IsBlocking(false), t)

	expsValid := Exports{exp}
	AssertTrue(expsValid.HasExportContainingSubject("foo.bar"), t)
	AssertFalse(expsValid.HasExportContainingSubject("baz.bar"), t)

	// Imports edge cases: nil import, nil in slice, ValidateWithResolver with predecessors, non-activation tokens, type mismatch, service To
	var nilImp *Import
	vr = CreateValidationResults()
	nilImp.Validate(accPub, vr)
	AssertTrue(vr.IsBlocking(false), t)

	imps := Imports{nil}
	vr = CreateValidationResults()
	imps.Validate(accPub, vr)
	AssertTrue(vr.IsBlocking(false), t)

	opKP := createOperatorNKey(t)
	opTok, err := NewOperatorClaims(publicKey(opKP, t)).Encode(opKP)
	AssertNoError(err, t)
	pqAccKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	pqAccID, _ := pqAccKP.ID()
	pqAccPub, _ := pqAccKP.PublicKey()
	pqUsrKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteUser, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	pqUsrPub, _ := pqUsrKP.PublicKey()
	pqUsrTok, err := NewUserClaims(pqUsrPub).Encode(pqAccKP)
	AssertNoError(err, t)

	// Non-activation token verified with resolver, verified without resolver (Ed25519), unverified PQ
	impNonAct1 := &Import{Name: "i", Subject: "foo", Account: accPub, Type: Stream, Token: opTok}
	vr = CreateValidationResults()
	impNonAct1.Validate(accPub, vr)
	AssertTrue(vr.IsBlocking(false), t)

	vr = CreateValidationResults()
	impNonAct1.ValidateWithResolver(NewAccountClaims(accPub), func(id string) (string, bool) {
		return publicKey(opKP, t), true
	}, vr)
	AssertTrue(vr.IsBlocking(false), t)

	impNonActPQ := &Import{Name: "i", Subject: "foo", Account: pqAccID, Type: Stream, Token: pqUsrTok}
	vr = CreateValidationResults()
	impNonActPQ.Validate(pqAccID, vr)
	AssertTrue(vr.IsBlocking(false), t)

	// Activation token with type mismatch and service To subject check + predecessor matching
	otherAccKP := createAccountNKey(t)
	otherAccPub := publicKey(otherAccKP, t)
	act := NewActivationClaims(accPub)
	act.ImportSubject = "svc.a"
	act.ImportType = Service
	actTok, err := act.Encode(otherAccKP)
	AssertNoError(err, t)

	importerAC := NewAccountClaims(pqAccPub)
	importerAC.Predecessors = []AccountPredecessor{{Account: accPub, Token: "unused"}}
	impMismatch := &Import{Name: "i", Subject: "svc.a", Account: otherAccPub, Type: Stream, Token: actTok}
	vr = CreateValidationResults()
	impMismatch.ValidateWithResolver(importerAC, func(id string) (string, bool) {
		return otherAccPub, true
	}, vr)
	AssertTrue(vr.IsBlocking(false), t)

	impSvcTo := &Import{Name: "i", Subject: "local.a", To: "svc.a", Account: otherAccPub, Type: Service, Token: actTok}
	vr = CreateValidationResults()
	impSvcTo.ValidateWithResolver(importerAC, func(id string) (string, bool) {
		return otherAccPub, true
	}, vr)
	AssertFalse(vr.IsBlocking(false), t)

	// SigningKeys / ScopeType edge cases
	badST := ScopeType(99)
	AssertEquals("unknown", badST.String(), t)
	_, err = badST.MarshalJSON()
	AssertError(err, t)
	AssertError(badST.UnmarshalJSON([]byte(`123`)), t)
	AssertError(badST.UnmarshalJSON([]byte(`"bogus"`)), t)

	vr = CreateValidationResults()
	us := NewUserScope()
	us.Key = otherAccPub
	sk := SigningKeys{accPub: us}
	sk.Validate(vr)
	AssertTrue(vr.IsBlocking(false), t)

	var nilSK *SigningKeys
	b, err = nilSK.MarshalJSON()
	AssertNoError(err, t)
	AssertTrue(b == nil, t)

	var skOut SigningKeys
	AssertError(skOut.UnmarshalJSON([]byte(`{not-array}`)), t)
	AssertError(skOut.UnmarshalJSON([]byte(`["A","A"]`)), t)
	AssertError(skOut.UnmarshalJSON([]byte(`[{"kind":"user_scope","key":123}]`)), t)
	AssertError(skOut.UnmarshalJSON([]byte(`[{"kind":"unknown_scope","key":"A"}]`)), t)

	// Types edge cases
	vr = CreateValidationResults()
	Info{InfoURL: "https://example.com/" + strings.Repeat("a", MaxInfoLength)}.Validate(vr)
	AssertTrue(vr.IsBlocking(false), t)

	et := Unknown
	_, err = et.MarshalJSON()
	AssertError(err, t)
	AssertError(et.UnmarshalJSON([]byte(`123`)), t)
	AssertError(et.UnmarshalJSON([]byte(`"bogus"`)), t)

	vr = CreateValidationResults()
	RenamingSubject("a b").Validate("", vr)
	AssertTrue(vr.IsBlocking(false), t)

	ul := UserLimits{}
	AssertTrue(ul.Empty(), t)
	perm := Permission{}
	AssertTrue(perm.Empty(), t)

	var cidrs CIDRList
	AssertNoError(json.Unmarshal([]byte(`["127.0.0.1/32","10.0.0.0/8"]`), &cidrs), t)
	AssertTrue(cidrs.Contains("127.0.0.1/32"), t)
	cidrs.Remove("127.0.0.1/32")
	AssertFalse(cidrs.Contains("127.0.0.1/32"), t)
	AssertNoError(json.Unmarshal([]byte(`"192.168.0.0/16,10.0.0.0/8"`), &cidrs), t)
	AssertTrue(cidrs.Contains("192.168.0.0/16"), t)
	AssertError(json.Unmarshal([]byte(`123`), &cidrs), t)

	// UserClaims edge cases
	usrKP := createUserNKey(t)
	usrPub := publicKey(usrKP, t)
	uc := NewUserClaims(usrPub)
	uc.SetScoped(true)
	AssertTrue(uc.HasEmptyPermissions(), t)
	uc.SetScoped(false)
	AssertFalse(uc.HasEmptyPermissions(), t)
	uc.BearerToken = true
	AssertTrue(uc.IsBearerToken(), t)
	uc.PublicKey = usrPub
	_, err = uc.Encode(accKP)
	AssertNoError(err, t)
	AssertEquals("", uc.PublicKey, t)

	_, err = DecodeUserClaims(opTok)
	AssertError(err, t)

	pqUsrID, _ := pqUsrKP.ID()
	ucNoPub := &UserClaims{ClaimsData: ClaimsData{Subject: pqUsrID, Issuer: accPub}}
	AssertEquals("", ucNoPub.SubjectPublicKey(), t)
	vr = CreateValidationResults()
	ucNoPub.Validate(vr)
	AssertTrue(vr.IsBlocking(false), t)
}
