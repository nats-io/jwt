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

func AssertError(err error, t *testing.T) {
	t.Helper()
	if err == nil {
		t.Fatal("expected error, got nil")
	}
}

func buildV1Token(t *testing.T, kp nkeys.KeyPair, payload map[string]interface{}) string {
	t.Helper()
	h, err := serialize(&Header{Type: TokenTypeJwt, Algorithm: AlgorithmNkeyOld})
	AssertNoError(err, t)
	p, err := serialize(payload)
	AssertNoError(err, t)
	sig, err := kp.Sign([]byte(p))
	AssertNoError(err, t)
	return fmt.Sprintf("%s.%s.%s", h, p, encodeToString(sig))
}

func buildRawV2Token(t *testing.T, alg string, kp nkeys.KeyPair, payload map[string]interface{}) string {
	t.Helper()
	h, err := serialize(&Header{Type: TokenTypeJwt, Algorithm: alg})
	AssertNoError(err, t)
	p, err := serialize(payload)
	AssertNoError(err, t)
	toSign := h + "." + p
	sig, err := kp.Sign([]byte(toSign))
	AssertNoError(err, t)
	return toSign + "." + encodeToString(sig)
}

func TestV1MigrationDecoders(t *testing.T) {
	opKP := createOperatorNKey(t)
	opPub := publicKey(opKP, t)
	accKP := createAccountNKey(t)
	accPub := publicKey(accKP, t)
	accSK := createAccountNKey(t)
	accSKPub := publicKey(accSK, t)
	usrKP := createUserNKey(t)
	usrPub := publicKey(usrKP, t)

	// v1 Account migration via Decode
	v1AccTok := buildV1Token(t, opKP, map[string]interface{}{
		"sub":  accPub,
		"iss":  opPub,
		"type": AccountClaim,
		"tags": []string{"t1", "t2"},
		"nats": map[string]interface{}{
			"signing_keys": []string{accSKPub},
			"limits": map[string]interface{}{
				"subs":    10,
				"imports": 5,
			},
		},
	})
	decAcc, err := DecodeAccountClaims(v1AccTok)
	AssertNoError(err, t)
	AssertEquals(1, decAcc.Version, t)
	AssertEquals(ClaimType(AccountClaim), decAcc.Type, t)
	AssertTrue(decAcc.Tags.Contains("t1"), t)
	AssertTrue(decAcc.SigningKeys.Contains(accSKPub), t)
	AssertEquals(int64(10), decAcc.Limits.Subs, t)
	AssertEquals(int64(5), decAcc.Limits.Imports, t)

	// v1 User migration via Decode
	v1UsrTok := buildV1Token(t, accSK, map[string]interface{}{
		"sub":            usrPub,
		"iss":            accSKPub,
		"type":           UserClaim,
		"issuer_account": accPub,
		"tags":           []string{"u1"},
		"nats": map[string]interface{}{
			"bearer_token": true,
			"subs":         42,
			"pub":          map[string]interface{}{"allow": []string{"foo.>"}},
		},
	})
	decUsr, err := DecodeUserClaims(v1UsrTok)
	AssertNoError(err, t)
	AssertEquals(1, decUsr.Version, t)
	AssertEquals(accPub, decUsr.IssuerAccount, t)
	AssertTrue(decUsr.BearerToken, t)
	AssertTrue(decUsr.Tags.Contains("u1"), t)
	AssertEquals(int64(42), decUsr.Subs, t)

	// v1 Generic via DecodeGeneric and ParseGenericUnverified/UnverifiedClaims
	v1GenTok := buildV1Token(t, accKP, map[string]interface{}{
		"sub":  usrPub,
		"iss":  accPub,
		"type": "custom",
		"tags": []string{"g1"},
	})
	gc, err := DecodeGeneric(v1GenTok)
	AssertNoError(err, t)
	AssertEquals("custom", gc.Data["type"], t)
	utGen, err := ParseGenericUnverified(v1GenTok)
	AssertNoError(err, t)
	unverifiedGC, ok := utGen.UnverifiedClaims().(*GenericClaims)
	AssertTrue(ok, t)
	AssertEquals("custom", unverifiedGC.Data["type"], t)

	// Direct loader error paths (bad JSON and unsupported versions)
	_, err = loadAccount([]byte("{"), 1)
	AssertError(err, t)
	_, err = loadAccount([]byte("{"), 2)
	AssertError(err, t)
	_, err = loadAccount([]byte("{}"), 3)
	AssertError(err, t)

	_, err = loadUser([]byte("{"), 1)
	AssertError(err, t)
	_, err = loadUser([]byte("{"), 2)
	AssertError(err, t)
	_, err = loadUser([]byte("{}"), 3)
	AssertError(err, t)

	_, err = loadOperator([]byte("{"), 1)
	AssertError(err, t)
	_, err = loadOperator([]byte("{"), 2)
	AssertError(err, t)
	_, err = loadOperator([]byte("{}"), 3)
	AssertError(err, t)

	_, err = loadActivation([]byte("{"), 1)
	AssertError(err, t)
	_, err = loadActivation([]byte("{"), 2)
	AssertError(err, t)
	_, err = loadActivation([]byte("{}"), 3)
	AssertError(err, t)

	_, err = loadAuthorizationRequest([]byte("{}"), 1)
	AssertError(err, t)
	_, err = loadAuthorizationRequest([]byte("{"), 2)
	AssertError(err, t)
	_, err = loadAuthorizationResponse([]byte("{"), 2)
	AssertError(err, t)
}

func TestGenericClaimsCoverage(t *testing.T) {
	AssertTrue(NewGenericClaims("") == nil, t)

	accKP := createAccountNKey(t)
	accPub := publicKey(accKP, t)
	usrKP := createUserNKey(t)
	usrPub := publicKey(usrKP, t)

	gc := NewGenericClaims(usrPub)
	AssertTrue(gc.Payload() != nil, t)

	// ClaimType variations
	AssertEquals(ClaimType(""), gc.ClaimType(), t)
	gc.Data["type"] = OperatorClaim
	AssertEquals(ClaimType(OperatorClaim), gc.ClaimType(), t)
	gc.Data["type"] = "something_custom"
	AssertEquals(ClaimType(GenericClaim), gc.ClaimType(), t)
	gc.Data["type"] = ClaimType(AccountClaim)
	AssertEquals(ClaimType(AccountClaim), gc.ClaimType(), t)
	gc.Data["type"] = 123
	AssertEquals(ClaimType(""), gc.ClaimType(), t)
	delete(gc.Data, "type")
	gc.Data["nats"] = map[string]interface{}{"type": UserClaim}
	AssertEquals(ClaimType(UserClaim), gc.ClaimType(), t)

	// DecodeGenericWithKey / DecodeGenericWithResolver error paths
	_, err := DecodeGenericWithKey("not.a.jwt", accPub)
	AssertError(err, t)
	tok, err := NewGenericClaims(usrPub).Encode(accKP)
	AssertNoError(err, t)
	_, err = DecodeGenericWithKey(tok, "")
	AssertError(err, t)
	_, err = DecodeGenericWithResolver("not.a.jwt", nil)
	AssertError(err, t)
}

func TestClaimsCoreCoverage(t *testing.T) {
	// IsGenericClaimType exhaustive check
	for _, known := range []string{
		OperatorClaim, AccountClaim, UserClaim,
		AuthorizationRequestClaim, AuthorizationResponseClaim,
		ActivationClaim, SuccessionClaim,
	} {
		AssertFalse(IsGenericClaimType(known), t)
	}
	AssertTrue(IsGenericClaimType(GenericClaim), t)
	AssertTrue(IsGenericClaimType("arbitrary"), t)

	accKP := createAccountNKey(t)
	usrKP := createUserNKey(t)
	usrPub := publicKey(usrKP, t)
	curveKP, err := nkeys.CreateCurveKeys()
	AssertNoError(err, t)

	// ClaimsData.encode nil keypair
	uc := NewUserClaims(usrPub)
	_, err = uc.ClaimsData.encode(nil, uc, nil)
	AssertError(err, t)

	// doEncode defensive checks
	_, err = uc.doEncode(nil, accKP, uc, nil)
	AssertError(err, t)
	_, err = uc.doEncode(&Header{TokenTypeJwt, AlgorithmNkey}, nil, uc, nil)
	AssertError(err, t)
	other := NewUserClaims(usrPub)
	_, err = uc.doEncode(&Header{TokenTypeJwt, AlgorithmNkey}, accKP, other, nil)
	AssertError(err, t)

	emptySub := &UserClaims{}
	_, err = emptySub.doEncode(&Header{TokenTypeJwt, AlgorithmNkey}, accKP, emptySub, nil)
	AssertError(err, t)

	_, err = uc.doEncode(&Header{TokenTypeJwt, AlgorithmNkeyOld}, accKP, uc, nil)
	AssertError(err, t)

	_, err = uc.doEncode(&Header{TokenTypeJwt, AlgorithmNkey}, curveKP, uc, nil)
	AssertError(err, t)

	_, err = uc.doEncode(&Header{TokenTypeJwt, AlgorithmMLDSA44}, accKP, uc, nil)
	AssertTrue(errors.Is(err, ErrAlgorithmMismatch), t)

	// Wrong expected prefix (User key signing UserClaims, which expects Account)
	_, err = uc.doEncode(&Header{TokenTypeJwt, AlgorithmNkey}, usrKP, uc, nil)
	AssertError(err, t)

	// External SignFn error
	_, err = uc.EncodeWithSigner(accKP, func(pub string, data []byte) ([]byte, error) {
		return nil, errors.New("hsm offline")
	})
	AssertError(err, t)

	// External SignFn invalid signature
	_, err = uc.EncodeWithSigner(accKP, func(pub string, data []byte) ([]byte, error) {
		return make([]byte, 64), nil
	})
	AssertError(err, t)

	// MaxTokenSize exceeded on encode
	big := NewGenericClaims(usrPub)
	big.Data["blob"] = strings.Repeat("A", MaxTokenSize)
	_, err = big.Encode(accKP)
	AssertTrue(errors.Is(err, ErrTokenTooLarge), t)

	// ClaimsData.String marshal failure (channel cannot be marshaled to JSON)
	AssertEquals("", uc.ClaimsData.String(make(chan int)), t)

	// serialize error
	_, err = serialize(make(chan int))
	AssertError(err, t)

	// ClaimsData.verify coverage
	badIssuer := &ClaimsData{Issuer: "not-a-key"}
	AssertFalse(badIssuer.verify("payload", make([]byte, 64)), t)

	accPub := publicKey(accKP, t)
	goodIssuer := &ClaimsData{Issuer: accPub}
	sig, err := accKP.Sign([]byte("payload"))
	AssertNoError(err, t)
	AssertTrue(goodIssuer.verify("payload", sig), t)
	AssertFalse(goodIssuer.verify("tampered", sig), t)

	// parseHeaders & expectedSigLenForAlgorithm edge cases
	_, ok := expectedSigLenForAlgorithm("RS256")
	AssertFalse(ok, t)
	_, err = parseHeaders(encodeToString([]byte(`{"typ":123,"alg":"ed25519-nkey"}`)))
	AssertError(err, t)
	_, err = parseHeaders(encodeToString([]byte(`{"typ":"JWT","alg":123}`)))
	AssertError(err, t)
}

func TestDecoderAndUnverifiedTokenCoverage(t *testing.T) {
	// Nil UnverifiedToken receiver safety
	var nilTok *UnverifiedToken
	AssertEquals(ClaimType(""), nilTok.Type(), t)
	AssertEquals("", nilTok.Algorithm(), t)
	AssertEquals("", nilTok.Issuer(), t)
	AssertEquals("", nilTok.IssuerAccount(), t)
	AssertEquals("", nilTok.Subject(), t)
	AssertTrue(nilTok.UnverifiedClaims() == nil, t)
	_, err := nilTok.VerifyWithKey("key")
	AssertError(err, t)
	_, err = nilTok.Verify(nil)
	AssertError(err, t)

	// VerifyOption edge cases: nil option, empty intersection, checkAlgorithm unknown
	cfg, err := applyVerifyOptions([]VerifyOption{nil, WithAllowedAlgorithms(AlgorithmNkey)})
	AssertNoError(err, t)
	AssertTrue(errors.Is(cfg.checkAlgorithm("RS256"), ErrAlgorithmNotAllowed), t)

	_, err = applyVerifyOptions([]VerifyOption{
		WithAllowedAlgorithms(AlgorithmMLDSA44),
		WithAllowedAlgorithms(AlgorithmNkey),
	})
	AssertTrue(errors.Is(err, ErrAlgorithmNotAllowed), t)

	// isValidIDForPrefixes Cluster prefix
	clusterKP, err := nkeys.CreateCluster()
	AssertNoError(err, t)
	clusterID, err := clusterKP.ID()
	AssertNoError(err, t)
	AssertTrue(isValidIDForPrefixes(clusterID, []nkeys.PrefixByte{nkeys.PrefixByteCluster}), t)
	AssertFalse(isValidIDForPrefixes("not-a-cluster", []nkeys.PrefixByte{nkeys.PrefixByteCluster}), t)

	// normalizeIDIfPublicKey empty and normalizeSubjectKey mismatched PQ pubkey preservation
	AssertEquals("", normalizeIDIfPublicKey("", nkeys.PrefixByteAccount), t)
	pqKP1, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	pqKP2, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	pqPub1, _ := pqKP1.PublicKey()
	pqID1, _ := pqKP1.ID()
	pqPub2, _ := pqKP2.PublicKey()
	gotID, gotPub := normalizeSubjectKey(pqPub1, pqPub2)
	AssertEquals(pqID1, gotID, t)
	AssertEquals(pqPub2, gotPub, t)

	// validateSubjectPublicKey error branches
	AssertError(validateSubjectPublicKey("bad", "", nkeys.PrefixByteAccount), t)
	AssertError(validateSubjectPublicKey(pqID1, "", nkeys.PrefixByteAccount), t)
	accKP := createAccountNKey(t)
	accPub := publicKey(accKP, t)
	AssertError(validateSubjectPublicKey(accPub, pqPub1, nkeys.PrefixByteAccount), t)

	// UnverifiedToken.IssuerAccount across Activation, AuthorizationResponse, Operator
	opKP := createOperatorNKey(t)
	opPub := publicKey(opKP, t)
	accSK := createAccountNKey(t)
	usrKP := createUserNKey(t)
	usrPub := publicKey(usrKP, t)
	srvKP := createServerNKey(t)
	srvPub := publicKey(srvKP, t)

	act := NewActivationClaims(accPub)
	act.ImportSubject = "foo"
	act.ImportType = Stream
	act.IssuerAccount = accPub
	actTok, err := act.Encode(accSK)
	AssertNoError(err, t)
	utAct, err := ParseUnverified(actTok)
	AssertNoError(err, t)
	AssertEquals(accPub, utAct.IssuerAccount(), t)

	resp := NewAuthorizationResponseClaims(usrPub)
	resp.Audience = srvPub
	resp.Error = "denied"
	resp.IssuerAccount = accPub
	respTok, err := resp.Encode(accSK)
	AssertNoError(err, t)
	utResp, err := ParseUnverified(respTok)
	AssertNoError(err, t)
	AssertEquals(accPub, utResp.IssuerAccount(), t)

	opTok, err := NewOperatorClaims(opPub).Encode(opKP)
	AssertNoError(err, t)
	utOp, err := ParseUnverified(opTok)
	AssertNoError(err, t)
	AssertEquals("", utOp.IssuerAccount(), t)

	// VerifyWithKey / DecodeWithKey / DecodeWithResolver error paths
	_, err = utOp.VerifyWithKey(opPub, WithAllowedAlgorithms(AlgorithmMLDSA44))
	AssertTrue(errors.Is(err, ErrAlgorithmNotAllowed), t)
	_, err = utOp.VerifyWithKey(opPub, WithAllowedAlgorithms())
	AssertTrue(errors.Is(err, ErrAlgorithmNotAllowed), t)
	_, err = DecodeWithKey("bad.jwt", opPub)
	AssertError(err, t)
	_, err = DecodeWithResolver("bad.jwt", nil)
	AssertError(err, t)

	// Classical bad base64url in payload / sig
	hEd, err := serialize(&Header{Type: TokenTypeJwt, Algorithm: AlgorithmNkey})
	AssertNoError(err, t)
	_, err = ParseUnverified(hEd + ".!!!badbase64!!!.AAAA")
	AssertError(err, t)
	_, err = ParseUnverified(hEd + "." + encodeToString([]byte(`{}`)) + ".!!!badbase64!!!")
	AssertError(err, t)

	// asGeneric bad JSON and PQ v1 rejection
	_, err = ParseGenericUnverified(hEd + "." + encodeToString([]byte(`{not-json`)) + "." + encodeToString(make([]byte, 64)))
	AssertError(err, t)
	pqOpKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	pqOpID, _ := pqOpKP.ID()
	pqV1Gen := buildRawV2Token(t, AlgorithmMLDSA44, pqOpKP, map[string]interface{}{
		"sub":  pqOpID,
		"iss":  pqOpID,
		"type": "generic",
	})
	_, err = ParseGenericUnverified(pqV1Gen)
	AssertError(err, t)

	// v2 ed25519-nkey with v1 account payload rejected
	v1WithNewAlg := buildRawV2Token(t, AlgorithmNkey, opKP, map[string]interface{}{
		"sub":  accPub,
		"iss":  opPub,
		"type": AccountClaim,
	})
	_, err = ParseUnverified(v1WithNewAlg)
	AssertError(err, t)

	// V1 signature verification failures (wrong length and bad signature)
	v1Good := buildV1Token(t, opKP, map[string]interface{}{
		"sub":  accPub,
		"iss":  opPub,
		"type": AccountClaim,
	})
	parts := strings.Split(v1Good, ".")
	_, err = Decode(parts[0] + "." + parts[1] + "." + encodeToString([]byte("short")))
	AssertError(err, t)
	AssertTrue(strings.Contains(err.Error(), "V1 signature verification"), t)
	badSig := make([]byte, 64)
	_, err = Decode(parts[0] + "." + parts[1] + "." + encodeToString(badSig))
	AssertError(err, t)
	AssertTrue(strings.Contains(err.Error(), "V1 signature verification"), t)

	// loadClaims: bad JSON, unsupported cluster/server claims
	_, _, err = loadClaims([]byte("{bad"))
	AssertError(err, t)
	_, _, err = loadClaims([]byte(`{"nats":{"type":"cluster","version":2}}`))
	AssertError(err, t)
	_, _, err = loadClaims([]byte(`{"nats":{"type":"server","version":2}}`))
	AssertError(err, t)
}

func TestCheckClaimBindingsCoverage(t *testing.T) {
	opKP := createOperatorNKey(t)
	opPub := publicKey(opKP, t)
	accKP := createAccountNKey(t)
	accPub := publicKey(accKP, t)
	srvKP := createServerNKey(t)
	srvPub := publicKey(srvKP, t)

	pqOpKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	pqOpID, _ := pqOpKP.ID()
	pqOpPub, _ := pqOpKP.PublicKey()

	pqAccKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	pqAccID, _ := pqAccKP.ID()
	pqAccPub, _ := pqAccKP.PublicKey()

	pqSrvKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteServer, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	pqSrvID, _ := pqSrvKP.ID()
	pqSrvPub, _ := pqSrvKP.PublicKey()

	pqSrvKP2, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteServer, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	pqSrvPub2, _ := pqSrvKP2.PublicKey()

	// Classical Operator with mismatched public_key
	tok := buildRawV2Token(t, AlgorithmNkey, opKP, map[string]interface{}{
		"sub": opPub, "iss": opPub,
		"nats": map[string]interface{}{
			"type": OperatorClaim, "version": 2, "public_key": pqOpPub,
		},
	})
	_, err = ParseUnverified(tok)
	AssertError(err, t)

	// Classical Operator with PQ signing key
	tok = buildRawV2Token(t, AlgorithmNkey, opKP, map[string]interface{}{
		"sub": opPub, "iss": opPub,
		"nats": map[string]interface{}{
			"type": OperatorClaim, "version": 2, "signing_keys": []string{pqOpPub},
		},
	})
	_, err = ParseUnverified(tok)
	AssertError(err, t)

	// PQ Operator with invalid PQ signing key (account PQ key in operator signing_keys)
	tok = buildRawV2Token(t, AlgorithmMLDSA44, pqOpKP, map[string]interface{}{
		"sub": pqOpID, "iss": pqOpID,
		"nats": map[string]interface{}{
			"type": OperatorClaim, "version": 2, "public_key": pqOpPub,
			"signing_keys": []string{pqAccPub},
		},
	})
	_, err = ParseUnverified(tok)
	AssertError(err, t)

	// Classical Account with PQ signing key
	tok = buildRawV2Token(t, AlgorithmNkey, opKP, map[string]interface{}{
		"sub": accPub, "iss": opPub,
		"nats": map[string]interface{}{
			"type": AccountClaim, "version": 2, "signing_keys": []string{pqAccPub},
		},
	})
	_, err = ParseUnverified(tok)
	AssertError(err, t)

	// PQ Account with invalid PQ signing key (operator PQ key)
	tok = buildRawV2Token(t, AlgorithmMLDSA44, pqOpKP, map[string]interface{}{
		"sub": pqAccID, "iss": pqOpID,
		"nats": map[string]interface{}{
			"type": AccountClaim, "version": 2, "public_key": pqAccPub,
			"signing_keys": []string{pqOpPub},
		},
	})
	_, err = ParseUnverified(tok)
	AssertError(err, t)

	// PQ Account with > MaxPredecessorChain predecessors
	manyPreds := make([]AccountPredecessor, MaxPredecessorChain+1)
	for i := range manyPreds {
		manyPreds[i] = AccountPredecessor{Account: accPub, Token: "x", LinkedAt: 1}
	}
	tok = buildRawV2Token(t, AlgorithmMLDSA44, pqOpKP, map[string]interface{}{
		"sub": pqAccID, "iss": pqOpID,
		"nats": map[string]interface{}{
			"type": AccountClaim, "version": 2, "public_key": pqAccPub,
			"predecessors": manyPreds,
		},
	})
	_, err = ParseUnverified(tok)
	AssertError(err, t)

	// Classical Account with predecessors (signed by PQ op, and signed by classical op)
	tok = buildRawV2Token(t, AlgorithmMLDSA44, pqOpKP, map[string]interface{}{
		"sub": accPub, "iss": pqOpID,
		"nats": map[string]interface{}{
			"type": AccountClaim, "version": 2,
			"predecessors": []AccountPredecessor{{Account: accPub, Token: "x", LinkedAt: 1}},
		},
	})
	_, err = ParseUnverified(tok)
	AssertError(err, t)

	// PQ AuthorizationRequest missing server_id.public_key / mismatched server_id.public_key
	tok = buildRawV2Token(t, AlgorithmMLDSA44, pqSrvKP, map[string]interface{}{
		"sub": pqSrvID, "iss": pqSrvID,
		"nats": map[string]interface{}{
			"type": AuthorizationRequestClaim, "version": 2,
			"server_id": map[string]interface{}{"id": pqSrvID},
		},
	})
	_, err = ParseUnverified(tok)
	AssertError(err, t)

	tok = buildRawV2Token(t, AlgorithmMLDSA44, pqSrvKP, map[string]interface{}{
		"sub": pqSrvID, "iss": pqSrvID,
		"nats": map[string]interface{}{
			"type": AuthorizationRequestClaim, "version": 2,
			"server_id": map[string]interface{}{"id": pqSrvID, "public_key": pqSrvPub2},
		},
	})
	_, err = ParseUnverified(tok)
	AssertError(err, t)

	// Classical AuthorizationRequest with mismatched server_id.public_key
	tok = buildRawV2Token(t, AlgorithmNkey, srvKP, map[string]interface{}{
		"sub": srvPub, "iss": srvPub,
		"nats": map[string]interface{}{
			"type": AuthorizationRequestClaim, "version": 2,
			"server_id": map[string]interface{}{"id": srvPub, "public_key": pqSrvPub},
		},
	})
	_, err = ParseUnverified(tok)
	AssertError(err, t)

	// SuccessionClaims checkClaimBindings error branches
	badSuccPayloads := []map[string]interface{}{
		// non-PQ subject
		{"sub": accPub, "iss": pqAccID, "aud": pqOpID, "exp": time.Now().Add(time.Hour).Unix(),
			"nats": map[string]interface{}{"type": SuccessionClaim, "version": 2, "public_key": pqAccPub}},
		// invalid audience
		{"sub": pqAccID, "iss": accPub, "aud": "not-op", "exp": time.Now().Add(time.Hour).Unix(),
			"nats": map[string]interface{}{"type": SuccessionClaim, "version": 2}},
		// missing exp
		{"sub": pqAccID, "iss": accPub, "aud": pqOpID,
			"nats": map[string]interface{}{"type": SuccessionClaim, "version": 2}},
		// issuer == subject
		{"sub": pqAccID, "iss": pqAccID, "aud": pqOpID, "exp": time.Now().Add(time.Hour).Unix(),
			"nats": map[string]interface{}{"type": SuccessionClaim, "version": 2, "public_key": pqAccPub}},
		// PQ issuer missing public_key
		{"sub": pqAccID, "iss": pqAccID, "aud": pqOpID, "exp": time.Now().Add(time.Hour).Unix(),
			"nats": map[string]interface{}{"type": SuccessionClaim, "version": 2}},
		// classical issuer with mismatched public_key
		{"sub": pqAccID, "iss": accPub, "aud": pqOpID, "exp": time.Now().Add(time.Hour).Unix(),
			"nats": map[string]interface{}{"type": SuccessionClaim, "version": 2, "public_key": pqAccPub}},
	}
	pqAccKP2, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	pqAccID2, _ := pqAccKP2.ID()
	pqAccPub2, _ := pqAccKP2.PublicKey()
	// Add PQ issuer missing public_key and mismatched public_key with distinct sub != iss
	badSuccPayloads = append(badSuccPayloads,
		map[string]interface{}{
			"sub": pqAccID2, "iss": pqAccID, "aud": pqOpID, "exp": time.Now().Add(time.Hour).Unix(),
			"nats": map[string]interface{}{"type": SuccessionClaim, "version": 2},
		},
		map[string]interface{}{
			"sub": pqAccID2, "iss": pqAccID, "aud": pqOpID, "exp": time.Now().Add(time.Hour).Unix(),
			"nats": map[string]interface{}{"type": SuccessionClaim, "version": 2, "public_key": pqAccPub2},
		},
	)
	for i, pl := range badSuccPayloads {
		alg := AlgorithmNkey
		signer := accKP
		if pl["iss"] == pqAccID {
			alg = AlgorithmMLDSA44
			signer = pqAccKP
		}
		rawTok := buildRawV2Token(t, alg, signer, pl)
		_, err = ParseUnverified(rawTok)
		AssertError(err, t)
		_ = i
	}
}

func TestSuccessionClaimsCoverage(t *testing.T) {
	AssertTrue(NewSuccessionClaims("") == nil, t)

	opKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	opID, _ := opKP.ID()

	oldAccKP := createAccountNKey(t)
	oldAccPub := publicKey(oldAccKP, t)

	pqAcc1, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	pqAcc1ID, _ := pqAcc1.ID()
	pqAcc1Pub, _ := pqAcc1.PublicKey()

	pqAcc2, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	pqAcc2ID, _ := pqAcc2.ID()
	pqAcc2Pub, _ := pqAcc2.PublicKey()

	// loadSuccession errors
	_, err = loadSuccession([]byte("{"), 2)
	AssertError(err, t)
	_, err = loadSuccession([]byte("{}"), 1)
	AssertError(err, t)
	// Valid wrapper JSON for raw issuer_account check, invalid field type for full SuccessionClaims unmarshal
	_, err = loadSuccession([]byte(`{"sub":123}`), 2)
	AssertError(err, t)

	// EncodeWithSigner errors
	sc := NewSuccessionClaims("not-an-account")
	sc.Audience = opID
	sc.Expires = time.Now().Add(time.Hour).Unix()
	_, err = sc.Encode(oldAccKP)
	AssertError(err, t)

	// PQ signer with mismatched PublicKey
	sc = NewSuccessionClaims(pqAcc2ID)
	sc.Audience = opID
	sc.Expires = time.Now().Add(time.Hour).Unix()
	sc.PublicKey = pqAcc2Pub
	_, err = sc.Encode(pqAcc1)
	AssertError(err, t)

	// Classical signer with PublicKey == issuerID gets cleared; mismatched rejected
	sc = NewSuccessionClaims(pqAcc1ID)
	sc.Audience = opID
	sc.Expires = time.Now().Add(time.Hour).Unix()
	sc.PublicKey = oldAccPub
	tok, err := sc.Encode(oldAccKP)
	AssertNoError(err, t)
	AssertEquals("", sc.PublicKey, t)
	AssertTrue(sc.Payload() != nil, t)
	AssertTrue(strings.Contains(sc.String(), pqAcc1ID), t)

	scBadPub := NewSuccessionClaims(pqAcc1ID)
	scBadPub.Audience = opID
	scBadPub.Expires = time.Now().Add(time.Hour).Unix()
	scBadPub.PublicKey = pqAcc1Pub
	_, err = scBadPub.Encode(oldAccKP)
	AssertError(err, t)

	// DecodeSuccessionClaims with non-succession token
	accTok, err := NewAccountClaims(oldAccPub).Encode(oldAccKP)
	AssertNoError(err, t)
	_, err = DecodeSuccessionClaims(accTok)
	AssertError(err, t)

	// Verify decoded succession token works
	dec, err := DecodeSuccessionClaims(tok)
	AssertNoError(err, t)
	AssertEquals(pqAcc1ID, dec.Subject, t)

	// Validate all error branches
	cases := []*SuccessionClaims{
		{ClaimsData: ClaimsData{Subject: "bad", Audience: "bad", Expires: 0, Issuer: "bad"}},
		{ClaimsData: ClaimsData{Subject: oldAccPub, Audience: opID, Expires: 100, Issuer: oldAccPub}},
		{ClaimsData: ClaimsData{Subject: pqAcc1ID, Audience: opID, Expires: 100, Issuer: pqAcc1ID}},
		{ClaimsData: ClaimsData{Subject: pqAcc2ID, Audience: opID, Expires: 100, Issuer: pqAcc1ID}},
		{ClaimsData: ClaimsData{Subject: pqAcc2ID, Audience: opID, Expires: 100, Issuer: pqAcc1ID}, Succession: Succession{PublicKey: pqAcc2Pub}},
		{ClaimsData: ClaimsData{Subject: pqAcc1ID, Audience: opID, Expires: 100, Issuer: oldAccPub}, Succession: Succession{PublicKey: pqAcc1Pub}},
	}
	for _, c := range cases {
		vr := CreateValidationResults()
		c.Validate(vr)
		AssertTrue(vr.IsBlocking(false), t)
	}

	// Ensure unused json import isn't an issue by exercising roundtrip JSON of AccountPredecessor
	b, err := json.Marshal(AccountPredecessor{Account: oldAccPub, Token: tok, LinkedAt: 1})
	AssertNoError(err, t)
	var ap AccountPredecessor
	AssertNoError(json.Unmarshal(b, &ap), t)
	AssertEquals(oldAccPub, ap.Account, t)
}
