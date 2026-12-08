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
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nkeys"
)

var updateVectors = flag.Bool("update-vectors", false, "regenerate testvectors/jwt_pq_vectors.json")

func mldsaParamsForAlg(t *testing.T, alg nkeys.Alg) mldsa.Parameters {
	t.Helper()
	switch alg {
	case nkeys.AlgMLDSA44:
		return mldsa.MLDSA44()
	case nkeys.AlgMLDSA65:
		return mldsa.MLDSA65()
	case nkeys.AlgMLDSA87:
		return mldsa.MLDSA87()
	default:
		t.Fatalf("not an ML-DSA algorithm: %v", alg)
		return mldsa.Parameters{}
	}
}

func joseAlgForNKeyAlg(t *testing.T, alg nkeys.Alg) string {
	t.Helper()
	s, err := headerAlgForNKeyAlg(alg)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestPQAlgorithmMatrix(t *testing.T) {
	algs := []nkeys.Alg{
		nkeys.AlgEd25519,
		nkeys.AlgMLDSA44,
		nkeys.AlgMLDSA65,
		nkeys.AlgMLDSA87,
	}

	for _, alg := range algs {
		alg := alg
		t.Run(alg.String(), func(t *testing.T) {
			isPQ := alg.IsPostQuantum()
			joseAlg := joseAlgForNKeyAlg(t, alg)

			opKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, alg)
			AssertNoError(err, t)
			opPub, _ := opKP.PublicKey()
			opID, _ := opKP.ID()

			opSK, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, alg)
			AssertNoError(err, t)
			opSKPub, _ := opSK.PublicKey()

			accKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, alg)
			AssertNoError(err, t)
			accPub, _ := accKP.PublicKey()
			accID, _ := accKP.ID()

			accSK, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, alg)
			AssertNoError(err, t)
			accSKPub, _ := accSK.PublicKey()

			uKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteUser, alg)
			AssertNoError(err, t)
			uPub, _ := uKP.PublicKey()
			uID, _ := uKP.ID()

			srvKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteServer, alg)
			AssertNoError(err, t)
			srvID, _ := srvKP.ID()

			// 1. Self-signed Operator
			oc := NewOperatorClaims(opPub)
			oc.Name = "OP-" + alg.String()
			oc.SigningKeys.Add(opSKPub)
			oc.SystemAccount = accID
			opTok, err := oc.Encode(opKP)
			AssertNoError(err, t)

			ocDec, err := DecodeOperatorClaims(opTok)
			AssertNoError(err, t)
			AssertEquals(opID, ocDec.Subject, t)
			AssertEquals(opPub, ocDec.SubjectPublicKey(), t)
			vr := CreateValidationResults()
			ocDec.Validate(vr)
			AssertTrue(vr.IsEmpty(), t)

			// 2. Operator-signed Account
			ac := NewAccountClaims(accPub)
			ac.Name = "ACC-" + alg.String()
			ac.SigningKeys.Add(accSKPub)
			accTok, err := ac.Encode(opSK)
			AssertNoError(err, t)

			utAcc, err := ParseUnverified(accTok)
			AssertNoError(err, t)
			AssertEquals(joseAlg, utAcc.Algorithm(), t)
			if isPQ {
				if _, err := DecodeAccountClaims(accTok); !errors.Is(err, ErrIssuerKeyRequired) {
					t.Fatalf("expected ErrIssuerKeyRequired for %s account, got: %v", alg, err)
				}
			}
			accClaim, err := utAcc.Verify(ocDec.ResolveKey, WithAllowedAlgorithms(joseAlg))
			AssertNoError(err, t)
			acDec := accClaim.(*AccountClaims)
			AssertTrue(ocDec.DidSign(acDec), t)
			vr = CreateValidationResults()
			acDec.Validate(vr)
			AssertTrue(vr.IsEmpty(), t)

			// 3. Account-signed User (via signing key)
			uc := NewUserClaims(uPub)
			uc.Name = "USR-" + alg.String()
			uc.IssuerAccount = accID
			uTok, err := uc.Encode(accSK)
			AssertNoError(err, t)
			if isPQ {
				if _, err := DecodeUserClaims(uTok); !errors.Is(err, ErrIssuerKeyRequired) {
					t.Fatalf("expected ErrIssuerKeyRequired for %s user, got: %v", alg, err)
				}
			}
			uClaim, err := DecodeWithResolver(uTok, acDec.ResolveKey, WithAllowedAlgorithms(joseAlg))
			AssertNoError(err, t)
			ucDec := uClaim.(*UserClaims)
			AssertTrue(acDec.DidSign(ucDec), t)
			AssertEquals(uID, ucDec.Subject, t)
			AssertEquals(uPub, ucDec.SubjectPublicKey(), t)
			vr = CreateValidationResults()
			ucDec.Validate(vr)
			AssertTrue(vr.IsEmpty(), t)

			// 4. Activation
			act := NewActivationClaims(accID)
			act.ImportSubject = "events.>"
			act.ImportType = Stream
			act.IssuerAccount = accID
			actTok, err := act.Encode(accSK)
			AssertNoError(err, t)
			if isPQ {
				if _, err := DecodeActivationClaims(actTok); !errors.Is(err, ErrIssuerKeyRequired) {
					t.Fatalf("expected ErrIssuerKeyRequired for %s activation, got: %v", alg, err)
				}
			}
			actClaim, err := DecodeWithResolver(actTok, acDec.ResolveKey, WithAllowedAlgorithms(joseAlg))
			AssertNoError(err, t)
			AssertTrue(acDec.DidSign(actClaim), t)

			// 5. AuthorizationRequest (self-verifying via Server.PublicKey for PQ)
			req := NewAuthorizationRequestClaims(accID)
			req.Server.Name = "SRV"
			req.UserNkey = uPub
			reqTok, err := req.Encode(srvKP)
			AssertNoError(err, t)
			reqDec, err := DecodeAuthorizationRequestClaims(reqTok)
			AssertNoError(err, t)
			AssertEquals(srvID, reqDec.Issuer, t)
			vr = CreateValidationResults()
			reqDec.Validate(vr)
			AssertTrue(vr.IsEmpty(), t)

			// 6. AuthorizationResponse
			resp := NewAuthorizationResponseClaims(uID)
			resp.Audience = srvID
			resp.IssuerAccount = accID
			resp.Jwt = uTok
			respTok, err := resp.Encode(accSK)
			AssertNoError(err, t)
			if isPQ {
				if _, err := DecodeAuthorizationResponseClaims(respTok); !errors.Is(err, ErrIssuerKeyRequired) {
					t.Fatalf("expected ErrIssuerKeyRequired for %s auth response, got: %v", alg, err)
				}
			}
			respClaim, err := DecodeWithResolver(respTok, acDec.ResolveKey, WithAllowedAlgorithms(joseAlg))
			AssertNoError(err, t)
			AssertTrue(acDec.DidSign(respClaim), t)
			vr = CreateValidationResults()
			respClaim.Validate(vr)
			AssertTrue(vr.IsEmpty(), t)
		})
	}
}

func TestRFC9964StandaloneCryptoMLDSAVerification(t *testing.T) {
	for _, alg := range []nkeys.Alg{nkeys.AlgMLDSA44, nkeys.AlgMLDSA65, nkeys.AlgMLDSA87} {
		alg := alg
		t.Run(alg.String(), func(t *testing.T) {
			params := mldsaParamsForAlg(t, alg)
			expectedJoseAlg := joseAlgForNKeyAlg(t, alg)

			// Direction 1: jwt/v2 encodes -> raw Go crypto/mldsa verifies with ContextJWTV2 (and rejects empty context).
			opKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, alg)
			AssertNoError(err, t)
			opPub, err := opKP.PublicKey()
			AssertNoError(err, t)

			oc := NewOperatorClaims(opPub)
			oc.Name = "RFC9964-OP"
			tok, err := oc.Encode(opKP)
			AssertNoError(err, t)

			chunks := strings.Split(tok, ".")
			AssertEquals(3, len(chunks), t)

			hdrBytes, err := base64.RawURLEncoding.Strict().DecodeString(chunks[0])
			AssertNoError(err, t)
			AssertEquals(fmt.Sprintf(`{"typ":"JWT","alg":%q}`, expectedJoseAlg), string(hdrBytes), t)

			rawSig, err := base64.RawURLEncoding.Strict().DecodeString(chunks[2])
			AssertNoError(err, t)
			_, rawPub, err := nkeys.Decode(nkeys.PrefixByteOperator, []byte(opPub))
			AssertNoError(err, t)
			stdPK, err := mldsa.NewPublicKey(params, rawPub)
			AssertNoError(err, t)

			signingInput := []byte(chunks[0] + "." + chunks[1])
			if err := mldsa.Verify(stdPK, signingInput, rawSig, &mldsa.Options{Context: nkeys.ContextJWTV2}); err != nil {
				t.Fatalf("standalone crypto/mldsa.Verify(ContextJWTV2) failed for %s: %v", expectedJoseAlg, err)
			}
			if err := mldsa.Verify(stdPK, signingInput, rawSig, nil); err == nil {
				t.Fatalf("expected standalone crypto/mldsa.Verify with empty context to fail for %s", expectedJoseAlg)
			}

			// Direction 2: raw Go crypto/mldsa signs with ContextJWTV2 -> jwt/v2 decodes and verifies.
			stdSK, err := mldsa.GenerateKey(params)
			AssertNoError(err, t)
			rawPub2 := stdSK.PublicKey().Bytes()
			encPub2, err := nkeys.Encode(nkeys.PrefixByteAccount, alg, rawPub2)
			AssertNoError(err, t)
			accPub2 := string(encPub2)
			accID2, err := nkeys.IDFromPublicKey(accPub2)
			AssertNoError(err, t)

			hdr2 := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"typ":"JWT","alg":%q}`, expectedJoseAlg)))
			payloadJSON := fmt.Sprintf(
				`{"jti":"RFC9964TEST","iat":1790000000,"iss":%q,"sub":%q,"nats":{"public_key":%q,"type":"account","version":2}}`,
				accID2, accID2, accPub2,
			)
			pay2 := base64.RawURLEncoding.EncodeToString([]byte(payloadJSON))
			sig2, err := stdSK.Sign(nil, []byte(hdr2+"."+pay2), &mldsa.Options{Context: nkeys.ContextJWTV2})
			AssertNoError(err, t)
			rawTok2 := hdr2 + "." + pay2 + "." + base64.RawURLEncoding.EncodeToString(sig2)

			acDec, err := DecodeAccountClaims(rawTok2)
			AssertNoError(err, t)
			AssertEquals(accID2, acDec.Subject, t)
			AssertEquals(accPub2, acDec.PublicKey, t)
		})
	}
}

// Cross-language RFC 9964 & NATS PQ JWT test vector definitions.
type jwtVectorFile struct {
	Version      string             `json:"version"`
	Description  string             `json:"description"`
	MLDSAContext string             `json:"mldsa_context"`
	Valid        []jwtValidVector   `json:"valid"`
	Invalid      []jwtInvalidVector `json:"invalid"`
}

type jwtValidVector struct {
	Name            string `json:"name"`
	ClaimType       string `json:"claim_type"`
	JoseAlg         string `json:"jose_alg"`
	SelfVerifying   bool   `json:"self_verifying"`
	IssuerSeedHex   string `json:"issuer_seed_hex"`
	IssuerPublicKey string `json:"issuer_public_key"`
	IssuerID        string `json:"issuer_id"`
	RawIssuerPubHex string `json:"raw_issuer_public_key_hex"`
	Subject         string `json:"subject"`
	SubjectPubKey   string `json:"subject_public_key,omitempty"`
	SigningInput    string `json:"signing_input"`
	SignatureHex    string `json:"signature_hex"`
	Token           string `json:"token"`
}

type jwtInvalidVector struct {
	Name          string   `json:"name"`
	Token         string   `json:"token"`
	IssuerKey     string   `json:"issuer_key,omitempty"`
	AllowedAlgs   []string `json:"allowed_algs,omitempty"`
	ExpectedError string   `json:"expected_error,omitempty"`
	Comment       string   `json:"comment"`
}

func fromFixedRawSeed(t *testing.T, prefix nkeys.PrefixByte, alg nkeys.Alg, hexSeed string) nkeys.KeyPair {
	t.Helper()
	raw, err := hex.DecodeString(hexSeed)
	AssertNoError(err, t)
	kp, err := nkeys.FromRawSeed(prefix, alg, raw)
	AssertNoError(err, t)
	return kp
}

func makeValidVector(t *testing.T, name string, claimType ClaimType, selfVerifying bool, seedHex string, signer nkeys.KeyPair, prefix nkeys.PrefixByte, tok string, subject, subjectPub string) jwtValidVector {
	t.Helper()
	pub, err := signer.PublicKey()
	AssertNoError(err, t)
	id, err := signer.ID()
	AssertNoError(err, t)
	_, rawPub, err := nkeys.Decode(prefix, []byte(pub))
	AssertNoError(err, t)
	chunks := strings.Split(tok, ".")
	AssertEquals(3, len(chunks), t)
	sigBytes, err := base64.RawURLEncoding.DecodeString(chunks[2])
	AssertNoError(err, t)
	hdr, err := parseHeaders(chunks[0])
	AssertNoError(err, t)

	return jwtValidVector{
		Name:            name,
		ClaimType:       string(claimType),
		JoseAlg:         hdr.Algorithm,
		SelfVerifying:   selfVerifying,
		IssuerSeedHex:   seedHex,
		IssuerPublicKey: pub,
		IssuerID:        id,
		RawIssuerPubHex: hex.EncodeToString(rawPub),
		Subject:         subject,
		SubjectPubKey:   subjectPub,
		SigningInput:    chunks[0] + "." + chunks[1],
		SignatureHex:    hex.EncodeToString(sigBytes),
		Token:           tok,
	}
}

func buildJWTVectors(t *testing.T) jwtVectorFile {
	t.Helper()

	op44Seed := "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	op65Seed := "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
	op87Seed := "02030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2021"
	opEdSeed := "030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122"
	accEdSeed := "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f"
	acc44Seed := "1112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f30"
	acc44SKSeed := "12131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f3031"
	acc87Seed := "131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132"
	usr44Seed := "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"
	usrEdSeed := "2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40"
	srv44Seed := "303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f"
	xwingSeed := "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f"

	op44 := fromFixedRawSeed(t, nkeys.PrefixByteOperator, nkeys.AlgMLDSA44, op44Seed)
	op65 := fromFixedRawSeed(t, nkeys.PrefixByteOperator, nkeys.AlgMLDSA65, op65Seed)
	op87 := fromFixedRawSeed(t, nkeys.PrefixByteOperator, nkeys.AlgMLDSA87, op87Seed)
	opEd := fromFixedRawSeed(t, nkeys.PrefixByteOperator, nkeys.AlgEd25519, opEdSeed)
	accEd := fromFixedRawSeed(t, nkeys.PrefixByteAccount, nkeys.AlgEd25519, accEdSeed)
	acc44 := fromFixedRawSeed(t, nkeys.PrefixByteAccount, nkeys.AlgMLDSA44, acc44Seed)
	acc44SK := fromFixedRawSeed(t, nkeys.PrefixByteAccount, nkeys.AlgMLDSA44, acc44SKSeed)
	acc87 := fromFixedRawSeed(t, nkeys.PrefixByteAccount, nkeys.AlgMLDSA87, acc87Seed)
	usr44 := fromFixedRawSeed(t, nkeys.PrefixByteUser, nkeys.AlgMLDSA44, usr44Seed)
	usrEd := fromFixedRawSeed(t, nkeys.PrefixByteUser, nkeys.AlgEd25519, usrEdSeed)
	srv44 := fromFixedRawSeed(t, nkeys.PrefixByteServer, nkeys.AlgMLDSA44, srv44Seed)
	xwing := fromFixedRawSeed(t, nkeys.PrefixByteCurve, nkeys.AlgXWingMLDSA44, xwingSeed)

	op44Pub, _ := op44.PublicKey()
	op44ID, _ := op44.ID()
	op65Pub, _ := op65.PublicKey()
	op65ID, _ := op65.ID()
	op87Pub, _ := op87.PublicKey()
	op87ID, _ := op87.ID()
	opEdPub, _ := opEd.PublicKey()
	accEdPub, _ := accEd.PublicKey()
	acc44Pub, _ := acc44.PublicKey()
	acc44ID, _ := acc44.ID()
	acc44SKPub, _ := acc44SK.PublicKey()
	acc87Pub, _ := acc87.PublicKey()
	acc87ID, _ := acc87.ID()
	usr44Pub, _ := usr44.PublicKey()
	usr44ID, _ := usr44.ID()
	usrEdPub, _ := usrEd.PublicKey()
	srv44ID, _ := srv44.ID()
	xwingPub, _ := xwing.PublicKey()

	var valid []jwtValidVector

	// 1. Self-signed ML-DSA-44 Operator with both PQ and legacy Ed25519 signing keys.
	oc44 := NewOperatorClaims(op44Pub)
	oc44.Name = "OP-MLDSA44"
	oc44.SigningKeys.Add(opEdPub, op65Pub)
	oc44Tok, err := oc44.Encode(op44)
	AssertNoError(err, t)
	valid = append(valid, makeValidVector(t, "operator-mldsa44-self", OperatorClaim, true, op44Seed, op44, nkeys.PrefixByteOperator, oc44Tok, op44ID, op44Pub))

	// 2. Self-signed ML-DSA-65 Operator.
	oc65 := NewOperatorClaims(op65Pub)
	oc65.Name = "OP-MLDSA65"
	oc65Tok, err := oc65.Encode(op65)
	AssertNoError(err, t)
	valid = append(valid, makeValidVector(t, "operator-mldsa65-self", OperatorClaim, true, op65Seed, op65, nkeys.PrefixByteOperator, oc65Tok, op65ID, op65Pub))

	// 3. Self-signed ML-DSA-87 Operator.
	oc87 := NewOperatorClaims(op87Pub)
	oc87.Name = "OP-MLDSA87"
	oc87Tok, err := oc87.Encode(op87)
	AssertNoError(err, t)
	valid = append(valid, makeValidVector(t, "operator-mldsa87-self", OperatorClaim, true, op87Seed, op87, nkeys.PrefixByteOperator, oc87Tok, op87ID, op87Pub))

	// 4. Migrated Account (immutable classical sub = accEdPub, rotated PQ principal public_key = acc44Pub, legacy accEdPub in signing_keys, PQ scoped signing key).
	now := time.Now().UTC().Unix()
	origAC := NewAccountClaims(accEdPub)
	origAC.Name = "APP-MIGRATED"
	origACTok, err := origAC.Encode(opEd)
	AssertNoError(err, t)

	csrAC := NewAccountClaims(accEdPub)
	csrAC.Name = "APP-MIGRATED"
	csrAC.PublicKey = acc44Pub
	csrACTok, err := csrAC.Encode(acc44)
	AssertNoError(err, t)

	// 5. Off-runtime RotationClaims Ed25519 -> ML-DSA-44 (proving consent from accEd and embedding self-signed csrAC).
	rotEdTo44 := NewAccountRotationClaims(accEdPub)
	rotEdTo44.Audience = op44ID
	rotEdTo44.Prev = TokenDigest(origACTok)
	rotEdTo44.AccountJWT = csrACTok
	rotEdTo44.KeepPreviousSigningKey = true
	rotEdTo44.NotBefore = now - 60
	rotEdTo44.Expires = now + 86400
	rotEdTo44Tok, err := rotEdTo44.Encode(accEd)
	AssertNoError(err, t)
	valid = append(valid, makeValidVector(t, "rotation-ed25519-to-mldsa44", RotationClaim, true, accEdSeed, accEd, nkeys.PrefixByteAccount, rotEdTo44Tok, accEdPub, ""))

	// 6. Published migrated Account signed by ML-DSA-44 Operator (sub = accEdPub, public_key = acc44Pub, legacy accEdPub in signing_keys, PQ scoped signing key).
	ac44 := NewAccountClaims(accEdPub)
	ac44.Name = "APP-MIGRATED"
	ac44.PublicKey = acc44Pub
	ac44.SigningKeys.Add(accEdPub)
	scope := NewUserScope()
	scope.Key = acc44SKPub
	scope.Role = "workers"
	scope.Template.Pub.Allow.Add("jobs.>")
	ac44.SigningKeys.AddScopedSigner(scope)
	ac44.RevokeAt(usr44Pub, time.Unix(now-1000, 0))
	ac44Tok, err := ac44.Encode(op44)
	AssertNoError(err, t)
	valid = append(valid, makeValidVector(t, "account-mldsa44-migrated", AccountClaim, false, op44Seed, op44, nkeys.PrefixByteOperator, ac44Tok, accEdPub, acc44Pub))

	// 7. Off-runtime RotationClaims ML-DSA-44 -> ML-DSA-87 (PQ -> PQ hop).
	csr87 := NewAccountClaims(accEdPub)
	csr87.PublicKey = acc87Pub
	csr87Tok, err := csr87.Encode(acc87)
	AssertNoError(err, t)
	rot44To87 := NewAccountRotationClaims(accEdPub)
	rot44To87.Audience = op44ID
	rot44To87.Prev = TokenDigest(ac44Tok)
	rot44To87.AccountJWT = csr87Tok
	rot44To87.NotBefore = now - 60
	rot44To87.Expires = now + 86400
	rot44To87Tok, err := rot44To87.Encode(acc44)
	AssertNoError(err, t)
	valid = append(valid, makeValidVector(t, "rotation-mldsa44-to-mldsa87", RotationClaim, true, acc44Seed, acc44, nkeys.PrefixByteAccount, rot44To87Tok, accEdPub, ""))

	// 8. Scoped ML-DSA-44 User signed by PQ UserScope signing key (issuer_account = immutable accEdPub).
	uc44 := NewUserClaims(usr44Pub)
	uc44.Name = "worker-1"
	uc44.SetScoped(true)
	uc44.IssuerAccount = accEdPub
	uc44Tok, err := uc44.Encode(acc44SK)
	AssertNoError(err, t)
	valid = append(valid, makeValidVector(t, "user-mldsa44-scoped", UserClaim, false, acc44SKSeed, acc44SK, nkeys.PrefixByteAccount, uc44Tok, usr44ID, usr44Pub))

	// 9. Classical Ed25519 User signed by PQ Account (top-down migration).
	ucEd := NewUserClaims(usrEdPub)
	ucEd.Name = "legacy-user"
	ucEd.IssuerAccount = accEdPub
	ucEdTok, err := ucEd.Encode(acc44)
	AssertNoError(err, t)
	valid = append(valid, makeValidVector(t, "user-ed25519-by-mldsa44", UserClaim, false, acc44Seed, acc44, nkeys.PrefixByteAccount, ucEdTok, usrEdPub, ""))

	// 10. Activation signed by migrated PQ exporter using immutable account ID in issuer_account.
	act44 := NewActivationClaims(acc87ID)
	act44.IssuerAccount = accEdPub
	act44.ImportSubject = "svc.>"
	act44.ImportType = Service
	act44Tok, err := act44.Encode(acc44)
	AssertNoError(err, t)
	valid = append(valid, makeValidVector(t, "activation-mldsa44-rolled-exporter", ActivationClaim, false, acc44Seed, acc44, nkeys.PrefixByteAccount, act44Tok, acc87ID, ""))

	// 10. AuthorizationRequest signed by ML-DSA-44 Server with X-Wing XKey (self-verifying).
	req44 := NewAuthorizationRequestClaims(acc44ID)
	req44.Server.Name = "NATS-PQ-1"
	req44.Server.XKey = xwingPub
	req44.UserNkey = usrEdPub
	req44Tok, err := req44.Encode(srv44)
	AssertNoError(err, t)
	valid = append(valid, makeValidVector(t, "auth-request-mldsa44", AuthorizationRequestClaim, true, srv44Seed, srv44, nkeys.PrefixByteServer, req44Tok, acc44ID, ""))

	// 11. AuthorizationResponse signed by ML-DSA-44 Account.
	resp44 := NewAuthorizationResponseClaims(usr44ID)
	resp44.Audience = srv44ID
	resp44.Jwt = uc44Tok
	resp44Tok, err := resp44.Encode(acc44)
	AssertNoError(err, t)
	valid = append(valid, makeValidVector(t, "auth-response-mldsa44", AuthorizationResponseClaim, false, acc44Seed, acc44, nkeys.PrefixByteAccount, resp44Tok, usr44ID, ""))

	// Negative / invalid vectors.
	var invalid []jwtInvalidVector
	ocParts := strings.Split(oc44Tok, ".")

	// Empty-context ML-DSA signature (oracle/cross-domain misuse) must be rejected.
	emptyCtxSig, _ := op44.Sign([]byte(ocParts[0] + "." + ocParts[1]))
	invalid = append(invalid, jwtInvalidVector{
		Name:          "mldsa44-empty-context-rejected",
		Token:         ocParts[0] + "." + ocParts[1] + "." + encodeToString(emptyCtxSig),
		IssuerKey:     op44Pub,
		ExpectedError: "signature verification",
		Comment:       "ML-DSA JWT signed with empty context instead of ContextJWTV2 must fail verification",
	})

	// Lowercase ml-dsa-44 header.
	lowerHdr := encodeToString([]byte(`{"typ":"JWT","alg":"ml-dsa-44"}`))
	lowerSig, _ := op44.SignWithContext([]byte(lowerHdr+"."+ocParts[1]), nkeys.ContextJWTV2)
	invalid = append(invalid, jwtInvalidVector{
		Name:          "lowercase-mldsa44-header",
		Token:         lowerHdr + "." + ocParts[1] + "." + encodeToString(lowerSig),
		ExpectedError: "unexpected",
		Comment:       "RFC 9964 alg values are exact-case; lowercase ml-dsa-44 must be rejected",
	})

	// Unsupported crit header.
	critHdr := encodeToString([]byte(`{"typ":"JWT","alg":"ML-DSA-44","crit":["exp"]}`))
	critSig, _ := op44.SignWithContext([]byte(critHdr+"."+ocParts[1]), nkeys.ContextJWTV2)
	invalid = append(invalid, jwtInvalidVector{
		Name:          "unsupported-crit-header",
		Token:         critHdr + "." + ocParts[1] + "." + encodeToString(critSig),
		ExpectedError: "crit",
		Comment:       "RFC 7515 §4.1.11 unknown critical header extensions must be rejected",
	})

	// Unsupported b64=false header (RFC 7797).
	b64Hdr := encodeToString([]byte(`{"typ":"JWT","alg":"ML-DSA-44","b64":false}`))
	b64Sig, _ := op44.SignWithContext([]byte(b64Hdr+"."+ocParts[1]), nkeys.ContextJWTV2)
	invalid = append(invalid, jwtInvalidVector{
		Name:          "unsupported-b64-false-header",
		Token:         b64Hdr + "." + ocParts[1] + "." + encodeToString(b64Sig),
		ExpectedError: "b64",
		Comment:       "RFC 7797 unencoded payload option b64=false must be rejected",
	})

	// Embedded CR/LF in base64url signature segment.
	invalid = append(invalid, jwtInvalidVector{
		Name:          "crlf-in-signature",
		Token:         ocParts[0] + "." + ocParts[1] + "." + ocParts[2] + "\n",
		IssuerKey:     op44Pub,
		ExpectedError: "base64",
		Comment:       "Strict RFC 4648 base64url rejects embedded CR/LF",
	})

	// Non-zero trailing padding bits in ML-DSA-44 base64url signature.
	badPadSig := []byte(ocParts[2])
	idx := strings.IndexByte("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_", badPadSig[len(badPadSig)-1])
	badPadSig[len(badPadSig)-1] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"[idx^1]
	invalid = append(invalid, jwtInvalidVector{
		Name:          "non-canonical-base64url-trailing-bits",
		Token:         ocParts[0] + "." + ocParts[1] + "." + string(badPadSig),
		IssuerKey:     op44Pub,
		ExpectedError: "illegal base64",
		Comment:       "Strict base64url rejects non-zero unused trailing padding bits",
	})

	// Truncated ML-DSA-44 signature.
	rawOCSig, _ := base64.RawURLEncoding.DecodeString(ocParts[2])
	invalid = append(invalid, jwtInvalidVector{
		Name:          "truncated-mldsa44-signature",
		Token:         ocParts[0] + "." + ocParts[1] + "." + encodeToString(rawOCSig[:len(rawOCSig)-1]),
		IssuerKey:     op44Pub,
		ExpectedError: "signature verification",
		Comment:       "Truncated ML-DSA signature must fail verification",
	})

	// Cross-parameter mismatch: ML-DSA-65 header with ML-DSA-44 issuer key.
	hdr65 := encodeToString([]byte(`{"typ":"JWT","alg":"ML-DSA-65"}`))
	crossParamSig, _ := op65.SignWithContext([]byte(hdr65+"."+ocParts[1]), nkeys.ContextJWTV2)
	invalid = append(invalid, jwtInvalidVector{
		Name:          "cross-parameter-mldsa65-header-mldsa44-issuer",
		Token:         hdr65 + "." + ocParts[1] + "." + encodeToString(crossParamSig),
		IssuerKey:     op44Pub,
		ExpectedError: "ErrAlgorithmMismatch",
		Comment:       "Header alg ML-DSA-65 paired with ML-DSA-44 issuer must fail with ErrAlgorithmMismatch",
	})

	// Algorithm confusion: ed25519-nkey header with ML-DSA-44 issuer ID.
	edHdr := encodeToString([]byte(`{"typ":"JWT","alg":"ed25519-nkey"}`))
	edConfSig, _ := op44.SignWithContext([]byte(edHdr+"."+ocParts[1]), nkeys.ContextJWTV2)
	invalid = append(invalid, jwtInvalidVector{
		Name:          "alg-confusion-ed25519-header-mldsa-issuer",
		Token:         edHdr + "." + ocParts[1] + "." + encodeToString(edConfSig),
		ExpectedError: "ErrAlgorithmMismatch",
		Comment:       "Header alg ed25519-nkey with ML-DSA issuer ID must be rejected",
	})

	// Unbound public_key (subject ID doesn't match public_key hash).
	pqHdr := encodeToString([]byte(`{"typ":"JWT","alg":"ML-DSA-44"}`))
	unboundPay := encodeToString([]byte(fmt.Sprintf(
		`{"jti":"BAD","iat":%d,"iss":%q,"sub":%q,"nats":{"public_key":%q,"type":"operator","version":2}}`,
		now, op44ID, op44ID, op65Pub,
	)))
	unboundSig, _ := op44.SignWithContext([]byte(pqHdr+"."+unboundPay), nkeys.ContextJWTV2)
	invalid = append(invalid, jwtInvalidVector{
		Name:          "unbound-subject-public-key",
		Token:         pqHdr + "." + unboundPay + "." + encodeToString(unboundSig),
		ExpectedError: "does not match",
		Comment:       "public_key must match canonical sub ID via MatchPublicKeyToID",
	})

	// Monotonic rule violation: Ed25519 issuer signing PQ user.
	monoPay := encodeToString([]byte(fmt.Sprintf(
		`{"jti":"MONO","iat":%d,"iss":%q,"sub":%q,"nats":{"public_key":%q,"type":"user","version":2}}`,
		now, accEdPub, usr44ID, usr44Pub,
	)))
	monoSig, _ := accEd.Sign([]byte(edHdr + "." + monoPay))
	invalid = append(invalid, jwtInvalidVector{
		Name:          "monotonic-ed25519-issuer-pq-user",
		Token:         edHdr + "." + monoPay + "." + encodeToString(monoSig),
		ExpectedError: "ErrAlgorithmMismatch",
		Comment:       "Classical Ed25519 account cannot sign a PQ user subject",
	})

	// Legacy predecessors field embedded in Account JWT is rejected.
	legacyPredPay := encodeToString([]byte(fmt.Sprintf(
		`{"jti":"LEGACYPRED","iat":%d,"iss":%q,"sub":%q,"nats":{"public_key":%q,"predecessors":[{"account":%q,"token":"legacy","linked_at":%d}],"type":"account","version":2}}`,
		now, op44ID, acc44ID, acc44Pub, accEdPub, now,
	)))
	legacyPredSig, _ := op44.SignWithContext([]byte(pqHdr+"."+legacyPredPay), nkeys.ContextJWTV2)
	invalid = append(invalid, jwtInvalidVector{
		Name:          "legacy-predecessors-in-account",
		Token:         pqHdr + "." + legacyPredPay + "." + encodeToString(legacyPredSig),
		IssuerKey:     op44Pub,
		ExpectedError: "predecessors",
		Comment:       "Account JWT decode must reject unsupported legacy predecessors field",
	})

	// AuthorizationRequest with server_id.id != iss.
	srv44Pub, _ := srv44.PublicKey()
	otherSrvKP := fromFixedRawSeed(t, nkeys.PrefixByteServer, nkeys.AlgMLDSA44, "3132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f50")
	otherSrvID, _ := otherSrvKP.ID()
	badAuthReqPay := encodeToString([]byte(fmt.Sprintf(
		`{"jti":"BADREQ","iat":%d,"iss":%q,"sub":%q,"nats":{"server_id":{"id":%q,"public_key":%q},"type":"authorization_request","version":2}}`,
		now, otherSrvID, acc44ID, srv44ID, srv44Pub,
	)))
	badAuthReqSig, _ := srv44.SignWithContext([]byte(pqHdr+"."+badAuthReqPay), nkeys.ContextJWTV2)
	invalid = append(invalid, jwtInvalidVector{
		Name:          "auth-request-server-id-mismatch",
		Token:         pqHdr + "." + badAuthReqPay + "." + encodeToString(badAuthReqSig),
		ExpectedError: "server_id.id",
		Comment:       "AuthorizationRequest self-verification requires server_id.id == iss",
	})

	// Rotation token carrying forbidden issuer_account.
	badRotPay := encodeToString([]byte(fmt.Sprintf(
		`{"jti":"BADROT","iat":%d,"iss":%q,"sub":%q,"aud":%q,"exp":%d,"issuer_account":%q,"nats":{"type":"rotation","version":2,"prev":%q,"account_jwt":%q}}`,
		now, accEdPub, accEdPub, op44ID, now+86400, accEdPub, TokenDigest(origACTok), csrACTok,
	)))
	badRotSig, _ := accEd.Sign([]byte(edHdr + "." + badRotPay))
	invalid = append(invalid, jwtInvalidVector{
		Name:          "rotation-forbidden-issuer-account",
		Token:         edHdr + "." + badRotPay + "." + encodeToString(badRotSig),
		ExpectedError: "issuer_account",
		Comment:       "RotationClaims must reject forbidden issuer_account",
	})

	// Policy restriction: ML-DSA-44 token rejected under ML-DSA-87-only allowlist.
	invalid = append(invalid, jwtInvalidVector{
		Name:          "policy-mldsa44-rejected-under-mldsa87-only",
		Token:         oc44Tok,
		IssuerKey:     op44Pub,
		AllowedAlgs:   []string{AlgorithmMLDSA87},
		ExpectedError: "ErrAlgorithmNotAllowed",
		Comment:       "VerifyOption WithAllowedAlgorithms must reject disallowed algorithms",
	})

	return jwtVectorFile{
		Version:      "1",
		Description:  "Post-quantum NATS JWT (RFC 9964 ML-DSA + Ed25519) cross-language verification test vectors. ML-DSA signatures use hedged FIPS 204 ML-DSA with domain-separation context \"NATS jwt v2\" and RFC 7515 compact JWS signing input.",
		MLDSAContext: nkeys.ContextJWTV2,
		Valid:        valid,
		Invalid:      invalid,
	}
}

func TestPQCrossLanguageVectors(t *testing.T) {
	vecPath := filepath.Join("testvectors", "jwt_pq_vectors.json")
	if *updateVectors {
		vf := buildJWTVectors(t)
		AssertNoError(os.MkdirAll(filepath.Dir(vecPath), 0o755), t)
		data, err := json.MarshalIndent(vf, "", "  ")
		AssertNoError(err, t)
		data = append(data, '\n')
		AssertNoError(os.WriteFile(vecPath, data, 0o644), t)
	}

	raw, err := os.ReadFile(vecPath)
	AssertNoError(err, t)
	var vf jwtVectorFile
	AssertNoError(json.Unmarshal(raw, &vf), t)
	if len(vf.Valid) == 0 || len(vf.Invalid) == 0 {
		t.Fatal("expected non-empty valid and invalid vector sets")
	}

	for _, v := range vf.Valid {
		v := v
		t.Run("valid/"+v.Name, func(t *testing.T) {
			// 1. Verify via jwt/v2 APIs.
			ut, err := ParseUnverified(v.Token)
			AssertNoError(err, t)
			AssertEquals(v.JoseAlg, ut.Algorithm(), t)
			AssertEquals(v.IssuerID, ut.Issuer(), t)
			AssertEquals(v.Subject, ut.Subject(), t)

			var verified Claims
			if v.SelfVerifying {
				verified, err = Decode(v.Token)
				AssertNoError(err, t)
			} else {
				if _, err := Decode(v.Token); !errors.Is(err, ErrIssuerKeyRequired) {
					t.Fatalf("expected ErrIssuerKeyRequired from Decode for %s, got: %v", v.Name, err)
				}
				verified, err = DecodeWithKey(v.Token, v.IssuerPublicKey)
				AssertNoError(err, t)
			}
			AssertEquals(ClaimType(v.ClaimType), verified.ClaimType(), t)

			// 2. Independent raw Go stdlib crypto/mldsa or crypto/ed25519 RFC 9964 verification.
			rawPub, err := hex.DecodeString(v.RawIssuerPubHex)
			AssertNoError(err, t)
			sigBytes, err := hex.DecodeString(v.SignatureHex)
			AssertNoError(err, t)
			switch v.JoseAlg {
			case AlgorithmNkey:
				AssertTrue(ed25519.Verify(ed25519.PublicKey(rawPub), []byte(v.SigningInput), sigBytes), t)
			case AlgorithmMLDSA44, AlgorithmMLDSA65, AlgorithmMLDSA87:
				alg, ok := nkeyAlgForHeader(v.JoseAlg)
				AssertTrue(ok, t)
				pk, err := mldsa.NewPublicKey(mldsaParamsForAlg(t, alg), rawPub)
				AssertNoError(err, t)
				AssertNoError(mldsa.Verify(pk, []byte(v.SigningInput), sigBytes, &mldsa.Options{Context: nkeys.ContextJWTV2}), t)
				if err := mldsa.Verify(pk, []byte(v.SigningInput), sigBytes, nil); err == nil {
					t.Fatalf("expected empty-context verify to fail for %s", v.Name)
				}
			default:
				t.Fatalf("unexpected jose_alg %q", v.JoseAlg)
			}
		})
	}

	for _, iv := range vf.Invalid {
		iv := iv
		t.Run("invalid/"+iv.Name, func(t *testing.T) {
			var opts []VerifyOption
			if len(iv.AllowedAlgs) > 0 {
				opts = append(opts, WithAllowedAlgorithms(iv.AllowedAlgs...))
			}
			var err error
			if iv.IssuerKey != "" {
				_, err = DecodeWithKey(iv.Token, iv.IssuerKey, opts...)
			} else {
				_, err = DecodeWithOptions(iv.Token, opts...)
			}
			if err == nil {
				t.Fatalf("expected invalid vector %q (%s) to be rejected", iv.Name, iv.Comment)
			}
			switch iv.ExpectedError {
			case "":
			case "ErrAlgorithmNotAllowed":
				if !errors.Is(err, ErrAlgorithmNotAllowed) {
					t.Fatalf("vector %q: expected ErrAlgorithmNotAllowed, got: %v", iv.Name, err)
				}
			case "ErrAlgorithmMismatch":
				if !errors.Is(err, ErrAlgorithmMismatch) {
					t.Fatalf("vector %q: expected ErrAlgorithmMismatch, got: %v", iv.Name, err)
				}
			case "ErrIssuerKeyRequired":
				if !errors.Is(err, ErrIssuerKeyRequired) {
					t.Fatalf("vector %q: expected ErrIssuerKeyRequired, got: %v", iv.Name, err)
				}
			default:
				if !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(iv.ExpectedError)) {
					t.Fatalf("vector %q: expected error containing %q, got: %v", iv.Name, iv.ExpectedError, err)
				}
			}
		})
	}
}

func FuzzParseUnverified(f *testing.F) {
	// Seed with valid classical, PQ, and malformed inputs.
	edKP, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgEd25519)
	edPub, _ := edKP.PublicKey()
	edTok, _ := NewOperatorClaims(edPub).Encode(edKP)

	pqKP, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA44)
	pqPub, _ := pqKP.PublicKey()
	pqTok, _ := NewOperatorClaims(pqPub).Encode(pqKP)

	f.Add(edTok)
	f.Add(pqTok)
	f.Add("a.b.c")
	f.Add("..")
	f.Add("")

	f.Fuzz(func(t *testing.T, input string) {
		ut, err := ParseUnverified(input)
		if err == nil && ut != nil {
			_ = ut.Type()
			_ = ut.Algorithm()
			_ = ut.Issuer()
			_ = ut.IssuerAccount()
			_ = ut.Subject()
			c := ut.UnverifiedClaims()
			if c != nil {
				c.Validate(CreateValidationResults())
			}
		}
		_, _ = ParseGenericUnverified(input)
		_, _ = Decode(input)
	})
}

func TestPQJWTDomainSeparationContext(t *testing.T) {
	for _, alg := range []nkeys.Alg{nkeys.AlgMLDSA44, nkeys.AlgMLDSA65, nkeys.AlgMLDSA87} {
		t.Run(alg.String(), func(t *testing.T) {
			op, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, alg)
			if err != nil {
				t.Fatal(err)
			}
			opPub, err := op.PublicKey()
			if err != nil {
				t.Fatal(err)
			}
			oc := NewOperatorClaims(opPub)
			oc.Name = "CTX-TEST"
			tok, err := oc.Encode(op)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := DecodeOperatorClaims(tok); err != nil {
				t.Fatalf("DecodeOperatorClaims(valid) = %v", err)
			}

			parts := strings.Split(tok, ".")
			if len(parts) != 3 {
				t.Fatalf("expected 3 JWT parts, got %d", len(parts))
			}
			signingInput := parts[0] + "." + parts[1]
			sigBytes, err := decodeString(parts[2])
			if err != nil {
				t.Fatal(err)
			}

			// Valid JWT signature must verify ONLY under nkeys.ContextJWTV2, never empty or auth nonce context.
			if err := op.VerifyWithContext([]byte(signingInput), sigBytes, nkeys.ContextJWTV2); err != nil {
				t.Fatalf("VerifyWithContext(ContextJWTV2) = %v", err)
			}
			if err := op.Verify([]byte(signingInput), sigBytes); err == nil {
				t.Fatal("expected PQ JWT signature to fail empty-context Verify")
			}
			if err := op.VerifyWithContext([]byte(signingInput), sigBytes, nkeys.ContextClientAuthNonceV1); err == nil {
				t.Fatal("expected PQ JWT signature to fail client-auth-nonce context Verify")
			}

			// Forging a token using empty-context Sign() or client-auth-nonce context must be rejected.
			for _, badCtx := range []string{"", nkeys.ContextClientAuthNonceV1, nkeys.ContextLeafAuthNonceV1} {
				badSig, err := op.SignWithContext([]byte(signingInput), badCtx)
				if err != nil {
					t.Fatal(err)
				}
				forged := signingInput + "." + encodeToString(badSig)
				if _, err := DecodeOperatorClaims(forged); err == nil {
					t.Fatalf("expected forged JWT signed with context %q to fail verification", badCtx)
				}
			}

			// External SignFn must also sign with nkeys.ContextJWTV2 for PQ keys.
			if _, err := oc.EncodeWithSigner(op, func(_ string, data []byte) ([]byte, error) {
				return op.Sign(data)
			}); err == nil {
				t.Fatal("expected EncodeWithSigner with empty-context SignFn to fail for PQ key")
			}
			extTok, err := oc.EncodeWithSigner(op, func(_ string, data []byte) ([]byte, error) {
				return op.SignWithContext(data, nkeys.ContextJWTV2)
			})
			if err != nil {
				t.Fatalf("EncodeWithSigner(ContextJWTV2) = %v", err)
			}
			if _, err := DecodeOperatorClaims(extTok); err != nil {
				t.Fatalf("DecodeOperatorClaims(extTok) = %v", err)
			}
		})
	}
}
