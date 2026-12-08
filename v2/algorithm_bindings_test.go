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
	"errors"
	"strings"
	"testing"

	"github.com/nats-io/nkeys"
)

func edPair(t *testing.T, prefix nkeys.PrefixByte) (nkeys.KeyPair, string) {
	t.Helper()
	kp, err := nkeys.CreatePairWithAlg(prefix, nkeys.AlgEd25519)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := kp.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	return kp, pub
}

func pqPair(t *testing.T, prefix nkeys.PrefixByte) (nkeys.KeyPair, string) {
	t.Helper()
	kp, err := nkeys.CreatePairWithAlg(prefix, nkeys.AlgMLDSA44)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := kp.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	return kp, pub
}

// forge signs a claim with kp without running the claim's own encode checks,
// so the decode path can be exercised on tokens encode would refuse.
func forge(t *testing.T, c Claims, cd *ClaimsData, kp nkeys.KeyPair) string {
	t.Helper()
	switch v := c.(type) {
	case *OperatorClaims:
		v.Type = OperatorClaim
	case *AccountClaims:
		v.Type = AccountClaim
	case *UserClaims:
		v.Type = UserClaim
	}
	alg, err := headerAlgForNKeyAlg(kp.Algorithm())
	if err != nil {
		t.Fatal(err)
	}
	tok, err := cd.doEncode(&Header{TokenTypeJwt, alg}, kp, c, nil)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func TestAlgorithmBindings(t *testing.T) {
	edOp, _ := edPair(t, nkeys.PrefixByteOperator)
	pqOp, pqOpPub := pqPair(t, nkeys.PrefixByteOperator)
	edAcc, edAccPub := edPair(t, nkeys.PrefixByteAccount)
	_, pqAccPub := pqPair(t, nkeys.PrefixByteAccount)
	_, pqSKPub := pqPair(t, nkeys.PrefixByteAccount)
	_, edSKPub := edPair(t, nkeys.PrefixByteAccount)
	_, edUsrPub := edPair(t, nkeys.PrefixByteUser)
	_, pqUsrPub := pqPair(t, nkeys.PrefixByteUser)

	type tc struct {
		name   string
		claim  func() (Claims, *ClaimsData)
		signer nkeys.KeyPair
		issue  string // expected issue; "" means allowed
	}
	cases := []tc{
		{"pq operator, classical signer", func() (Claims, *ClaimsData) {
			c := NewOperatorClaims(pqOpPub)
			return c, &c.ClaimsData
		}, edOp, "classical issuer cannot sign post-quantum operator"},
		{"pq operator, pq signer", func() (Claims, *ClaimsData) {
			c := NewOperatorClaims(pqOpPub)
			return c, &c.ClaimsData
		}, pqOp, ""},
		{"pq account, classical signer", func() (Claims, *ClaimsData) {
			c := NewAccountClaims(pqAccPub)
			return c, &c.ClaimsData
		}, edOp, "classical issuer cannot sign post-quantum account"},
		{"classical account with pq public_key, classical signer", func() (Claims, *ClaimsData) {
			c := NewAccountClaims(edAccPub)
			c.PublicKey = pqAccPub
			return c, &c.ClaimsData
		}, edOp, "classical issuer cannot sign post-quantum account"},
		{"classical account with pq signing key, classical signer", func() (Claims, *ClaimsData) {
			c := NewAccountClaims(edAccPub)
			c.SigningKeys.Add(pqSKPub)
			return c, &c.ClaimsData
		}, edOp, "classical issuer cannot sign account with post-quantum signing keys"},
		{"classical account with pq signing key, pq signer", func() (Claims, *ClaimsData) {
			c := NewAccountClaims(edAccPub)
			c.SigningKeys.Add(pqSKPub)
			return c, &c.ClaimsData
		}, pqOp, ""},
		{"classical account with classical signing key, classical signer", func() (Claims, *ClaimsData) {
			c := NewAccountClaims(edAccPub)
			c.SigningKeys.Add(edSKPub)
			return c, &c.ClaimsData
		}, edOp, ""},
		{"pq user, classical signer", func() (Claims, *ClaimsData) {
			c := NewUserClaims(pqUsrPub)
			return c, &c.ClaimsData
		}, edAcc, "classical issuer cannot sign post-quantum user"},
		{"classical user, classical signer", func() (Claims, *ClaimsData) {
			c := NewUserClaims(edUsrPub)
			return c, &c.ClaimsData
		}, edAcc, ""},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			// encode
			claim, _ := c.claim()
			var err error
			switch v := claim.(type) {
			case *OperatorClaims:
				_, err = v.Encode(c.signer)
			case *AccountClaims:
				_, err = v.Encode(c.signer)
			case *UserClaims:
				_, err = v.Encode(c.signer)
			}
			if c.issue == "" {
				if err != nil {
					t.Fatalf("encode: unexpected error: %v", err)
				}
			} else {
				if !errors.Is(err, ErrAlgorithmMismatch) || !strings.Contains(err.Error(), c.issue) {
					t.Fatalf("encode: expected %q wrapping ErrAlgorithmMismatch, got %v", c.issue, err)
				}
			}

			// decode, and Validate on what was signed
			claim, cd := c.claim()
			tok := forge(t, claim, cd, c.signer)
			_, err = ParseUnverified(tok)
			if c.issue == "" {
				if err != nil {
					t.Fatalf("decode: unexpected error: %v", err)
				}
			} else if !errors.Is(err, ErrAlgorithmMismatch) || !strings.Contains(err.Error(), c.issue) {
				t.Fatalf("decode: expected %q wrapping ErrAlgorithmMismatch, got %v", c.issue, err)
			}

			vr := CreateValidationResults()
			claim.Validate(vr)
			found := false
			for _, i := range vr.Issues {
				if i.Description == c.issue {
					found = true
				}
			}
			if c.issue != "" && !found {
				t.Fatalf("validate: expected issue %q, got %v", c.issue, vr.Issues)
			}
			if c.issue == "" {
				for _, i := range vr.Issues {
					if strings.Contains(i.Description, "classical issuer cannot sign") {
						t.Fatalf("validate: unexpected issue %q", i.Description)
					}
				}
			}
		})
	}
}

func TestAlgorithmBindingsNotAppliedToActivations(t *testing.T) {
	// an activation's subject is the importer; a classical exporter may grant
	// access to a post-quantum importer, so the monotonic rule must not apply.
	edAcc, _ := edPair(t, nkeys.PrefixByteAccount)
	_, pqImpPub := pqPair(t, nkeys.PrefixByteAccount)
	act := NewActivationClaims(pqImpPub)
	act.ImportSubject = "orders.>"
	act.ImportType = Service
	tok, err := act.Encode(edAcc)
	if err != nil {
		t.Fatalf("encode activation: %v", err)
	}
	if _, err := DecodeActivationClaims(tok); err != nil {
		t.Fatalf("decode activation: %v", err)
	}
}

func TestAlgorithmBindingIssueNil(t *testing.T) {
	if issue := algorithmBindingIssue(nil, nkeys.AlgEd25519); issue != "" {
		t.Fatalf("expected no issue for nil claim, got %q", issue)
	}
	if err := checkAlgorithmBindings(nil, nkeys.AlgEd25519); err != nil {
		t.Fatalf("expected no error for nil claim, got %v", err)
	}
}
