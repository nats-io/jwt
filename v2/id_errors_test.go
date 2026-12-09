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
	"fmt"
	"testing"

	"github.com/nats-io/nkeys"
)

func pqPublicKey(t *testing.T, prefix nkeys.PrefixByte) string {
	t.Helper()
	kp, err := nkeys.CreatePairWithAlg(prefix, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	pub, err := kp.PublicKey()
	AssertNoError(err, t)
	return pub
}

func requireValidationError(t *testing.T, what string, c interface{ Validate(*ValidationResults) }, want string) {
	t.Helper()
	vr := CreateValidationResults()
	c.Validate(vr)
	for _, err := range vr.Errors() {
		if err.Error() == want {
			return
		}
	}
	t.Fatalf("%s: no error %q in %v", what, want, vr.Errors())
}

// TestIDFieldErrorsQuoteValue checks that a field that must hold an ID, given
// a full post-quantum public key, is reported with the value it holds.
func TestIDFieldErrorsQuoteValue(t *testing.T) {
	user := pqPublicKey(t, nkeys.PrefixByteUser)
	account := pqPublicKey(t, nkeys.PrefixByteAccount)
	server := pqPublicKey(t, nkeys.PrefixByteServer)
	edUser := publicKey(createUserNKey(t), t)
	edAccount := publicKey(createAccountNKey(t), t)
	edServer := publicKey(createServerNKey(t), t)

	ac := NewAccountClaims(edAccount)
	ac.Authorization.AuthUsers = StringList{user}
	ac.Authorization.AllowedAccounts = StringList{account}
	requireValidationError(t, "auth user", ac, fmt.Sprintf("AuthUser %q is not a valid user ID", user))
	requireValidationError(t, "allowed account", ac, fmt.Sprintf("Account %q is not a valid account ID", account))

	oc := NewOperatorClaims(publicKey(createOperatorNKey(t), t))
	oc.SystemAccount = account
	requireValidationError(t, "system account", oc, fmt.Sprintf("%q is not an account ID", account))

	act := NewActivationClaims(edAccount)
	act.ImportSubject = "foo"
	act.IssuerAccount = account
	requireValidationError(t, "activation issuer account", act, fmt.Sprintf("account_id %q is not an account ID", account))

	uc := NewUserClaims(edUser)
	uc.IssuerAccount = account
	requireValidationError(t, "user issuer account", uc, fmt.Sprintf("account_id %q is not an account ID", account))

	rc := NewAuthorizationResponseClaims(edUser)
	rc.Subject = user // the constructor stores the ID; set the full key directly
	rc.Audience = server
	rc.Error = "bad"
	rc.IssuerAccount = account
	requireValidationError(t, "response subject", rc, fmt.Sprintf("Subject %q must be a user ID", user))
	requireValidationError(t, "response audience", rc, fmt.Sprintf("Audience %q must be a server ID", server))
	requireValidationError(t, "response issuer account", rc, fmt.Sprintf("issuer_account %q is not an account ID", account))

	// classical keys are their own IDs
	rc = NewAuthorizationResponseClaims(edUser)
	rc.Audience = edServer
	rc.Error = "bad"
	vr := CreateValidationResults()
	rc.Validate(vr)
	if !vr.IsEmpty() {
		t.Fatalf("classical response: %v", vr.Errors())
	}
}

// TestEncodeSubjectErrorQuotesValue checks that encode reports a subject that
// is not an ID with the value it holds.
func TestEncodeSubjectErrorQuotesValue(t *testing.T) {
	okp := createOperatorNKey(t)
	oc := NewOperatorClaims("bad")
	_, err := oc.Encode(okp)
	if err == nil || err.Error() != `expected subject "bad" to be an operator ID` {
		t.Fatalf("operator encode: %v", err)
	}

	akp := createAccountNKey(t)
	uc := NewUserClaims("bad")
	_, err = uc.Encode(akp)
	if err == nil || err.Error() != `expected subject "bad" to be user ID` {
		t.Fatalf("user encode: %v", err)
	}
}
