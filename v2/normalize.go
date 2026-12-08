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

import "github.com/nats-io/nkeys"

// Normalize rewrites the claim into its canonical form: full post-quantum
// public keys in fields that reference other entities become IDs, a
// post-quantum subject given as a full key becomes its ID with the key moved
// to public_key, and a classical public_key equal to the subject is cleared.
//
// Normalize never fails. Values that are not recognizable keys of the
// expected kind are left unchanged for Validate to report. Encode calls
// Normalize, so calling it directly is only needed to compare or edit
// values in canonical form before encoding.
func (a *AccountClaims) Normalize() {
	a.Subject, a.PublicKey = normalizeSubjectKey(a.Subject, a.PublicKey)
	clearClassicalPublicKey(&a.ClaimsData, &a.PublicKey)
	for _, im := range a.Imports {
		if im != nil && im.Account != "" {
			im.Account = normalizeIDIfPublicKey(im.Account, nkeys.PrefixByteAccount)
		}
	}
	a.Authorization.normalize()
}

// Normalize rewrites the claim into its canonical form. See AccountClaims.Normalize.
func (oc *OperatorClaims) Normalize() {
	oc.Subject, oc.PublicKey = normalizeSubjectKey(oc.Subject, oc.PublicKey)
	clearClassicalPublicKey(&oc.ClaimsData, &oc.PublicKey)
	oc.SystemAccount = normalizeIDIfPublicKey(oc.SystemAccount, nkeys.PrefixByteAccount)
}

// Normalize rewrites the claim into its canonical form. See AccountClaims.Normalize.
func (u *UserClaims) Normalize() {
	u.Subject, u.PublicKey = normalizeSubjectKey(u.Subject, u.PublicKey)
	clearClassicalPublicKey(&u.ClaimsData, &u.PublicKey)
	u.IssuerAccount = normalizeIDIfPublicKey(u.IssuerAccount, nkeys.PrefixByteAccount)
}

// Normalize rewrites the claim into its canonical form. See AccountClaims.Normalize.
func (a *ActivationClaims) Normalize() {
	a.Subject = normalizeIDIfPublicKey(a.Subject, nkeys.PrefixByteAccount)
	a.IssuerAccount = normalizeIDIfPublicKey(a.IssuerAccount, nkeys.PrefixByteAccount)
}

// Normalize rewrites the claim into its canonical form. See AccountClaims.Normalize.
func (ar *AuthorizationResponseClaims) Normalize() {
	ar.Subject = normalizeIDIfPublicKey(ar.Subject, nkeys.PrefixByteUser)
	ar.Audience = normalizeIDIfPublicKey(ar.Audience, nkeys.PrefixByteServer)
	ar.IssuerAccount = normalizeIDIfPublicKey(ar.IssuerAccount, nkeys.PrefixByteAccount)
}

// clearClassicalPublicKey drops a public_key that only repeats a classical
// subject; classical subjects are their own public key.
func clearClassicalPublicKey(cd *ClaimsData, pub *string) {
	if !nkeys.Algorithm(cd.Subject).IsPostQuantum() && *pub == cd.Subject {
		*pub = ""
	}
}

func (ac *ExternalAuthorization) normalize() {
	for i, u := range ac.AuthUsers {
		ac.AuthUsers[i] = normalizeIDIfPublicKey(u, nkeys.PrefixByteUser)
	}
	for i, acc := range ac.AllowedAccounts {
		ac.AllowedAccounts[i] = normalizeAllowedAccount(acc)
	}
}

func normalizeAllowedAccount(acc string) string {
	if acc == AnyAccount {
		return acc
	}
	return normalizeIDIfPublicKey(acc, nkeys.PrefixByteAccount)
}

// AddAuthUsers adds users allowed to issue authorization responses. Full
// post-quantum user public keys are stored as their IDs.
func (ac *ExternalAuthorization) AddAuthUsers(users ...string) {
	for _, u := range users {
		ac.AuthUsers.Add(normalizeIDIfPublicKey(u, nkeys.PrefixByteUser))
	}
}

// RemoveAuthUsers removes users given as IDs or full public keys.
func (ac *ExternalAuthorization) RemoveAuthUsers(users ...string) {
	for _, u := range users {
		ac.AuthUsers.Remove(normalizeIDIfPublicKey(u, nkeys.PrefixByteUser))
	}
}

// HasAuthUser reports whether the user, given as an ID or full public key,
// is an auth user.
func (ac *ExternalAuthorization) HasAuthUser(user string) bool {
	return ac.AuthUsers.Contains(normalizeIDIfPublicKey(user, nkeys.PrefixByteUser))
}

// AddAllowedAccounts adds accounts whose users are sent to the auth callout.
// Full post-quantum account public keys are stored as their IDs; AnyAccount
// is kept as is.
func (ac *ExternalAuthorization) AddAllowedAccounts(accounts ...string) {
	for _, acc := range accounts {
		ac.AllowedAccounts.Add(normalizeAllowedAccount(acc))
	}
}

// RemoveAllowedAccounts removes accounts given as IDs or full public keys.
func (ac *ExternalAuthorization) RemoveAllowedAccounts(accounts ...string) {
	for _, acc := range accounts {
		ac.AllowedAccounts.Remove(normalizeAllowedAccount(acc))
	}
}

// HasAllowedAccount reports whether the account, given as an ID or full
// public key, is an allowed account.
func (ac *ExternalAuthorization) HasAllowedAccount(account string) bool {
	return ac.AllowedAccounts.Contains(normalizeAllowedAccount(account))
}
