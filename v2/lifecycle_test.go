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
	"reflect"
	"strings"
	"testing"

	"github.com/nats-io/nkeys"
)

type upgradeKey struct {
	kp  nkeys.KeyPair
	pub string
	id  string
}

func newUpgradeKey(t *testing.T, prefix nkeys.PrefixByte, alg nkeys.Alg) upgradeKey {
	t.Helper()
	kp, err := nkeys.CreatePairWithAlg(prefix, alg)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := kp.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	id, err := kp.ID()
	if err != nil {
		t.Fatal(err)
	}
	return upgradeKey{kp: kp, pub: pub, id: id}
}

func decodeOperator(t *testing.T, tok string, issuer string) *OperatorClaims {
	t.Helper()
	c, err := DecodeWithKey(tok, issuer)
	if err != nil {
		t.Fatalf("decode operator: %v", err)
	}
	return c.(*OperatorClaims)
}

func decodeAccount(t *testing.T, tok string, issuer string) *AccountClaims {
	t.Helper()
	c, err := DecodeWithKey(tok, issuer)
	if err != nil {
		t.Fatalf("decode account: %v", err)
	}
	return c.(*AccountClaims)
}

func decodeUser(t *testing.T, tok string, issuer string) *UserClaims {
	t.Helper()
	c, err := DecodeWithKey(tok, issuer)
	if err != nil {
		t.Fatalf("decode user: %v", err)
	}
	return c.(*UserClaims)
}

func requireValid(t *testing.T, what string, c Claims) {
	t.Helper()
	vr := CreateValidationResults()
	c.Validate(vr)
	if vr.IsBlocking(true) {
		t.Fatalf("%s has blocking validation issues: %v", what, vr.Errors())
	}
}

func encodeWith(t *testing.T, what string, c Claims, kp nkeys.KeyPair) string {
	t.Helper()
	tok, err := c.Encode(kp)
	if err != nil {
		t.Fatalf("encode %s: %v", what, err)
	}
	return tok
}

// TestUpgradeLegacyTreeToPQ issues an Ed25519 operator, account and users,
// edits them as a legacy deployment would, then moves the tree to ML-DSA one
// entity at a time, checking at each step that what is already issued keeps
// validating and verifying, and that the retired classical keys can no longer
// sign. It ends with every key in the tree post-quantum.
func TestUpgradeLegacyTreeToPQ(t *testing.T) {
	// a legacy tree: operator, account with a signing key, users signed by
	// the account key and by the signing key
	o0 := newUpgradeKey(t, nkeys.PrefixByteOperator, nkeys.AlgEd25519)
	a0 := newUpgradeKey(t, nkeys.PrefixByteAccount, nkeys.AlgEd25519)
	ask0 := newUpgradeKey(t, nkeys.PrefixByteAccount, nkeys.AlgEd25519)
	u0 := newUpgradeKey(t, nkeys.PrefixByteUser, nkeys.AlgEd25519)
	u0b := newUpgradeKey(t, nkeys.PrefixByteUser, nkeys.AlgEd25519)

	oc := NewOperatorClaims(o0.pub)
	oc.Name = "O"
	opTok := encodeWith(t, "legacy operator", oc, o0.kp)
	oc = decodeOperator(t, opTok, o0.pub)
	requireValid(t, "legacy operator", oc)

	ac := NewAccountClaims(a0.pub)
	ac.Name = "A"
	ac.SigningKeys.Add(ask0.pub)
	accTok := encodeWith(t, "legacy account", ac, o0.kp)
	ac = decodeAccount(t, accTok, o0.pub)
	requireValid(t, "legacy account", ac)
	if !oc.DidSign(ac) {
		t.Fatal("legacy operator should trust the legacy account")
	}

	uc := NewUserClaims(u0.pub)
	uc.IssuerAccount = a0.pub
	userBySKTok := encodeWith(t, "legacy user (signing key)", uc, ask0.kp)
	userBySK := decodeUser(t, userBySKTok, ask0.pub)
	ucb := NewUserClaims(u0b.pub)
	userByAccTok := encodeWith(t, "legacy user (account key)", ucb, a0.kp)
	userByAcc := decodeUser(t, userByAccTok, a0.pub)
	for name, u := range map[string]*UserClaims{"signing key": userBySK, "account key": userByAcc} {
		requireValid(t, "legacy user "+name, u)
		if !ac.DidSign(u) {
			t.Fatalf("legacy account should trust the user signed by its %s", name)
		}
	}

	// legacy edits: the tree keeps working as before
	ac.Exports.Add(&Export{Name: "svc", Subject: "svc.>", Type: Service})
	accTok = encodeWith(t, "edited legacy account", ac, o0.kp)
	ac = decodeAccount(t, accTok, o0.pub)
	requireValid(t, "edited legacy account", ac)
	if !oc.DidSign(ac) || !ac.DidSign(userBySK) || !ac.DidSign(userByAcc) {
		t.Fatal("editing the legacy account broke trust")
	}

	// 1. operator: new ML-DSA identity, old key kept as a signing key so
	//    accounts signed by it keep working while they are re-signed
	o1 := newUpgradeKey(t, nkeys.PrefixByteOperator, nkeys.AlgMLDSA44)
	oc1, err := oc.ChangeIdentity(o1.pub)
	if err != nil {
		t.Fatal(err)
	}
	oc1.SigningKeys.Add(o0.pub)
	if _, err := oc1.Encode(o0.kp); err == nil {
		t.Fatal("the retired Ed25519 operator key must not sign the ML-DSA operator")
	}
	opTok = encodeWith(t, "ML-DSA operator", oc1, o1.kp)
	oc1 = decodeOperator(t, opTok, o1.pub)
	requireValid(t, "ML-DSA operator", oc1)
	if oc1.Subject != o1.id || oc1.Name != "O" {
		t.Fatalf("operator identity change lost data: sub=%s name=%q", oc1.Subject, oc1.Name)
	}
	if !oc1.DidSign(ac) {
		t.Fatal("ML-DSA operator should trust the account signed by its old key while it is a signing key")
	}

	// the account, still Ed25519, is re-signed by the ML-DSA operator
	accTok = encodeWith(t, "Ed25519 account under ML-DSA operator", ac, o1.kp)
	ac = decodeAccount(t, accTok, o1.pub)
	requireValid(t, "Ed25519 account under ML-DSA operator", ac)
	if !oc1.DidSign(ac) || !ac.DidSign(userBySK) || !ac.DidSign(userByAcc) {
		t.Fatal("re-signing the account with the ML-DSA operator broke trust")
	}

	// 2. account: ML-DSA principal, subject unchanged, old account key kept
	//    as a signing key so users it signed keep working
	a1 := newUpgradeKey(t, nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	if err := ac.SetPrincipal(a1.pub); err != nil {
		t.Fatal(err)
	}
	ac.SigningKeys.Add(a0.pub)
	if _, err := ac.Encode(o0.kp); err == nil {
		t.Fatal("the retired Ed25519 operator key must not sign the ML-DSA account")
	}
	accTok = encodeWith(t, "ML-DSA account", ac, o1.kp)
	ac = decodeAccount(t, accTok, o1.pub)
	requireValid(t, "ML-DSA account", ac)
	if ac.Subject != a0.id || ac.PrincipalID() != a1.id {
		t.Fatalf("account subject must stay %s with principal %s, got %s / %s", a0.id, a1.id, ac.Subject, ac.PrincipalID())
	}
	if !oc1.DidSign(ac) || !ac.DidSign(userBySK) || !ac.DidSign(userByAcc) {
		t.Fatal("the ML-DSA account should still trust the Ed25519 users")
	}

	// 3. signing keys and users move to ML-DSA
	ask1 := newUpgradeKey(t, nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	ac.SigningKeys.Add(ask1.pub)
	accTok = encodeWith(t, "account with ML-DSA signing key", ac, o1.kp)
	ac = decodeAccount(t, accTok, o1.pub)
	requireValid(t, "account with ML-DSA signing key", ac)

	u1 := newUpgradeKey(t, nkeys.PrefixByteUser, nkeys.AlgMLDSA44)
	uc1, err := userBySK.ChangeIdentity(u1.pub)
	if err != nil {
		t.Fatal(err)
	}
	uc1.IssuerAccount = a0.id
	if _, err := uc1.Encode(ask0.kp); err == nil {
		t.Fatal("an Ed25519 signing key must not sign the ML-DSA user")
	}
	userBySKTok = encodeWith(t, "ML-DSA user (signing key)", uc1, ask1.kp)
	userBySK = decodeUser(t, userBySKTok, ask1.pub)

	u1b := newUpgradeKey(t, nkeys.PrefixByteUser, nkeys.AlgMLDSA44)
	uc1b, err := userByAcc.ChangeIdentity(u1b.pub)
	if err != nil {
		t.Fatal(err)
	}
	uc1b.IssuerAccount = a0.id
	userByAccTok = encodeWith(t, "ML-DSA user (account principal)", uc1b, a1.kp)
	userByAcc = decodeUser(t, userByAccTok, a1.pub)
	for name, u := range map[string]*UserClaims{"signing key": userBySK, "account principal": userByAcc} {
		requireValid(t, "ML-DSA user "+name, u)
		if !ac.DidSign(u) {
			t.Fatalf("the account should trust the ML-DSA user signed by its %s", name)
		}
	}

	// 4. retire the classical keys: what they signed is no longer trusted
	oldUser := decodeUser(t, encodeWith(t, "user by retired signing key", NewUserClaims(u0.pub), ask0.kp), ask0.pub)
	oldUser.IssuerAccount = a0.id
	ac.SigningKeys.Remove(a0.pub, ask0.pub)
	accTok = encodeWith(t, "ML-DSA only account", ac, o1.kp)
	ac = decodeAccount(t, accTok, o1.pub)
	requireValid(t, "ML-DSA only account", ac)
	if ac.DidSign(oldUser) {
		t.Fatal("a user signed by a removed Ed25519 signing key must not be trusted")
	}
	oc1.SigningKeys.Remove(o0.pub)
	opTok = encodeWith(t, "ML-DSA only operator", oc1, o1.kp)
	oc1 = decodeOperator(t, opTok, o1.pub)
	requireValid(t, "ML-DSA only operator", oc1)

	// the whole tree is post-quantum: every token is signed with ML-DSA and
	// every key in it is ML-DSA; only the account subject keeps its original
	// Ed25519 ID, which is immutable
	for name, tok := range map[string]string{"operator": opTok, "account": accTok, "user (signing key)": userBySKTok, "user (account principal)": userByAccTok} {
		h, err := parseHeaders(strings.Split(tok, ".")[0])
		if err != nil {
			t.Fatal(err)
		}
		if h.Algorithm != AlgorithmMLDSA44 {
			t.Fatalf("%s token is signed with %q, want %q", name, h.Algorithm, AlgorithmMLDSA44)
		}
	}
	for _, k := range append(append([]string{oc1.Subject, ac.PrincipalID(), userBySK.Subject, userByAcc.Subject}, oc1.SigningKeys...), ac.SigningKeys.Keys()...) {
		if !nkeys.Algorithm(k).IsPostQuantum() {
			t.Fatalf("key %s in the upgraded tree is not post-quantum", k)
		}
	}
	if !oc1.DidSign(ac) || !ac.DidSign(userBySK) || !ac.DidSign(userByAcc) {
		t.Fatal("the post-quantum tree does not verify")
	}
}

// legacyTree is an Ed25519 operator, an account with an Ed25519 signing key,
// and a user signed by that signing key.
type legacyTree struct {
	o0, a0, ask0, u0 upgradeKey
	oc               *OperatorClaims
	ac               *AccountClaims
	user             *UserClaims
	accTok           string
}

func newLegacyTree(t *testing.T) *legacyTree {
	t.Helper()
	lt := &legacyTree{
		o0:   newUpgradeKey(t, nkeys.PrefixByteOperator, nkeys.AlgEd25519),
		a0:   newUpgradeKey(t, nkeys.PrefixByteAccount, nkeys.AlgEd25519),
		ask0: newUpgradeKey(t, nkeys.PrefixByteAccount, nkeys.AlgEd25519),
		u0:   newUpgradeKey(t, nkeys.PrefixByteUser, nkeys.AlgEd25519),
	}
	lt.oc = decodeOperator(t, encodeWith(t, "legacy operator", NewOperatorClaims(lt.o0.pub), lt.o0.kp), lt.o0.pub)
	ac := NewAccountClaims(lt.a0.pub)
	ac.SigningKeys.Add(lt.ask0.pub)
	lt.accTok = encodeWith(t, "legacy account", ac, lt.o0.kp)
	lt.ac = decodeAccount(t, lt.accTok, lt.o0.pub)
	uc := NewUserClaims(lt.u0.pub)
	uc.IssuerAccount = lt.a0.pub
	lt.user = decodeUser(t, encodeWith(t, "legacy user", uc, lt.ask0.kp), lt.ask0.pub)
	if !lt.oc.DidSign(lt.ac) || !lt.ac.DidSign(lt.user) {
		t.Fatal("legacy tree does not verify")
	}
	return lt
}

// TestUpgradeRecoverRemovedLegacySigningKey upgrades a legacy tree to ML-DSA
// and removes the Ed25519 keys, then recovers from a user and an account that
// were missed in the migration by adding the legacy keys back as signing keys.
func TestUpgradeRecoverRemovedLegacySigningKey(t *testing.T) {
	lt := newLegacyTree(t)
	o1 := newUpgradeKey(t, nkeys.PrefixByteOperator, nkeys.AlgMLDSA44)
	a1 := newUpgradeKey(t, nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	ask1 := newUpgradeKey(t, nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)

	// upgrade, then remove every Ed25519 key
	oc, err := lt.oc.ChangeIdentity(o1.pub)
	if err != nil {
		t.Fatal(err)
	}
	oc = decodeOperator(t, encodeWith(t, "ML-DSA operator", oc, o1.kp), o1.pub)
	ac := lt.ac
	if err := ac.SetPrincipal(a1.pub); err != nil {
		t.Fatal(err)
	}
	ac.SigningKeys.Remove(lt.ask0.pub)
	ac.SigningKeys.Add(ask1.pub)
	ac = decodeAccount(t, encodeWith(t, "ML-DSA account", ac, o1.kp), o1.pub)
	requireValid(t, "ML-DSA account", ac)

	// missed: a user still signed by the removed Ed25519 signing key, and an
	// account JWT still signed by the old operator key
	if ac.DidSign(lt.user) {
		t.Fatal("a user signed by a removed signing key must not be trusted")
	}
	missedAcc := decodeAccount(t, lt.accTok, lt.o0.pub)
	if oc.DidSign(missedAcc) {
		t.Fatal("an account signed by the retired operator key must not be trusted")
	}

	// recover: add the legacy keys back as signing keys
	ac.SigningKeys.Add(lt.ask0.pub)
	ac = decodeAccount(t, encodeWith(t, "ML-DSA account with legacy signing key restored", ac, o1.kp), o1.pub)
	requireValid(t, "ML-DSA account with legacy signing key restored", ac)
	if !ac.DidSign(lt.user) {
		t.Fatal("restoring the legacy signing key should trust the missed user again")
	}
	if ac.PrincipalID() != a1.id || !nkeys.Algorithm(ac.PublicKey).IsPostQuantum() {
		t.Fatal("restoring a legacy signing key must not change the ML-DSA principal")
	}

	oc.SigningKeys.Add(lt.o0.pub)
	oc = decodeOperator(t, encodeWith(t, "ML-DSA operator with legacy signing key restored", oc, o1.kp), o1.pub)
	requireValid(t, "ML-DSA operator with legacy signing key restored", oc)
	if !oc.DidSign(missedAcc) {
		t.Fatal("restoring the legacy operator key should trust the missed account again")
	}
	if _, err := oc.Encode(lt.o0.kp); err == nil {
		t.Fatal("a restored legacy signing key must not sign the ML-DSA operator")
	}

	// once the missed claims are re-issued, the legacy keys are removed again
	uc, err := lt.user.ChangeIdentity(newUpgradeKey(t, nkeys.PrefixByteUser, nkeys.AlgMLDSA44).pub)
	if err != nil {
		t.Fatal(err)
	}
	uc.IssuerAccount = lt.a0.id
	user := decodeUser(t, encodeWith(t, "re-issued user", uc, ask1.kp), ask1.pub)
	ac.SigningKeys.Remove(lt.ask0.pub)
	ac = decodeAccount(t, encodeWith(t, "ML-DSA account, legacy key removed again", ac, o1.kp), o1.pub)
	oc.SigningKeys.Remove(lt.o0.pub)
	oc = decodeOperator(t, encodeWith(t, "ML-DSA operator, legacy key removed again", oc, o1.kp), o1.pub)
	if !oc.DidSign(ac) || !ac.DidSign(user) {
		t.Fatal("the re-issued tree does not verify")
	}
	if ac.DidSign(lt.user) || oc.DidSign(missedAcc) {
		t.Fatal("removing the legacy keys again must stop trusting what they signed")
	}
}

// TestUpgradeInAndOutOfPQ moves the operator and the account principal to
// ML-DSA, back to their original Ed25519 keys, and to ML-DSA again. The tree
// validates and verifies at every step.
func TestUpgradeInAndOutOfPQ(t *testing.T) {
	lt := newLegacyTree(t)
	o1 := newUpgradeKey(t, nkeys.PrefixByteOperator, nkeys.AlgMLDSA44)
	a1 := newUpgradeKey(t, nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)

	type step struct {
		name      string
		opKey     upgradeKey
		principal upgradeKey
	}
	steps := []step{
		{"to ML-DSA", o1, a1},
		{"back to Ed25519", lt.o0, lt.a0},
		{"to ML-DSA again", o1, a1},
	}
	oc, ac := lt.oc, lt.ac
	for _, s := range steps {
		var err error
		if oc, err = oc.ChangeIdentity(s.opKey.pub); err != nil {
			t.Fatalf("%s: operator: %v", s.name, err)
		}
		oc = decodeOperator(t, encodeWith(t, s.name+" operator", oc, s.opKey.kp), s.opKey.pub)
		requireValid(t, s.name+" operator", oc)

		if err := ac.SetPrincipal(s.principal.pub); err != nil {
			t.Fatalf("%s: account: %v", s.name, err)
		}
		ac = decodeAccount(t, encodeWith(t, s.name+" account", ac, s.opKey.kp), s.opKey.pub)
		requireValid(t, s.name+" account", ac)

		if ac.Subject != lt.a0.id || ac.PrincipalID() != s.principal.id {
			t.Fatalf("%s: account subject %s principal %s, want %s / %s", s.name, ac.Subject, ac.PrincipalID(), lt.a0.id, s.principal.id)
		}
		if !oc.DidSign(ac) || !ac.DidSign(lt.user) {
			t.Fatalf("%s: tree does not verify", s.name)
		}
	}
}

func requireScope(t *testing.T, what string, ac *AccountClaims, key string, want *UserScope) *UserScope {
	t.Helper()
	s, ok := ac.SigningKeys.GetScope(key)
	if !ok || s == nil {
		t.Fatalf("%s: no scope for %s", what, key)
	}
	got := s.(*UserScope)
	if got.Role != want.Role || got.Description != want.Description || !reflect.DeepEqual(got.Template, want.Template) {
		t.Fatalf("%s: scope = %+v, want role %q template %+v", what, got, want.Role, want.Template)
	}
	return got
}

func requireScopedUser(t *testing.T, what string, ac *AccountClaims, scope *UserScope, u *UserClaims) {
	t.Helper()
	if !ac.DidSign(u) {
		t.Fatalf("%s: account does not trust the user", what)
	}
	if err := scope.ValidateScopedSigner(u); err != nil {
		t.Fatalf("%s: %v", what, err)
	}
}

// TestUpgradeScopedSigningKey moves a classical scoped signing key to ML-DSA:
// the new key gets a scope with the same role and a clone of the permission
// template, users re-issued with it get the same permissions, and users of the
// old key keep working until it is removed.
func TestUpgradeScopedSigningKey(t *testing.T) {
	o0 := newUpgradeKey(t, nkeys.PrefixByteOperator, nkeys.AlgEd25519)
	a0 := newUpgradeKey(t, nkeys.PrefixByteAccount, nkeys.AlgEd25519)
	ask0 := newUpgradeKey(t, nkeys.PrefixByteAccount, nkeys.AlgEd25519)
	u0 := newUpgradeKey(t, nkeys.PrefixByteUser, nkeys.AlgEd25519)

	// legacy: a scoped Ed25519 signing key assigns the permissions to its users
	scope := NewUserScope()
	scope.Key = ask0.pub
	scope.Role = "workers"
	scope.Description = "job workers"
	scope.Template.Pub.Allow.Add("jobs.>")
	scope.Template.Sub.Allow.Add("_INBOX.>")
	scope.Template.Subs = 10
	ac := NewAccountClaims(a0.pub)
	ac.SigningKeys.AddScopedSigner(scope)
	ac = decodeAccount(t, encodeWith(t, "legacy account", ac, o0.kp), o0.pub)
	requireValid(t, "legacy account", ac)
	legacyScope := requireScope(t, "legacy account", ac, ask0.pub, scope)

	uc := NewUserClaims(u0.pub)
	uc.IssuerAccount = a0.pub
	uc.SetScoped(true)
	legacyUser := decodeUser(t, encodeWith(t, "legacy scoped user", uc, ask0.kp), ask0.pub)
	requireScopedUser(t, "legacy scoped user", ac, legacyScope, legacyUser)

	// a scoped key cannot hand out its own permissions
	bad := NewUserClaims(u0.pub)
	bad.IssuerAccount = a0.pub
	bad.Pub.Allow.Add(">")
	badUser := decodeUser(t, encodeWith(t, "user with permissions", bad, ask0.kp), ask0.pub)
	if err := legacyScope.ValidateScopedSigner(badUser); err == nil {
		t.Fatal("a user with its own permissions must not pass a scoped signing key")
	}

	// upgrade the operator and the account principal; the scoped key stays
	o1 := newUpgradeKey(t, nkeys.PrefixByteOperator, nkeys.AlgMLDSA44)
	a1 := newUpgradeKey(t, nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	if err := ac.SetPrincipal(a1.pub); err != nil {
		t.Fatal(err)
	}
	ac = decodeAccount(t, encodeWith(t, "ML-DSA account", ac, o1.kp), o1.pub)
	requireValid(t, "ML-DSA account", ac)
	legacyScope = requireScope(t, "ML-DSA account", ac, ask0.pub, scope)
	requireScopedUser(t, "legacy scoped user under ML-DSA account", ac, legacyScope, legacyUser)

	// copy the scope to an ML-DSA signing key
	ask1 := newUpgradeKey(t, nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	pqScope := NewUserScope()
	pqScope.Key = ask1.pub
	pqScope.Role = legacyScope.Role
	pqScope.Description = legacyScope.Description
	pqScope.Template = legacyScope.Template.Clone()
	ac.SigningKeys.AddScopedSigner(pqScope)
	ac = decodeAccount(t, encodeWith(t, "account with ML-DSA scoped key", ac, o1.kp), o1.pub)
	requireValid(t, "account with ML-DSA scoped key", ac)
	pqScope = requireScope(t, "account with ML-DSA scoped key", ac, ask1.pub, scope)
	if _, ok := ac.SigningKeys.GetScope(ask1.id); !ok {
		t.Fatal("the ML-DSA scope should be found by key ID too")
	}

	// re-issue the user with an ML-DSA key, signed by the new scoped key
	u1 := newUpgradeKey(t, nkeys.PrefixByteUser, nkeys.AlgMLDSA44)
	nuc, err := legacyUser.ChangeIdentity(u1.pub)
	if err != nil {
		t.Fatal(err)
	}
	nuc.IssuerAccount = a0.id
	if _, err := nuc.Encode(ask0.kp); err == nil {
		t.Fatal("the Ed25519 scoped key must not sign the ML-DSA user")
	}
	tok := encodeWith(t, "ML-DSA scoped user", nuc, ask1.kp)
	dec, err := DecodeWithResolver(tok, ac.ResolveKey)
	if err != nil {
		t.Fatal(err)
	}
	pqUser := dec.(*UserClaims)
	if pqUser.Subject != u1.id || pqUser.PublicKey != u1.pub || !pqUser.HasEmptyPermissions() {
		t.Fatalf("re-issued user: sub=%s public_key set=%v scoped=%v", pqUser.Subject, pqUser.PublicKey == u1.pub, pqUser.HasEmptyPermissions())
	}
	requireScopedUser(t, "ML-DSA scoped user", ac, pqScope, pqUser)
	requireScopedUser(t, "legacy scoped user next to the ML-DSA scope", ac, legacyScope, legacyUser)

	// retire the Ed25519 scoped key
	ac.SigningKeys.Remove(ask0.pub)
	ac = decodeAccount(t, encodeWith(t, "account without Ed25519 scoped key", ac, o1.kp), o1.pub)
	requireValid(t, "account without Ed25519 scoped key", ac)
	if ac.DidSign(legacyUser) {
		t.Fatal("a user of the removed scoped key must not be trusted")
	}
	pqScope = requireScope(t, "account without Ed25519 scoped key", ac, ask1.pub, scope)
	requireScopedUser(t, "ML-DSA scoped user after retiring the Ed25519 key", ac, pqScope, pqUser)
}
