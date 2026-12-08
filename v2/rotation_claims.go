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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/nats-io/nkeys"
)

// TokenDigest returns the canonical lowercase hex-encoded SHA-256 digest of a
// raw JWT string (after trimming surrounding whitespace). Used in Rotation.Prev
// for compare-and-swap protection against replay, ABA rollbacks, and lost updates.
func TokenDigest(rawJWT string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(rawJWT)))
	return hex.EncodeToString(sum[:])
}

func isValidTokenDigest(s string) bool {
	if len(s) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// Rotation holds the NATS-specific payload of an off-runtime RotationClaims JWT.
// There is intentionally no IssuerAccount field: only the outgoing principal key
// (Account.PrincipalPublicKey or Operator.SubjectPublicKey) may sign a rotation request.
type Rotation struct {
	// IssuerPublicKey holds the full encoded post-quantum public key of Issuer
	// for PQ -> PQ rotations. Omitted for classical Ed25519 -> PQ rotations.
	// Distinct from "public_key" so decoders never confuse it with Subject's key.
	IssuerPublicKey string `json:"issuer_public_key,omitempty"`
	// Prev is the SHA-256 hex digest (TokenDigest) of the exact prior
	// Operator-signed Account JWT or current Operator JWT being rotated.
	Prev string `json:"prev,omitempty"`
	// AccountJWT is the proposed new AccountClaims JWT self-signed by the new
	// post-quantum principal key (proving possession of the incoming key).
	// Mutually exclusive with OperatorJWT.
	AccountJWT string `json:"account_jwt,omitempty"`
	// OperatorJWT is the proposed new OperatorClaims JWT self-signed by the new
	// operator key. Mutually exclusive with AccountJWT.
	OperatorJWT string `json:"operator_jwt,omitempty"`
	// KeepPreviousSigningKey requests retaining the outgoing account principal
	// key in Account.SigningKeys during transition so existing users continue
	// connecting until migrated. Only applies to account rotations.
	KeepPreviousSigningKey bool `json:"keep_previous_signing_key,omitempty"`
	GenericFields
}

// RotationClaims is an off-runtime authorization request JWT signed by an
// outgoing principal key and embedding a new AccountClaims or OperatorClaims
// JWT self-signed by the incoming principal key (dual proof-of-possession).
// Operators / control planes verify and archive this document; runtime
// AccountClaims JWTs pushed to nats-server never embed RotationClaims.
type RotationClaims struct {
	ClaimsData
	Rotation `json:"nats,omitempty"`
}

// NewAccountRotationClaims creates a new rotation request for the immutable
// account ID (full public key or canonical account ID).
func NewAccountRotationClaims(accountID string) *RotationClaims {
	if accountID == "" {
		return nil
	}
	rc := &RotationClaims{}
	rc.Subject = normalizeIDIfPublicKey(accountID, nkeys.PrefixByteAccount)
	return rc
}

// NewOperatorRotationClaims creates a new rotation request for the outgoing
// operator ID (full public key or canonical operator ID).
func NewOperatorRotationClaims(oldOperatorID string) *RotationClaims {
	if oldOperatorID == "" {
		return nil
	}
	rc := &RotationClaims{}
	rc.Subject = normalizeIDIfPublicKey(oldOperatorID, nkeys.PrefixByteOperator)
	return rc
}

func loadRotation(data []byte, version int) (*RotationClaims, error) {
	switch version {
	case 2:
		// Reject forbidden issuer_account on rotation requests: only the
		// outgoing principal key may authorize rotation.
		var raw struct {
			IssuerAccount string `json:"issuer_account,omitempty"`
			Nats          struct {
				IssuerAccount string `json:"issuer_account,omitempty"`
			} `json:"nats,omitempty"`
		}
		if err := json.Unmarshal(data, &raw); err != nil {
			return nil, err
		}
		if raw.IssuerAccount != "" || raw.Nats.IssuerAccount != "" {
			return nil, errors.New("rotation claims cannot specify issuer_account")
		}
		var rc RotationClaims
		if err := json.Unmarshal(data, &rc); err != nil {
			return nil, err
		}
		return &rc, nil
	default:
		return nil, fmt.Errorf("rotation claims require version %d - received %d", libVersion, version)
	}
}

// Encode turns a rotation claim into a signed JWT string.
func (rc *RotationClaims) Encode(pair nkeys.KeyPair) (string, error) {
	return rc.EncodeWithSigner(pair, nil)
}

// EncodeWithSigner encodes and signs a rotation claim using pair and optional SignFn.
func (rc *RotationClaims) EncodeWithSigner(pair nkeys.KeyPair, fn SignFn) (string, error) {
	hasAcc := rc.AccountJWT != ""
	hasOp := rc.OperatorJWT != ""
	if hasAcc == hasOp {
		return "", errors.New("rotation claim must embed exactly one of account_jwt or operator_jwt")
	}
	rc.Prev = strings.ToLower(strings.TrimSpace(rc.Prev))
	if !isValidTokenDigest(rc.Prev) {
		return "", errors.New("rotation claim requires a valid sha256 hex digest in prev")
	}
	if rc.Expires <= 0 {
		return "", errors.New("rotation claim requires a bounded expiration (exp)")
	}
	if hasAcc {
		rc.Subject = normalizeIDIfPublicKey(rc.Subject, nkeys.PrefixByteAccount)
		if !nkeys.IsValidAccountID(rc.Subject) {
			return "", errors.New("expected account rotation subject to be a valid account ID")
		}
		if rc.Audience != "" {
			rc.Audience = normalizeIDIfPublicKey(rc.Audience, nkeys.PrefixByteOperator)
		}
		if !nkeys.IsValidOperatorID(rc.Audience) || !nkeys.Algorithm(rc.Audience).IsPostQuantum() {
			return "", errors.New("account rotation claim requires a post-quantum operator ID in audience")
		}
	} else {
		rc.Subject = normalizeIDIfPublicKey(rc.Subject, nkeys.PrefixByteOperator)
		if !nkeys.IsValidOperatorID(rc.Subject) {
			return "", errors.New("expected operator rotation subject to be a valid operator ID")
		}
		if rc.KeepPreviousSigningKey {
			return "", errors.New("keep_previous_signing_key is only valid for account rotations")
		}
	}
	if pair != nil {
		issuerID, err := pair.ID()
		if err != nil {
			return "", err
		}
		if hasAcc {
			if !nkeys.IsValidAccountID(issuerID) {
				return "", errors.New("account rotation must be signed by an account key")
			}
		} else {
			if !nkeys.IsValidOperatorID(issuerID) {
				return "", errors.New("operator rotation must be signed by an operator key")
			}
			if issuerID != rc.Subject {
				return "", errors.New("operator rotation issuer must match outgoing operator subject")
			}
		}
		if pair.Algorithm().IsPostQuantum() {
			issuerPub, err := pair.PublicKey()
			if err != nil {
				return "", err
			}
			if rc.IssuerPublicKey == "" {
				rc.IssuerPublicKey = issuerPub
			} else if rc.IssuerPublicKey != issuerPub {
				return "", errors.New("rotation issuer_public_key does not match signing key")
			}
		} else if rc.IssuerPublicKey != "" {
			if rc.IssuerPublicKey == issuerID {
				rc.IssuerPublicKey = ""
			} else {
				return "", errors.New("rotation issuer_public_key does not match classical signing key")
			}
		}
	}
	rc.Type = RotationClaim
	return rc.ClaimsData.encode(pair, rc, fn)
}

// DecodeRotationClaims decodes and self-verifies a RotationClaims JWT.
// Callers applying a rotation MUST still verify the outer signature against
// the stored principal key (see ApplyAccountRotation and VerifyOperatorRotation).
func DecodeRotationClaims(token string) (*RotationClaims, error) {
	return DecodeRotationClaimsWithOptions(token)
}

// DecodeRotationClaimsWithOptions decodes and self-verifies a RotationClaims
// JWT while enforcing the supplied VerifyOption policies.
func DecodeRotationClaimsWithOptions(token string, opts ...VerifyOption) (*RotationClaims, error) {
	claims, err := DecodeWithOptions(token, opts...)
	if err != nil {
		return nil, err
	}
	rc, ok := claims.(*RotationClaims)
	if !ok {
		return nil, errors.New("not rotation claim")
	}
	return rc, nil
}

func (rc *RotationClaims) String() string {
	return rc.ClaimsData.String(rc)
}

// Payload returns the rotation payload.
func (rc *RotationClaims) Payload() interface{} {
	return &rc.Rotation
}

// Validate checks the rotation claims including current time bounds.
func (rc *RotationClaims) Validate(vr *ValidationResults) {
	rc.validateWithTimeChecks(vr, true)
}

func (rc *RotationClaims) validateWithTimeChecks(vr *ValidationResults, checkTime bool) {
	if checkTime {
		rc.ClaimsData.Validate(vr)
	}
	hasAcc := rc.AccountJWT != ""
	hasOp := rc.OperatorJWT != ""
	if hasAcc == hasOp {
		vr.AddError("rotation claim must embed exactly one of account_jwt or operator_jwt")
	}
	if !isValidTokenDigest(rc.Prev) {
		vr.AddError("rotation claim requires a valid sha256 hex digest in prev")
	}
	if rc.Expires <= 0 {
		vr.AddError("rotation claim requires a bounded expiration (exp)")
	}
	if hasAcc {
		if !nkeys.IsValidAccountID(rc.Subject) {
			vr.AddError("account rotation subject %q is not a valid account ID", rc.Subject)
		}
		if !nkeys.IsValidOperatorID(rc.Audience) || !nkeys.Algorithm(rc.Audience).IsPostQuantum() {
			vr.AddError("account rotation claim requires a post-quantum operator ID in audience")
		}
		if rc.Issuer != "" && !nkeys.IsValidAccountID(rc.Issuer) {
			vr.AddError("account rotation issuer %q is not a valid account ID", rc.Issuer)
		}
	} else if hasOp {
		if !nkeys.IsValidOperatorID(rc.Subject) {
			vr.AddError("operator rotation subject %q is not a valid operator ID", rc.Subject)
		}
		if rc.Issuer != "" && rc.Issuer != rc.Subject {
			vr.AddError("operator rotation issuer %q must match subject %q", rc.Issuer, rc.Subject)
		}
		if rc.KeepPreviousSigningKey {
			vr.AddError("keep_previous_signing_key is only valid for account rotations")
		}
	}
	if rc.Issuer != "" {
		if nkeys.Algorithm(rc.Issuer).IsPostQuantum() {
			if rc.IssuerPublicKey == "" {
				vr.AddError("post-quantum rotation claim requires issuer_public_key")
			} else if err := nkeys.MatchPublicKeyToID(rc.IssuerPublicKey, rc.Issuer); err != nil {
				vr.AddError("rotation issuer_public_key does not match issuer ID: %v", err)
			}
		} else if rc.IssuerPublicKey != "" && rc.IssuerPublicKey != rc.Issuer {
			vr.AddError("rotation issuer_public_key does not match classical issuer")
		}
	}
}

// ExpectedPrefixes returns the key prefixes allowed to sign RotationClaims.
func (rc *RotationClaims) ExpectedPrefixes() []nkeys.PrefixByte {
	if rc.OperatorJWT != "" && rc.AccountJWT == "" {
		return []nkeys.PrefixByte{nkeys.PrefixByteOperator}
	}
	if rc.AccountJWT != "" && rc.OperatorJWT == "" {
		return []nkeys.PrefixByte{nkeys.PrefixByteAccount}
	}
	return []nkeys.PrefixByte{nkeys.PrefixByteAccount, nkeys.PrefixByteOperator}
}

// Claims returns the common claims data.
func (rc *RotationClaims) Claims() *ClaimsData {
	return &rc.ClaimsData
}

// ClaimType returns RotationClaim.
func (rc *RotationClaims) ClaimType() ClaimType {
	return rc.Type
}

func (rc *RotationClaims) updateVersion() {
	rc.GenericFields.Version = libVersion
}

// GetTags returns any tags set on the rotation claim.
func (rc *RotationClaims) GetTags() TagList {
	return rc.Rotation.Tags
}

// ApplyAccountRotation verifies an off-runtime account key RotationClaims JWT
// against the authoritative Operator and stored Operator-signed Account JWT and
// returns the updated AccountClaims with ONLY the new PQ principal PublicKey
// applied (plus optionally retaining the outgoing principal key in SigningKeys
// when neither the operator nor the account enforces StrictSigningKeyUsage).
//
// Security properties enforced:
//   - Requires op to be a valid post-quantum OperatorClaims.
//   - Verifies storedJWT via op.ResolveKey and confirms op.DidSign(storedAC) with
//     an operator-prefixed issuer (never an unrelated operator or account key).
//   - Compares req.Prev == TokenDigest(storedJWT) (CAS against replay/ABA/lost updates).
//   - Verifies rotationJWT outer signature directly against stored.PrincipalPublicKey().
//   - Enforces req.Audience == op.Subject and not-before/expiry bounds at now.
//   - Verifies embedded AccountClaims against opts, checks IsSignedByPrincipal(),
//     time bounds at now, subject match, PQ PublicKey, and forbids no-op / signing-key promotion.
//   - Rejects KeepPreviousSigningKey under effective strict mode (op.StrictSigningKeyUsage
//     || stored.StrictSigningKeyUsage) to prevent privilege escalation.
//   - Mutates the freshly decoded storedAC (never copying limits, tags, revocations,
//     exports, or imports from the untrusted embedded AccountClaims, and avoiding
//     JSON re-unmarshal side effects on UserScope defaults).
//   - Clears stale Issuer and ID and sets an internal monotonic IssuedAt floor
//     (stored.IssuedAt+1) to prevent DirJWTStore same-second lexicographic tie-breaking.
func ApplyAccountRotation(storedJWT, rotationJWT string, op *OperatorClaims, now time.Time, opts ...VerifyOption) (*AccountClaims, *RotationClaims, error) {
	if op == nil || !nkeys.IsValidOperatorID(op.Subject) || !nkeys.Algorithm(op.Subject).IsPostQuantum() {
		return nil, nil, errors.New("account rotation requires a post-quantum operator")
	}
	// Do not apply caller PQ-only opts to storedJWT or rotationJWT so classical->PQ
	// migration works when the outgoing account/operator keys are still Ed25519.
	storedClaims, err := DecodeWithResolver(storedJWT, op.ResolveKey)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid stored account JWT: %w", err)
	}
	storedAC, ok := storedClaims.(*AccountClaims)
	if !ok {
		return nil, nil, errors.New("stored JWT is not an account claim")
	}
	if !nkeys.IsValidOperatorID(storedAC.Issuer) || !op.DidSign(storedAC) {
		return nil, nil, errors.New("stored account JWT is not signed by the expected operator")
	}
	storedPrincipalPub := storedAC.PrincipalPublicKey()
	storedPrincipalID := storedAC.PrincipalID()
	if storedPrincipalPub == "" || storedPrincipalID == "" {
		return nil, nil, errors.New("stored account has no verifiable principal public key")
	}

	ut, err := ParseUnverified(rotationJWT)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid rotation JWT: %w", err)
	}
	if ut.Type() != RotationClaim {
		return nil, nil, errors.New("rotation JWT is not a rotation claim")
	}
	// Verify outer signature directly against the exact stored principal public key,
	// never trusting issuer_public_key inside the request.
	verifiedReq, err := ut.VerifyWithKey(storedPrincipalPub)
	if err != nil {
		return nil, nil, fmt.Errorf("rotation request signature failed against stored principal key: %w", err)
	}
	rc, ok := verifiedReq.(*RotationClaims)
	if !ok {
		return nil, nil, errors.New("not rotation claim")
	}
	var reqVR ValidationResults
	rc.validateWithTimeChecks(&reqVR, false)
	if reqVR.IsBlocking(false) {
		return nil, nil, fmt.Errorf("invalid rotation request: %s", reqVR.Errors()[0])
	}
	if rc.AccountJWT == "" || rc.OperatorJWT != "" {
		return nil, nil, errors.New("rotation request must embed account_jwt")
	}
	if rc.Issuer != storedPrincipalID {
		return nil, nil, fmt.Errorf("rotation issuer %q does not match stored principal %q", rc.Issuer, storedPrincipalID)
	}
	if rc.Subject != storedAC.Subject {
		return nil, nil, fmt.Errorf("rotation subject %q does not match stored account %q", rc.Subject, storedAC.Subject)
	}
	if rc.Audience != op.Subject {
		return nil, nil, fmt.Errorf("rotation audience %q does not match operator %q", rc.Audience, op.Subject)
	}
	expectedPrev := TokenDigest(storedJWT)
	if strings.ToLower(rc.Prev) != expectedPrev {
		return nil, nil, errors.New("rotation prev digest does not match current stored account JWT")
	}
	nowUnix := now.UTC().Unix()
	if rc.NotBefore > 0 && nowUnix < rc.NotBefore {
		return nil, nil, errors.New("rotation request is not yet valid")
	}
	if rc.Expires <= 0 || nowUnix >= rc.Expires {
		return nil, nil, errors.New("rotation request is expired")
	}
	if rc.KeepPreviousSigningKey && (op.StrictSigningKeyUsage || storedAC.StrictSigningKeyUsage) {
		return nil, nil, errors.New("keep_previous_signing_key is not allowed when strict signing key usage is enabled")
	}

	// Verify embedded AccountClaims proves possession of the new PQ principal key
	// (applying caller opts to the incoming PQ key).
	embClaims, err := DecodeWithOptions(rc.AccountJWT, opts...)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid embedded account JWT: %w", err)
	}
	embAC, ok := embClaims.(*AccountClaims)
	if !ok {
		return nil, nil, errors.New("embedded JWT is not an account claim")
	}
	if !embAC.IsSignedByPrincipal() {
		return nil, nil, errors.New("embedded account JWT must be self-signed by the new principal key")
	}
	if embAC.NotBefore > 0 && nowUnix < embAC.NotBefore {
		return nil, nil, errors.New("embedded account JWT is not yet valid")
	}
	if embAC.Expires > 0 && nowUnix >= embAC.Expires {
		return nil, nil, errors.New("embedded account JWT is expired")
	}
	if embAC.Subject != storedAC.Subject {
		return nil, nil, fmt.Errorf("embedded account subject %q does not match account %q", embAC.Subject, storedAC.Subject)
	}
	if embAC.PublicKey == "" || !nkeys.Algorithm(embAC.PublicKey).IsPostQuantum() {
		return nil, nil, errors.New("new account principal public_key must be post-quantum")
	}
	newPrincipalID := embAC.PrincipalID()
	if newPrincipalID == "" {
		return nil, nil, errors.New("invalid new account principal public_key")
	}
	if newPrincipalID == storedPrincipalID {
		return nil, nil, errors.New("no-op rotation: new principal key matches current principal key")
	}
	if storedAC.SigningKeys.Contains(newPrincipalID) {
		return nil, nil, fmt.Errorf("new principal key %q is already registered in account signing_keys", newPrincipalID)
	}
	if storedAC.IssuedAt == math.MaxInt64 {
		return nil, nil, errors.New("stored account IssuedAt overflow")
	}

	// Mutate storedAC directly (it is already a freshly decoded copy from DecodeWithResolver)
	// so no operator-authoritative fields can be smuggled from embAC and scoped limits
	// such as Subs == 0 are preserved losslessly.
	next := storedAC
	if next.SigningKeys == nil {
		next.SigningKeys = make(SigningKeys)
	}
	next.PublicKey = embAC.PublicKey
	if rc.KeepPreviousSigningKey {
		next.SigningKeys.Add(storedPrincipalPub)
	}
	nextIat := nowUnix
	if storedAC.IssuedAt >= nextIat {
		nextIat = storedAC.IssuedAt + 1
	}
	next.minIssuedAt = nextIat
	next.IssuedAt = nextIat
	next.Issuer = ""
	next.ID = ""
	return next, rc, nil
}

// VerifyOperatorRotation verifies an off-runtime operator key RotationClaims JWT
// against the currently active Operator JWT (used by nats-server SIGHUP hot-reload
// and external config/CI verifiers).
//
// Security properties enforced:
//   - Self-verifies currentOpJWT.
//   - Compares req.Prev == TokenDigest(currentOpJWT) (CAS).
//   - Verifies rotationJWT outer signature directly against currentOp.SubjectPublicKey().
//   - Enforces not-before/expiry bounds at now on both the rotation request and newOp.
//   - Verifies embedded OperatorClaims against opts, forbids PQ->classical downgrade,
//     forbids promoting an existing subordinate SigningKey, preserves SystemAccount,
//     retains currentOp.SubjectPublicKey() in SigningKeys, and passes Validate with
//     no blocking errors.
func VerifyOperatorRotation(currentOpJWT, rotationJWT string, now time.Time, opts ...VerifyOption) (*OperatorClaims, *RotationClaims, error) {
	// Do not apply caller PQ-only opts to currentOpJWT or rotationJWT so
	// classical->PQ operator migration works when the outgoing operator is Ed25519.
	curClaims, err := DecodeWithOptions(currentOpJWT)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid current operator JWT: %w", err)
	}
	curOp, ok := curClaims.(*OperatorClaims)
	if !ok {
		return nil, nil, errors.New("current JWT is not an operator claim")
	}
	curPub := curOp.SubjectPublicKey()
	if curPub == "" {
		return nil, nil, errors.New("current operator has no verifiable public key")
	}

	ut, err := ParseUnverified(rotationJWT)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid rotation JWT: %w", err)
	}
	if ut.Type() != RotationClaim {
		return nil, nil, errors.New("rotation JWT is not a rotation claim")
	}
	verifiedReq, err := ut.VerifyWithKey(curPub)
	if err != nil {
		return nil, nil, fmt.Errorf("operator rotation request signature failed against current operator key: %w", err)
	}
	rc, ok := verifiedReq.(*RotationClaims)
	if !ok {
		return nil, nil, errors.New("not rotation claim")
	}
	var reqVR ValidationResults
	rc.validateWithTimeChecks(&reqVR, false)
	if reqVR.IsBlocking(false) {
		return nil, nil, fmt.Errorf("invalid operator rotation request: %s", reqVR.Errors()[0])
	}
	if rc.OperatorJWT == "" || rc.AccountJWT != "" {
		return nil, nil, errors.New("rotation request must embed operator_jwt")
	}
	if rc.KeepPreviousSigningKey {
		return nil, nil, errors.New("keep_previous_signing_key is not valid for operator rotations")
	}
	if rc.Subject != curOp.Subject || rc.Issuer != curOp.Subject {
		return nil, nil, fmt.Errorf("operator rotation subject/issuer does not match current operator %q", curOp.Subject)
	}
	expectedPrev := TokenDigest(currentOpJWT)
	if strings.ToLower(rc.Prev) != expectedPrev {
		return nil, nil, errors.New("operator rotation prev digest does not match current operator JWT")
	}
	nowUnix := now.UTC().Unix()
	if rc.NotBefore > 0 && nowUnix < rc.NotBefore {
		return nil, nil, errors.New("operator rotation request is not yet valid")
	}
	if rc.Expires <= 0 || nowUnix >= rc.Expires {
		return nil, nil, errors.New("operator rotation request is expired")
	}

	embClaims, err := DecodeWithOptions(rc.OperatorJWT, opts...)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid embedded operator JWT: %w", err)
	}
	newOp, ok := embClaims.(*OperatorClaims)
	if !ok {
		return nil, nil, errors.New("embedded JWT is not an operator claim")
	}
	if !newOp.IsSelfSigned() {
		return nil, nil, errors.New("embedded operator JWT must be self-signed")
	}
	if newOp.Subject == curOp.Subject {
		return nil, nil, errors.New("no-op rotation: new operator subject matches current operator")
	}
	if nkeys.Algorithm(curOp.Subject).IsPostQuantum() && !nkeys.Algorithm(newOp.Subject).IsPostQuantum() {
		return nil, nil, errors.New("cannot downgrade post-quantum operator to classical Ed25519")
	}
	if curOp.HasSigningKey(newOp.Subject) {
		return nil, nil, fmt.Errorf("new operator key %q is already registered as a subordinate signing key", newOp.Subject)
	}
	if newOp.NotBefore > 0 && nowUnix < newOp.NotBefore {
		return nil, nil, errors.New("embedded operator JWT is not yet valid")
	}
	if newOp.Expires > 0 && nowUnix >= newOp.Expires {
		return nil, nil, errors.New("embedded operator JWT is expired")
	}
	if newOp.SystemAccount != curOp.SystemAccount {
		return nil, nil, fmt.Errorf("operator rotation cannot change system_account from %q to %q", curOp.SystemAccount, newOp.SystemAccount)
	}
	hasOldKey := false
	for _, sk := range newOp.SigningKeys {
		if sk == curPub || nkeys.MatchPublicKeyToID(sk, curOp.Subject) == nil {
			if nkeys.Algorithm(curOp.Subject).IsPostQuantum() && sk != curPub {
				continue
			}
			hasOldKey = true
			break
		}
	}
	if !hasOldKey {
		return nil, nil, fmt.Errorf("rotated operator must retain outgoing operator key %q in signing_keys", curOp.Subject)
	}
	var vr ValidationResults
	newOp.Validate(&vr)
	if vr.IsBlocking(false) {
		return nil, nil, fmt.Errorf("embedded operator JWT validation failed: %s", vr.Errors()[0])
	}
	return newOp, rc, nil
}
