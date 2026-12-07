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

	"github.com/nats-io/nkeys"
)

// MaxPredecessorChain limits the length of Account.Predecessors to bound
// verification work across repeated key rotations (e.g. Ed25519 -> ML-DSA-44 -> ML-DSA-87).
const MaxPredecessorChain = 8

// AccountPredecessor records an operator-attested link from a previous account
// principal identity to the next identity in the succession chain.
type AccountPredecessor struct {
	// Account is the canonical ID of the predecessor account principal (e.g. A).
	Account string `json:"account"`
	// Token is the signed SuccessionClaims JWT proving the predecessor principal
	// authorized succession to the next account ID in the chain.
	Token string `json:"token"`
	// LinkedAt is the Unix timestamp (seconds) stamped by the Operator when the
	// succession link was first accepted, carried forward on subsequent reissues.
	LinkedAt int64 `json:"linked_at,omitempty"`
	// AuthExpires is an optional Operator-attested Unix timestamp (seconds) after
	// which legacy authentication (predecessor-signed credentials or credentials
	// with issuer_account equal to this predecessor) and classical auth-callout
	// compatibility are no longer accepted, even if keys remain in SigningKeys.
	// Zero means no automatic time cutoff (governed by SigningKeys and server
	// algorithm policy). Never expires account identity lineage (HasAccountID,
	// JetStream continuity, or imports/exports).
	AuthExpires int64 `json:"auth_expires,omitempty"`
}

// Succession holds the NATS-specific payload of a SuccessionClaims JWT.
// There is intentionally no IssuerAccount field: only the outgoing account's
// principal key (iss == predecessor.account) may sign a succession token.
type Succession struct {
	// PublicKey holds the full encoded post-quantum public key of Issuer for
	// PQ -> PQ succession hops. Omitted for classical Ed25519 -> PQ hops.
	PublicKey string `json:"public_key,omitempty"`
	GenericFields
}

// SuccessionClaims is a consent token signed by an outgoing account principal
// authorizing succession to Subject under Audience (the target Operator ID).
type SuccessionClaims struct {
	ClaimsData
	Succession `json:"nats,omitempty"`
}

// NewSuccessionClaims creates a new succession consent claim targeting the
// successor account (full account public key or canonical account ID).
func NewSuccessionClaims(successor string) *SuccessionClaims {
	if successor == "" {
		return nil
	}
	sc := &SuccessionClaims{}
	sc.Subject = normalizeIDIfPublicKey(successor, nkeys.PrefixByteAccount)
	return sc
}

func loadSuccession(data []byte, version int) (*SuccessionClaims, error) {
	switch version {
	case 2:
		// Reject forbidden issuer_account on succession tokens: only the
		// outgoing account's principal key may authorize succession.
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
			return nil, errors.New("succession claims cannot specify issuer_account")
		}
		var sc SuccessionClaims
		if err := json.Unmarshal(data, &sc); err != nil {
			return nil, err
		}
		return &sc, nil
	default:
		return nil, fmt.Errorf("succession claims require version %d - received %d", libVersion, version)
	}
}

// Encode turns a succession claim into a signed JWT string.
func (sc *SuccessionClaims) Encode(pair nkeys.KeyPair) (string, error) {
	return sc.EncodeWithSigner(pair, nil)
}

// EncodeWithSigner encodes and signs a succession claim using pair and optional SignFn.
func (sc *SuccessionClaims) EncodeWithSigner(pair nkeys.KeyPair, fn SignFn) (string, error) {
	sc.Subject = normalizeIDIfPublicKey(sc.Subject, nkeys.PrefixByteAccount)
	if !nkeys.IsValidAccountID(sc.Subject) {
		return "", errors.New("expected succession subject to be a valid account ID")
	}
	if !nkeys.Algorithm(sc.Subject).IsPostQuantum() {
		return "", errors.New("succession successor subject must be a post-quantum account ID")
	}
	if sc.Audience != "" {
		sc.Audience = normalizeIDIfPublicKey(sc.Audience, nkeys.PrefixByteOperator)
	}
	if !nkeys.IsValidOperatorID(sc.Audience) {
		return "", errors.New("succession claim requires a valid operator ID in audience")
	}
	if sc.Expires <= 0 {
		return "", errors.New("succession claim requires a bounded expiration (exp)")
	}
	if pair != nil {
		issuerID, err := pair.ID()
		if err != nil {
			return "", err
		}
		if issuerID == sc.Subject {
			return "", errors.New("succession issuer and subject cannot be the same account")
		}
		if pair.Algorithm().IsPostQuantum() {
			issuerPub, err := pair.PublicKey()
			if err != nil {
				return "", err
			}
			if sc.PublicKey == "" {
				sc.PublicKey = issuerPub
			} else if sc.PublicKey != issuerPub {
				return "", errors.New("succession public_key does not match signing key")
			}
		} else if sc.PublicKey != "" {
			if sc.PublicKey == issuerID {
				sc.PublicKey = ""
			} else {
				return "", errors.New("succession public_key does not match classical signing key")
			}
		}
	}
	sc.Type = SuccessionClaim
	return sc.ClaimsData.encode(pair, sc, fn)
}

// DecodeSuccessionClaims decodes and self-verifies a SuccessionClaims JWT.
func DecodeSuccessionClaims(token string) (*SuccessionClaims, error) {
	return DecodeSuccessionClaimsWithOptions(token)
}

// DecodeSuccessionClaimsWithOptions decodes and self-verifies a SuccessionClaims
// JWT while enforcing optional VerifyOption policies.
func DecodeSuccessionClaimsWithOptions(token string, opts ...VerifyOption) (*SuccessionClaims, error) {
	claims, err := DecodeWithOptions(token, opts...)
	if err != nil {
		return nil, err
	}
	sc, ok := claims.(*SuccessionClaims)
	if !ok {
		return nil, errors.New("not succession claim")
	}
	return sc, nil
}

// Payload returns the succession-specific payload.
func (sc *SuccessionClaims) Payload() interface{} {
	return &sc.Succession
}

// Validate checks the succession claim including wall-clock expiration/nbf checks.
func (sc *SuccessionClaims) Validate(vr *ValidationResults) {
	sc.validateWithTimeChecks(vr, true)
}

func (sc *SuccessionClaims) validateWithTimeChecks(vr *ValidationResults, timeChecks bool) {
	if timeChecks {
		sc.ClaimsData.Validate(vr)
	}
	if !nkeys.IsValidAccountID(sc.Subject) {
		vr.AddError("succession subject %q is not a valid account ID", sc.Subject)
	} else if !nkeys.Algorithm(sc.Subject).IsPostQuantum() {
		vr.AddError("succession successor subject %q must be a post-quantum account ID", sc.Subject)
	}
	if !nkeys.IsValidOperatorID(sc.Audience) {
		vr.AddError("succession audience %q is not a valid operator ID", sc.Audience)
	}
	if sc.Expires <= 0 {
		vr.AddError("succession claim requires a bounded expiration (exp)")
	}
	if sc.Issuer != "" {
		if !nkeys.IsValidAccountID(sc.Issuer) {
			vr.AddError("succession issuer %q is not a valid account ID", sc.Issuer)
		} else if sc.Issuer == sc.Subject {
			vr.AddError("succession issuer and subject cannot be the same account")
		} else if nkeys.Algorithm(sc.Issuer).IsPostQuantum() {
			if sc.PublicKey == "" {
				vr.AddError("post-quantum succession issuer requires public_key")
			} else if err := nkeys.MatchPublicKeyToID(sc.PublicKey, sc.Issuer); err != nil {
				vr.AddError("succession public_key does not match issuer ID: %s", err)
			}
		} else if sc.PublicKey != "" && sc.PublicKey != sc.Issuer {
			vr.AddError("succession public_key does not match classical issuer")
		}
	}
}

// ClaimType returns SuccessionClaim.
func (sc *SuccessionClaims) ClaimType() ClaimType {
	return sc.Type
}

func (sc *SuccessionClaims) updateVersion() {
	sc.GenericFields.Version = libVersion
}

// ExpectedPrefixes defines the key types allowed to sign a succession claim (account principal only).
func (sc *SuccessionClaims) ExpectedPrefixes() []nkeys.PrefixByte {
	return []nkeys.PrefixByte{nkeys.PrefixByteAccount}
}

// Claims returns the generic claims data.
func (sc *SuccessionClaims) Claims() *ClaimsData {
	return &sc.ClaimsData
}

func (sc *SuccessionClaims) String() string {
	return sc.ClaimsData.String(sc)
}
