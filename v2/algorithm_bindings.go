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

	"github.com/nats-io/nkeys"
)

// principalBound is implemented by claims whose principal key may differ from
// the subject (an account's rotated public_key).
type principalBound interface {
	principalKeys() []string
}

// signingKeysBound is implemented by claims that list signing keys their
// signer vouches for.
type signingKeysBound interface {
	signingKeyList() []string
}

// algorithmBindingIssue applies the monotonic algorithm rule to a claim: a
// classical (Ed25519) signer cannot sign a post-quantum subject or principal
// key, nor a claim listing post-quantum signing keys. signer is the signing
// key's algorithm: pair.Algorithm() on encode, the JOSE alg header on decode
// and nkeys.Algorithm(Issuer) in Validate. It returns "" when the claim
// satisfies the rule.
func algorithmBindingIssue(c Claims, signer nkeys.Alg) string {
	if c == nil || signer.IsPostQuantum() {
		return ""
	}
	pqPrincipal := nkeys.Algorithm(c.Claims().Subject).IsPostQuantum()
	if p, ok := c.(principalBound); ok && !pqPrincipal {
		for _, k := range p.principalKeys() {
			if nkeys.Algorithm(k).IsPostQuantum() {
				pqPrincipal = true
				break
			}
		}
	}
	if pqPrincipal {
		return fmt.Sprintf("classical issuer cannot sign post-quantum %s", claimNoun(c))
	}
	if s, ok := c.(signingKeysBound); ok {
		for _, k := range s.signingKeyList() {
			if nkeys.Algorithm(k).IsPostQuantum() {
				return fmt.Sprintf("classical issuer cannot sign %s with post-quantum signing keys", claimNoun(c))
			}
		}
	}
	return ""
}

// claimNoun names the claim in messages. ClaimType is not usable here because
// encode sets it only after these checks run.
func claimNoun(c Claims) string {
	switch c.(type) {
	case *OperatorClaims:
		return "operator"
	case *AccountClaims:
		return "account"
	case *UserClaims:
		return "user"
	default:
		return "claim"
	}
}

// checkAlgorithmBindings is algorithmBindingIssue as an error wrapping
// ErrAlgorithmMismatch, for the encode and decode paths.
func checkAlgorithmBindings(c Claims, signer nkeys.Alg) error {
	if issue := algorithmBindingIssue(c, signer); issue != "" {
		return fmt.Errorf("%w: %s", ErrAlgorithmMismatch, issue)
	}
	return nil
}

func (a *AccountClaims) principalKeys() []string {
	if a.PublicKey == "" {
		return nil
	}
	return []string{a.PublicKey}
}

func (a *AccountClaims) signingKeyList() []string {
	keys := make([]string, 0, len(a.SigningKeys))
	for k := range a.SigningKeys {
		keys = append(keys, k)
	}
	return keys
}
