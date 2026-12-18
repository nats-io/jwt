/*
 * Copyright 2019-2020 The NATS Authors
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
	"bytes"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/nats-io/nkeys"
)

// DecorateJWT returns a decorated JWT that describes the kind of JWT.
// Self-verifying tokens (including all classical Ed25519 JWTs) are verified;
// non-self-verifying PQ child tokens are parsed once and checked structurally.
func DecorateJWT(jwtString string) ([]byte, error) {
	jwtString = strings.TrimSpace(jwtString)
	gc, err := verifiedOrParsedClaims(jwtString)
	if err != nil {
		return nil, err
	}
	return formatJwt(string(gc.ClaimType()), jwtString)
}

// verifiedOrParsedClaims verifies a self-verifying token; a token that needs
// its issuer key to verify is returned parsed but unverified.
func verifiedOrParsedClaims(jwtString string) (Claims, error) {
	ut, err := ParseUnverified(jwtString)
	if err != nil {
		return nil, err
	}
	gc, err := ut.Verify(nil)
	if err != nil {
		if !errors.Is(err, ErrIssuerKeyRequired) {
			return nil, err
		}
		gc = ut.UnverifiedClaims()
	}
	return gc, nil
}

func formatJwt(kind string, jwtString string) ([]byte, error) {
	b, err := nkeys.DecorateBlock(nkeys.Block("NATS "+strings.ToUpper(kind)+" JWT"), []byte(jwtString))
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// DecorateSeed takes a seed and returns a string that wraps
// the seed in the form:
//
//	************************* IMPORTANT *************************
//	NKEY Seed printed below can be used to sign and prove identity.
//	NKEYs are sensitive and should be treated as secrets.
//
//	-----BEGIN USER NKEY SEED-----
//	SUAIO3FHUX5PNV2LQIIP7TZ3N4L7TX3W53MQGEIVYFIGA635OZCKEYHFLM
//	-----END USER NKEY SEED-----
//
// The block is nkeys.DecorateSeed's: it's labeled for the seed's role, and
// the seed must decode.
func DecorateSeed(seed []byte) ([]byte, error) {
	block, err := nkeys.DecorateSeed(seed)
	if err != nil {
		return nil, err
	}
	w := bytes.NewBuffer(nil)
	w.WriteString(`************************* IMPORTANT *************************
NKEY Seed printed below can be used to sign and prove identity.
NKEYs are sensitive and should be treated as secrets.

`)
	w.Write(block)
	w.WriteString("\n*************************************************************\n")
	return w.Bytes(), nil
}

// An user config file looks like this:
//  -----BEGIN NATS USER JWT-----
//  eyJ0eXAiOiJqd3QiLCJhbGciOiJlZDI1NTE5...
//  -----END NATS USER JWT-----
//
//  ************************* IMPORTANT *************************
//  NKEY Seed printed below can be used to sign and prove identity.
//  NKEYs are sensitive and should be treated as secrets.
//
//  -----BEGIN USER NKEY SEED-----
//  SUAIO3FHUX5PNV2LQIIP7TZ3N4L7TX3W53MQGEIVYFIGA635OZCKEYHFLM
//  -----END USER NKEY SEED-----

// FormatUserConfig returns a decorated file with a decorated JWT and decorated seed.
// Classical Ed25519 user JWTs are signature-verified; post-quantum user JWTs
// (whose signing account key is not present here) are structurally validated
// including subject/public_key binding. Use FormatUserConfigWithKey to also
// verify a post-quantum user JWT signature against the issuing account key.
func FormatUserConfig(jwtString string, seed []byte) ([]byte, error) {
	jwtString = strings.TrimSpace(jwtString)
	gc, err := verifiedOrParsedClaims(jwtString)
	if err != nil {
		return nil, err
	}
	return formatUserConfigFromClaims(gc, jwtString, seed)
}

// FormatUserConfigWithKey verifies jwtString using issuerPublicKey before
// formatting the user credentials file.
func FormatUserConfigWithKey(jwtString string, seed []byte, issuerPublicKey string, opts ...VerifyOption) ([]byte, error) {
	jwtString = strings.TrimSpace(jwtString)
	gc, err := DecodeWithKey(jwtString, issuerPublicKey, opts...)
	if err != nil {
		return nil, err
	}
	return formatUserConfigFromClaims(gc, jwtString, seed)
}

func formatUserConfigFromClaims(gc Claims, jwtString string, seed []byte) ([]byte, error) {
	// decode only yields UserClaims for type "user"
	uc, ok := gc.(*UserClaims)
	if !ok {
		return nil, fmt.Errorf("%q cannot be serialized as a user config", string(gc.ClaimType()))
	}

	w := bytes.NewBuffer(nil)

	jd, err := formatJwt(string(gc.ClaimType()), jwtString)
	if err != nil {
		return nil, err
	}
	_, err = w.Write(jd)
	if err != nil {
		return nil, err
	}
	kp, err := nkeys.FromSeed(seed)
	if err != nil {
		return nil, err
	}
	defer kp.Wipe()
	// creds hold a user key; the role comes from the decoded seed
	if err := nkeys.CompatibleKeyPair(kp, nkeys.PrefixByteUser); err != nil {
		return nil, nkeys.ErrInvalidUserSeed
	}
	id, err := kp.ID()
	if err != nil {
		return nil, err
	}
	if id != uc.Subject {
		return nil, fmt.Errorf("nkey seed does not match the jwt subject")
	}
	if kp.Algorithm().IsPostQuantum() || uc.PublicKey != "" {
		pk, err := kp.PublicKey()
		if err != nil {
			return nil, err
		}
		if pk != uc.PublicKey {
			return nil, fmt.Errorf("nkey seed does not match the jwt subject")
		}
	}

	d, err := DecorateSeed(seed)
	if err != nil {
		return nil, err
	}
	_, err = w.Write(d)
	if err != nil {
		return nil, err
	}

	return w.Bytes(), nil
}

// ParseDecoratedJWT returns the JWT in a creds or jwt file, decorated or
// not, as nkeys.ParseDecoratedJWT does.
//
// Deprecated: use nkeys.FindBlock with nkeys.BlockJWT to read only well
// formed armor, or nkeys.FindBlockNonStrict to read what this function reads.
func ParseDecoratedJWT(contents []byte) (string, error) {
	return nkeys.ParseDecoratedJWT(contents)
}

// ParseDecoratedNKey returns the key pair for the operator, account or user
// seed in a creds or seed file, decorated or not, as nkeys.ParseDecoratedNKey
// does.
//
// Deprecated: use nkeys.FindBlock with nkeys.BlockSeed and nkeys.FromSeed to
// read only well formed armor, or nkeys.FindBlockNonStrict to read what this
// function reads.
func ParseDecoratedNKey(contents []byte) (nkeys.KeyPair, error) {
	return nkeys.ParseDecoratedNKey(contents)
}

// ParseDecoratedUserNKey is ParseDecoratedNKey for user seeds only, as
// nkeys.ParseDecoratedUserNKey does.
//
// Deprecated: use nkeys.FindBlock with nkeys.BlockSeed and nkeys.FromSeed,
// and check the key is a user key.
func ParseDecoratedUserNKey(contents []byte) (nkeys.KeyPair, error) {
	return nkeys.ParseDecoratedUserNKey(contents)
}

// IssueUserJWT takes an account scoped signing key, account id, and use public key (and optionally a user's name, an expiration duration and tags) and returns a valid signed JWT.
// The scopedSigningKey, is a mandatory account scoped signing nkey pair to sign the generated jwt (note that it _must_ be a signing key attached to the account (and a _scoped_ signing key), not the account's private (seed) key).
// The accountId, is a mandatory public account nkey. Will return error when not set or not account nkey.
// The publicUserKey, is a mandatory public user nkey. Will return error when not set or not user nkey.
// The name, is an optional human-readable name. When absent, default to publicUserKey.
// The expirationDuration, is an optional but recommended duration, when the generated jwt needs to expire. If not set, JWT will not expire.
// The tags, is an optional list of tags to be included in the JWT.
//
// Returns:
// string, resulting jwt.
// error, when issues arose.
func IssueUserJWT(scopedSigningKey nkeys.KeyPair, accountId string, publicUserKey string, name string, expirationDuration time.Duration, tags ...string) (string, error) {
	normAccountID := normalizeIDIfPublicKey(accountId, nkeys.PrefixByteAccount)
	if !nkeys.IsValidAccountID(normAccountID) {
		return "", errors.New("issueUserJWT requires an account key for the accountId parameter, but got " + nkeys.Prefix(accountId).String())
	}

	if !nkeys.IsValidPublicUserKey(publicUserKey) {
		return "", errors.New("issueUserJWT requires an account key for the publicUserKey parameter, but got " + nkeys.Prefix(publicUserKey).String())
	}

	claim := NewUserClaims(publicUserKey)
	claim.SetScoped(true)

	if expirationDuration != 0 {
		claim.Expires = time.Now().Add(expirationDuration).UTC().Unix()
	}

	claim.IssuerAccount = normAccountID
	if name != "" {
		claim.Name = name
	} else {
		claim.Name = claim.Subject
	}

	claim.Tags = tags

	encoded, err := claim.Encode(scopedSigningKey)
	if err != nil {
		return "", errors.New("err encoding claim " + err.Error())
	}

	return encoded, nil
}
