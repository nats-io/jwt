/*
 * Copyright 2020-2022 The NATS Authors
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

	"github.com/nats-io/nkeys"
)

const libVersion = 2

// MaxTokenSize is the maximum size of a JWT token in bytes
const MaxTokenSize = 1024 * 1024 // 1MB

// ErrTokenTooLarge is returned when a token exceeds MaxTokenSize
var ErrTokenTooLarge = errors.New("token too large")

type identifier struct {
	Type          ClaimType `json:"type,omitempty"`
	GenericFields `json:"nats,omitempty"`
}

func (i *identifier) Kind() ClaimType {
	if i.Type != "" {
		return i.Type
	}
	return i.GenericFields.Type
}

func (i *identifier) Version() int {
	if i.Type != "" {
		return 1
	}
	return i.GenericFields.Version
}

type v1ClaimsDataDeletedFields struct {
	Tags          TagList   `json:"tags,omitempty"`
	Type          ClaimType `json:"type,omitempty"`
	IssuerAccount string    `json:"issuer_account,omitempty"`
}

// VerifyOption configures token verification policy (for example, restricting
// the allowed JOSE algorithms for a server or caller).
type VerifyOption func(*verifyConfig) error

type verifyConfig struct {
	allowedAlgs map[string]struct{}
}

// WithAllowedAlgorithms restricts verification to the specified subset of
// AllowedAlgorithms(). Passing an empty list or an unsupported algorithm returns
// an error during verification. When supplied multiple times, the effective
// allowlist is the intersection of all restrictions.
func WithAllowedAlgorithms(algs ...string) VerifyOption {
	return func(cfg *verifyConfig) error {
		if len(algs) == 0 {
			return fmt.Errorf("%w: at least one algorithm must be specified", ErrAlgorithmNotAllowed)
		}
		allowed := make(map[string]struct{}, len(algs))
		for _, a := range algs {
			canon, ok := canonicalHeaderAlg(a)
			if !ok {
				return fmt.Errorf("%w: unsupported algorithm %q", ErrAlgorithmNotAllowed, a)
			}
			allowed[canon] = struct{}{}
		}
		if cfg.allowedAlgs == nil {
			cfg.allowedAlgs = allowed
			return nil
		}
		for k := range cfg.allowedAlgs {
			if _, ok := allowed[k]; !ok {
				delete(cfg.allowedAlgs, k)
			}
		}
		if len(cfg.allowedAlgs) == 0 {
			return fmt.Errorf("%w: allowed algorithm intersection is empty", ErrAlgorithmNotAllowed)
		}
		return nil
	}
}

func applyVerifyOptions(opts []VerifyOption) (*verifyConfig, error) {
	cfg := &verifyConfig{}
	for _, opt := range opts {
		if opt == nil {
			continue
		}
		if err := opt(cfg); err != nil {
			return nil, err
		}
	}
	return cfg, nil
}

func (cfg *verifyConfig) checkAlgorithm(alg string) error {
	if cfg == nil || cfg.allowedAlgs == nil {
		return nil
	}
	canon, ok := canonicalHeaderAlg(alg)
	if !ok {
		return fmt.Errorf("%w: %q", ErrAlgorithmNotAllowed, alg)
	}
	if _, ok := cfg.allowedAlgs[canon]; !ok {
		return fmt.Errorf("%w: %q", ErrAlgorithmNotAllowed, alg)
	}
	return nil
}

type parsedEnvelope struct {
	header       *Header
	headerAlg    nkeys.Alg
	version      int
	isV1         bool
	asGeneric    bool
	payloadBytes []byte
	signingInput string
	sig          []byte
	claim        Claims
}

func isValidIDForPrefixes(id string, prefixes []nkeys.PrefixByte) bool {
	if prefixes == nil {
		return true
	}
	for _, p := range prefixes {
		switch p {
		case nkeys.PrefixByteAccount:
			if nkeys.IsValidAccountID(id) {
				return true
			}
		case nkeys.PrefixByteOperator:
			if nkeys.IsValidOperatorID(id) {
				return true
			}
		case nkeys.PrefixByteUser:
			if nkeys.IsValidUserID(id) {
				return true
			}
		case nkeys.PrefixByteServer:
			if nkeys.IsValidServerID(id) {
				return true
			}
		case nkeys.PrefixByteCluster:
			if nkeys.IsValidClusterID(id) {
				return true
			}
		}
	}
	return false
}

func parseEnvelope(token string, asGeneric bool) (*parsedEnvelope, error) {
	if len(token) > MaxTokenSize {
		return nil, fmt.Errorf("token size %d exceeds maximum of %d bytes: %w", len(token), MaxTokenSize, ErrTokenTooLarge)
	}
	chunks := strings.Split(token, ".")
	if len(chunks) != 3 {
		return nil, errors.New("expected 3 chunks")
	}

	header, err := parseHeaders(chunks[0])
	if err != nil {
		return nil, err
	}
	headerAlg, ok := nkeyAlgForHeader(header.Algorithm)
	if !ok {
		return nil, fmt.Errorf("unexpected %q algorithm", header.Algorithm)
	}
	isPQ := isPostQuantumAlgorithm(header.Algorithm)

	var data, sig []byte
	if isPQ {
		data, err = decodeStringStrict(chunks[1])
		if err != nil {
			return nil, err
		}
		sig, err = decodeStringStrict(chunks[2])
		if err != nil {
			return nil, err
		}
	} else {
		data, err = decodeString(chunks[1])
		if err != nil {
			return nil, err
		}
		sig, err = decodeString(chunks[2])
		if err != nil {
			return nil, err
		}
	}

	isOldHeader := strings.EqualFold(header.Algorithm, AlgorithmNkeyOld)
	var (
		ver   int
		claim Claims
		isV1  bool
	)

	if asGeneric {
		var id identifier
		if err := json.Unmarshal(data, &id); err != nil {
			return nil, err
		}
		ver = id.Version()
		if ver > libVersion {
			return nil, errors.New("JWT was generated by a newer version ")
		}
		gc := struct {
			GenericClaims
			GenericFields
		}{}
		if err := json.Unmarshal(data, &gc); err != nil {
			return nil, err
		}
		if isOldHeader {
			if ver > 1 {
				return nil, fmt.Errorf("legacy %q algorithm is not valid for version %d JWT", header.Algorithm, ver)
			}
			isV1 = true
			if gc.GenericClaims.Data == nil {
				gc.GenericClaims.Data = make(map[string]interface{})
			}
			if tp := gc.GenericFields.Type; tp != "" {
				gc.GenericClaims.Data["type"] = string(tp)
			}
			if tp := gc.GenericFields.Tags; len(tp) != 0 {
				gc.GenericClaims.Data["tags"] = tp
			}
		} else {
			if isPQ && ver < libVersion {
				return nil, fmt.Errorf("post-quantum JWT requires version %d, got %d", libVersion, ver)
			}
		}
		claim = &gc.GenericClaims
	} else {
		ver, claim, err = loadClaims(data)
		if err != nil {
			return nil, err
		}
		if isPQ {
			if ver < libVersion {
				return nil, fmt.Errorf("post-quantum JWT requires version %d, got %d", libVersion, ver)
			}
		} else if isOldHeader {
			if ver > 1 {
				return nil, fmt.Errorf("legacy %q algorithm is not valid for version %d JWT", header.Algorithm, ver)
			}
			isV1 = true
		} else {
			// v2 ed25519-nkey: legacy GenericClaims without nats.version had ver==0.
			if _, isGeneric := claim.(*GenericClaims); !isGeneric && ver <= 1 {
				return nil, fmt.Errorf("version %d JWT cannot use %q algorithm", ver, header.Algorithm)
			}
		}
	}

	signingInput := token[:len(chunks[0])+len(chunks[1])+1]
	if isV1 {
		signingInput = chunks[1]
	}

	env := &parsedEnvelope{
		header:       header,
		headerAlg:    headerAlg,
		version:      ver,
		isV1:         isV1,
		asGeneric:    asGeneric,
		payloadBytes: data,
		signingInput: signingInput,
		sig:          sig,
		claim:        claim,
	}
	if err := env.checkHeaderAndIssuer(); err != nil {
		return nil, err
	}
	return env, nil
}

func (e *parsedEnvelope) freshClaim() (Claims, error) {
	if e.asGeneric {
		gc := struct {
			GenericClaims
			GenericFields
		}{}
		if err := json.Unmarshal(e.payloadBytes, &gc); err != nil {
			return nil, err
		}
		if e.isV1 {
			if gc.GenericClaims.Data == nil {
				gc.GenericClaims.Data = make(map[string]interface{})
			}
			if tp := gc.GenericFields.Type; tp != "" {
				gc.GenericClaims.Data["type"] = string(tp)
			}
			if tp := gc.GenericFields.Tags; len(tp) != 0 {
				gc.GenericClaims.Data["tags"] = tp
			}
		}
		return &gc.GenericClaims, nil
	}
	_, claim, err := loadClaims(e.payloadBytes)
	return claim, err
}

// KeyResolver resolves a canonical issuer ID to its full encoded NKey public key.
// Returning ok=false indicates the issuer is unknown.
type KeyResolver func(issuerID string) (publicKey string, ok bool)

// UnverifiedToken is a parsed JWT whose signature has not yet been verified.
// It exposes read-only routing metadata so callers can look up the parent
// issuer key and then call Verify or VerifyWithKey without parsing the token
// a second time.
type UnverifiedToken struct {
	env *parsedEnvelope
}

// ParseUnverified parses a JWT without verifying its signature. It enforces
// MaxTokenSize, header validity, algorithm allowlist, strict encoding for PQ
// tokens, issuer algorithm matching, and issuer role prefixes.
func ParseUnverified(token string) (*UnverifiedToken, error) {
	env, err := parseEnvelope(token, false)
	if err != nil {
		return nil, err
	}
	return &UnverifiedToken{env: env}, nil
}

// ParseGenericUnverified parses a JWT into GenericClaims without verifying its
// signature, enforcing the same envelope bounds and header checks as ParseUnverified.
func ParseGenericUnverified(token string) (*UnverifiedToken, error) {
	env, err := parseEnvelope(token, true)
	if err != nil {
		return nil, err
	}
	return &UnverifiedToken{env: env}, nil
}

// Type returns the claim type reported by the unverified token.
func (t *UnverifiedToken) Type() ClaimType {
	if t == nil || t.env == nil {
		return ""
	}
	return t.env.claim.ClaimType()
}

// Algorithm returns the JOSE "alg" header value from the token.
func (t *UnverifiedToken) Algorithm() string {
	if t == nil || t.env == nil {
		return ""
	}
	return t.env.header.Algorithm
}

// Issuer returns the canonical issuer ID ("iss") from the unverified payload.
func (t *UnverifiedToken) Issuer() string {
	if t == nil || t.env == nil {
		return ""
	}
	return t.env.claim.Claims().Issuer
}

// IssuerAccount returns the "issuer_account" field when present on User,
// Activation, or AuthorizationResponse claims, or "" otherwise.
func (t *UnverifiedToken) IssuerAccount() string {
	if t == nil || t.env == nil {
		return ""
	}
	switch c := t.env.claim.(type) {
	case *UserClaims:
		return c.IssuerAccount
	case *ActivationClaims:
		return c.IssuerAccount
	case *AuthorizationResponseClaims:
		return c.IssuerAccount
	default:
		return ""
	}
}

// Subject returns the "sub" field from the unverified payload.
func (t *UnverifiedToken) Subject() string {
	if t == nil || t.env == nil {
		return ""
	}
	return t.env.claim.Claims().Subject
}

// UnverifiedClaims returns an independent copy of the parsed Claims without
// verifying the signature. Callers must not trust these claims for
// authorization decisions; mutating the returned value cannot affect
// subsequent Verify / VerifyWithKey calls on t.
func (t *UnverifiedToken) UnverifiedClaims() Claims {
	if t == nil || t.env == nil {
		return nil
	}
	c, err := t.env.freshClaim()
	if err != nil {
		return nil
	}
	return c
}

// VerifyWithKey verifies the token signature using the explicitly supplied
// full NKey public key (for both Ed25519 and ML-DSA tokens) and returns an
// independent copy of the verified Claims.
func (t *UnverifiedToken) VerifyWithKey(issuerPublicKey string, opts ...VerifyOption) (Claims, error) {
	if t == nil || t.env == nil {
		return nil, errors.New("jwt: nil token")
	}
	cfg, err := applyVerifyOptions(opts)
	if err != nil {
		return nil, err
	}
	if err := cfg.checkAlgorithm(t.env.header.Algorithm); err != nil {
		return nil, err
	}
	if issuerPublicKey == "" {
		return nil, ErrIssuerKeyRequired
	}
	if err := t.env.verifyWithKey(issuerPublicKey, cfg); err != nil {
		return nil, err
	}
	return t.env.freshClaim()
}

// Verify verifies the token signature using resolve to look up the issuer's
// full public key and returns an independent copy of the verified Claims.
// If resolve is nil, only self-verifying tokens succeed; otherwise resolve must
// return a key for the token's issuer. Note that ResolveKey verifies signature
// material only: callers must still enforce DidSign, scope, and Validate checks.
func (t *UnverifiedToken) Verify(resolve KeyResolver, opts ...VerifyOption) (Claims, error) {
	if t == nil || t.env == nil {
		return nil, errors.New("jwt: nil token")
	}
	cfg, err := applyVerifyOptions(opts)
	if err != nil {
		return nil, err
	}
	if err := cfg.checkAlgorithm(t.env.header.Algorithm); err != nil {
		return nil, err
	}
	issuerPubKey := ""
	if resolve != nil {
		pub, ok := resolve(t.env.claim.Claims().Issuer)
		if !ok || pub == "" {
			return nil, fmt.Errorf("%w: %w", ErrUnknownIssuer, ErrIssuerKeyRequired)
		}
		issuerPubKey = pub
	}
	if err := t.env.verifyWithKey(issuerPubKey, cfg); err != nil {
		return nil, err
	}
	return t.env.freshClaim()
}

func normalizeSubjectKey(subject, currentPub string) (string, string) {
	if derivedID, err := nkeys.IDFromPublicKey(subject); err == nil {
		if nkeys.Algorithm(subject).IsPostQuantum() {
			if currentPub == "" || currentPub == subject {
				return derivedID, subject
			}
			// Preserve mismatched PublicKey so Encode/Validate rejects it.
			return derivedID, currentPub
		}
		return derivedID, currentPub
	}
	return subject, currentPub
}

func normalizeIDIfPublicKey(val string, expectedPrefix nkeys.PrefixByte) string {
	if val == "" {
		return ""
	}
	if id, err := nkeys.IDFromPublicKey(val); err == nil && isValidIDForPrefixes(id, []nkeys.PrefixByte{expectedPrefix}) {
		return id
	}
	return val
}

func validateSubjectPublicKey(subject, pubKey string, expectedPrefix nkeys.PrefixByte) error {
	if !isValidIDForPrefixes(subject, []nkeys.PrefixByte{expectedPrefix}) {
		return fmt.Errorf("subject %q is not a valid %s ID", subject, expectedPrefix.String())
	}
	if nkeys.Algorithm(subject).IsPostQuantum() {
		if pubKey == "" {
			return errors.New("post-quantum subject requires public_key")
		}
		if err := nkeys.MatchPublicKeyToID(pubKey, subject); err != nil {
			return fmt.Errorf("public_key does not match subject ID: %w", err)
		}
		return nil
	}
	if pubKey != "" && pubKey != subject {
		return errors.New("public_key does not match classical subject")
	}
	return nil
}

func validateAccountPublicKey(subject, pubKey string) error {
	if !nkeys.IsValidAccountID(subject) {
		return fmt.Errorf("subject %q is not a valid account ID", subject)
	}
	if nkeys.Algorithm(subject).IsPostQuantum() {
		if pubKey == "" {
			return errors.New("post-quantum subject requires public_key")
		}
		if !nkeys.IsValidPublicAccountKey(pubKey) || !nkeys.Algorithm(pubKey).IsPostQuantum() {
			return errors.New("public_key must be a valid post-quantum account public key")
		}
		return nil
	}
	if pubKey == "" || pubKey == subject {
		return nil
	}
	if !nkeys.IsValidPublicAccountKey(pubKey) || !nkeys.Algorithm(pubKey).IsPostQuantum() {
		return errors.New("public_key on classical account subject must be a valid post-quantum account public key")
	}
	return nil
}

func (e *parsedEnvelope) selfVerifyKey() string {
	if e.headerAlg == nkeys.AlgEd25519 {
		return e.claim.Claims().Issuer
	}
	switch c := e.claim.(type) {
	case *OperatorClaims:
		if c.IsSelfSigned() && c.PublicKey != "" {
			return c.PublicKey
		}
	case *AccountClaims:
		if c.IsSignedByPrincipal() && c.PublicKey != "" {
			return c.PublicKey
		}
	case *AuthorizationRequestClaims:
		if c.Server.PublicKey != "" {
			return c.Server.PublicKey
		}
	case *RotationClaims:
		if c.IssuerPublicKey != "" {
			return c.IssuerPublicKey
		}
	}
	return ""
}

func (e *parsedEnvelope) checkClaimBindings() error {
	issuerIsPQ := e.headerAlg.IsPostQuantum()

	checkSubjectBinding := func(sub, pub string, prefix nkeys.PrefixByte) error {
		subAlg := nkeys.Algorithm(sub)
		if subAlg.IsPostQuantum() {
			if !issuerIsPQ {
				return fmt.Errorf("%w: classical issuer cannot sign post-quantum subject", ErrAlgorithmMismatch)
			}
			if err := validateSubjectPublicKey(sub, pub, prefix); err != nil {
				return err
			}
		} else if pub != "" {
			if pub != sub {
				return errors.New("public_key does not match classical subject")
			}
		}
		return nil
	}

	switch c := e.claim.(type) {
	case *OperatorClaims:
		if err := checkSubjectBinding(c.Subject, c.PublicKey, nkeys.PrefixByteOperator); err != nil {
			return err
		}
		subIsPQ := nkeys.Algorithm(c.Subject).IsPostQuantum()
		for _, sk := range c.SigningKeys {
			if nkeys.Algorithm(sk).IsPostQuantum() {
				if !subIsPQ {
					return errors.New("classical operator cannot have post-quantum signing keys")
				}
				if !nkeys.IsValidPublicOperatorKey(sk) {
					return fmt.Errorf("%q is not a valid operator public signing key", sk)
				}
			}
		}
	case *AccountClaims:
		if err := validateAccountPublicKey(c.Subject, c.PublicKey); err != nil {
			return err
		}
		hasPQPrincipal := nkeys.Algorithm(c.Subject).IsPostQuantum() || nkeys.Algorithm(c.PublicKey).IsPostQuantum()
		if hasPQPrincipal && !issuerIsPQ {
			return fmt.Errorf("%w: classical issuer cannot sign post-quantum account", ErrAlgorithmMismatch)
		}
		principalID := c.PrincipalID()
		for k, scope := range c.SigningKeys {
			if scope != nil && scope.SigningKey() != k {
				return fmt.Errorf("scoped signing key map entry %q does not match scope key %q", k, scope.SigningKey())
			}
			if principalID != "" && (k == principalID || nkeys.MatchPublicKeyToID(k, principalID) == nil) {
				return fmt.Errorf("account principal key %q cannot also be listed in signing_keys", principalID)
			}
			if nkeys.Algorithm(k).IsPostQuantum() {
				if !issuerIsPQ {
					return fmt.Errorf("%w: classical issuer cannot sign account with post-quantum signing keys", ErrAlgorithmMismatch)
				}
				if !nkeys.IsValidPublicAccountKey(k) {
					return fmt.Errorf("%q is not a valid account public signing key", k)
				}
			}
		}
	case *UserClaims:
		if err := checkSubjectBinding(c.Subject, c.PublicKey, nkeys.PrefixByteUser); err != nil {
			return err
		}
	case *AuthorizationRequestClaims:
		if issuerIsPQ {
			if c.Server.PublicKey == "" {
				return errors.New("post-quantum authorization request requires server_id.public_key")
			}
			if c.Server.ID != c.Issuer {
				return errors.New("post-quantum authorization request requires server_id.id to match issuer")
			}
			if err := nkeys.MatchPublicKeyToID(c.Server.PublicKey, c.Issuer); err != nil {
				return fmt.Errorf("server_id.public_key does not match issuer ID: %w", err)
			}
		} else if c.Server.PublicKey != "" && c.Server.PublicKey != c.Issuer {
			return errors.New("server_id.public_key does not match classical server issuer")
		}
	case *RotationClaims:
		if e.isV1 || e.version < libVersion {
			return errors.New("rotation claims require v2 JWT format")
		}
		if c.Expires <= 0 {
			return errors.New("rotation claim requires a bounded expiration (exp)")
		}
		if !isValidTokenDigest(c.Prev) {
			return errors.New("rotation claim requires a valid sha256 hex digest in prev")
		}
		hasAcc := c.AccountJWT != ""
		hasOp := c.OperatorJWT != ""
		if hasAcc == hasOp {
			return errors.New("rotation claim must embed exactly one of account_jwt or operator_jwt")
		}
		if hasAcc {
			if !nkeys.IsValidAccountID(c.Subject) {
				return errors.New("account rotation subject must be a valid account ID")
			}
			if !nkeys.IsValidAccountID(c.Issuer) {
				return errors.New("account rotation issuer must be a valid account ID")
			}
			if !nkeys.IsValidOperatorID(c.Audience) || !nkeys.Algorithm(c.Audience).IsPostQuantum() {
				return errors.New("account rotation claim requires a post-quantum operator ID in audience")
			}
		} else {
			if !nkeys.IsValidOperatorID(c.Subject) {
				return errors.New("operator rotation subject must be a valid operator ID")
			}
			if !nkeys.IsValidOperatorID(c.Issuer) {
				return errors.New("operator rotation issuer must be a valid operator ID")
			}
			if c.Issuer != c.Subject {
				return errors.New("operator rotation issuer must match subject")
			}
			if c.KeepPreviousSigningKey {
				return errors.New("keep_previous_signing_key is only valid for account rotations")
			}
		}
		if issuerIsPQ {
			if c.IssuerPublicKey == "" {
				return errors.New("post-quantum rotation claim requires issuer_public_key")
			}
			if err := nkeys.MatchPublicKeyToID(c.IssuerPublicKey, c.Issuer); err != nil {
				return fmt.Errorf("rotation issuer_public_key does not match issuer ID: %w", err)
			}
		} else if c.IssuerPublicKey != "" && c.IssuerPublicKey != c.Issuer {
			return errors.New("rotation issuer_public_key does not match classical issuer")
		}
	}
	return nil
}

func (e *parsedEnvelope) checkHeaderAndIssuer() error {
	issuer := e.claim.Claims().Issuer
	if nkeys.Algorithm(issuer) != e.headerAlg {
		return fmt.Errorf("%w: header %q does not match issuer algorithm", ErrAlgorithmMismatch, e.header.Algorithm)
	}
	prefixes := e.claim.ExpectedPrefixes()
	if !isValidIDForPrefixes(issuer, prefixes) {
		return fmt.Errorf("unable to validate expected prefixes - %v", prefixes)
	}
	if isPostQuantumAlgorithm(e.header.Algorithm) {
		if expLen, ok := expectedSigLenForAlgorithm(e.header.Algorithm); ok && len(e.sig) != expLen {
			return errors.New("claim failed V2 signature verification")
		}
	}
	return e.checkClaimBindings()
}

func (e *parsedEnvelope) verifyWithKey(issuerPubKey string, cfg *verifyConfig) error {
	if err := cfg.checkAlgorithm(e.header.Algorithm); err != nil {
		return err
	}
	issuer := e.claim.Claims().Issuer
	if issuerPubKey == "" {
		issuerPubKey = e.selfVerifyKey()
	}
	if issuerPubKey == "" {
		return ErrIssuerKeyRequired
	}
	if err := nkeys.MatchPublicKeyToID(issuerPubKey, issuer); err != nil {
		return fmt.Errorf("%w: %w", ErrAlgorithmMismatch, err)
	}
	kp, err := nkeys.FromPublicKey(issuerPubKey)
	if err != nil {
		return err
	}
	if kp.Algorithm() != e.headerAlg {
		return fmt.Errorf("%w: header %q does not match verifying key algorithm", ErrAlgorithmMismatch, e.header.Algorithm)
	}
	if expLen, ok := expectedSigLenForAlgorithm(e.header.Algorithm); ok && len(e.sig) != expLen {
		if e.isV1 {
			return errors.New("claim failed V1 signature verification")
		}
		return errors.New("claim failed V2 signature verification")
	}
	if err := verifyJWTBytes(kp, []byte(e.signingInput), e.sig); err != nil {
		if e.isV1 {
			return errors.New("claim failed V1 signature verification")
		}
		return errors.New("claim failed V2 signature verification")
	}
	return nil
}

// Decode takes a JWT string decodes it and validates it
// and return the embedded Claims. If the token header
// doesn't match the expected algorithm, or the claim is
// not valid or verification fails an error is returned.
func Decode(token string) (Claims, error) {
	return DecodeWithOptions(token)
}

// DecodeWithOptions decodes and verifies a self-verifying JWT while enforcing
// the supplied VerifyOption policies (such as WithAllowedAlgorithms).
func DecodeWithOptions(token string, opts ...VerifyOption) (Claims, error) {
	ut, err := ParseUnverified(token)
	if err != nil {
		return nil, err
	}
	return ut.Verify(nil, opts...)
}

// DecodeWithKey decodes and verifies a JWT using the explicitly provided full
// NKey public key for the issuer.
func DecodeWithKey(token, issuerPublicKey string, opts ...VerifyOption) (Claims, error) {
	ut, err := ParseUnverified(token)
	if err != nil {
		return nil, err
	}
	return ut.VerifyWithKey(issuerPublicKey, opts...)
}

// DecodeWithResolver decodes and verifies a JWT by resolving the issuer's full
// public key through resolve. If resolve is nil, DecodeWithResolver behaves
// like DecodeWithOptions.
func DecodeWithResolver(token string, resolve KeyResolver, opts ...VerifyOption) (Claims, error) {
	ut, err := ParseUnverified(token)
	if err != nil {
		return nil, err
	}
	return ut.Verify(resolve, opts...)
}

func loadClaims(data []byte) (int, Claims, error) {
	var id identifier
	if err := json.Unmarshal(data, &id); err != nil {
		return -1, nil, err
	}

	if id.Version() > libVersion {
		return -1, nil, errors.New("JWT was generated by a newer version ")
	}

	var claim Claims
	var err error
	switch id.Kind() {
	case OperatorClaim:
		claim, err = loadOperator(data, id.Version())
	case AccountClaim:
		claim, err = loadAccount(data, id.Version())
	case UserClaim:
		claim, err = loadUser(data, id.Version())
	case ActivationClaim:
		claim, err = loadActivation(data, id.Version())
	case AuthorizationRequestClaim:
		claim, err = loadAuthorizationRequest(data, id.Version())
	case AuthorizationResponseClaim:
		claim, err = loadAuthorizationResponse(data, id.Version())
	case RotationClaim:
		claim, err = loadRotation(data, id.Version())
	case "cluster":
		return -1, nil, errors.New("ClusterClaims are not supported")
	case "server":
		return -1, nil, errors.New("ServerClaims are not supported")
	default:
		var gc GenericClaims
		if err := json.Unmarshal(data, &gc); err != nil {
			return -1, nil, err
		}
		return id.Version(), &gc, nil
	}

	return id.Version(), claim, err
}
