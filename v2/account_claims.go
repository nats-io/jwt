/*
 * Copyright 2018-2024 The NATS Authors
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
	"fmt"
	"sort"
	"time"

	"github.com/nats-io/nkeys"
)

// NoLimit is used to indicate a limit field is unlimited in value.
const (
	NoLimit    = -1
	AnyAccount = "*"
)

type AccountLimits struct {
	Imports         int64 `json:"imports,omitempty"`         // Max number of imports
	Exports         int64 `json:"exports,omitempty"`         // Max number of exports
	WildcardExports bool  `json:"wildcards,omitempty"`       // Are wildcards allowed in exports
	DisallowBearer  bool  `json:"disallow_bearer,omitempty"` // User JWT can't be bearer token
	Conn            int64 `json:"conn,omitempty"`            // Max number of active connections
	LeafNodeConn    int64 `json:"leaf,omitempty"`            // Max number of active leaf node connections
}

// IsUnlimited returns true if all limits are unlimited
func (a *AccountLimits) IsUnlimited() bool {
	return *a == AccountLimits{NoLimit, NoLimit, true, false, NoLimit, NoLimit}
}

type NatsLimits struct {
	Subs    int64 `json:"subs,omitempty"`    // Max number of subscriptions
	Data    int64 `json:"data,omitempty"`    // Max number of bytes
	Payload int64 `json:"payload,omitempty"` // Max message payload
}

// IsUnlimited returns true if all limits are unlimited
func (n *NatsLimits) IsUnlimited() bool {
	return *n == NatsLimits{NoLimit, NoLimit, NoLimit}
}

type JetStreamLimits struct {
	MemoryStorage        int64 `json:"mem_storage,omitempty"`           // Max number of bytes stored in memory across all streams. (0 means disabled)
	DiskStorage          int64 `json:"disk_storage,omitempty"`          // Max number of bytes stored on disk across all streams. (0 means disabled)
	Streams              int64 `json:"streams,omitempty"`               // Max number of streams
	Consumer             int64 `json:"consumer,omitempty"`              // Max number of consumers
	MaxAckPending        int64 `json:"max_ack_pending,omitempty"`       // Max ack pending of a Stream
	MemoryMaxStreamBytes int64 `json:"mem_max_stream_bytes,omitempty"`  // Max bytes a memory backed stream can have. (0 means disabled/unlimited)
	DiskMaxStreamBytes   int64 `json:"disk_max_stream_bytes,omitempty"` // Max bytes a disk backed stream can have. (0 means disabled/unlimited)
	MaxBytesRequired     bool  `json:"max_bytes_required,omitempty"`    // Max bytes required by all Streams
}

// IsUnlimited returns true if all limits are unlimited
func (j *JetStreamLimits) IsUnlimited() bool {
	lim := *j
	// workaround in case NoLimit was used instead of 0
	if lim.MemoryMaxStreamBytes < 0 {
		lim.MemoryMaxStreamBytes = 0
	}
	if lim.DiskMaxStreamBytes < 0 {
		lim.DiskMaxStreamBytes = 0
	}
	if lim.MaxAckPending < 0 {
		lim.MaxAckPending = 0
	}
	return lim == JetStreamLimits{NoLimit, NoLimit, NoLimit, NoLimit, 0, 0, 0, false}
}

type JetStreamTieredLimits map[string]JetStreamLimits

// OperatorLimits are used to limit access by an account
type OperatorLimits struct {
	NatsLimits
	AccountLimits
	JetStreamLimits
	JetStreamTieredLimits `json:"tiered_limits,omitempty"`
}

// IsJSEnabled returns if this account claim has JS enabled either through a tier or the non tiered limits.
func (o *OperatorLimits) IsJSEnabled() bool {
	if len(o.JetStreamTieredLimits) > 0 {
		for _, l := range o.JetStreamTieredLimits {
			if l.MemoryStorage != 0 || l.DiskStorage != 0 {
				return true
			}
		}
		return false
	}
	l := o.JetStreamLimits
	return l.MemoryStorage != 0 || l.DiskStorage != 0
}

// IsEmpty returns true if all limits are 0/false/empty.
func (o *OperatorLimits) IsEmpty() bool {
	return o.NatsLimits == NatsLimits{} &&
		o.AccountLimits == AccountLimits{} &&
		o.JetStreamLimits == JetStreamLimits{} &&
		len(o.JetStreamTieredLimits) == 0
}

// IsUnlimited returns true if all limits are unlimited
func (o *OperatorLimits) IsUnlimited() bool {
	return o.AccountLimits.IsUnlimited() && o.NatsLimits.IsUnlimited() &&
		o.JetStreamLimits.IsUnlimited() && len(o.JetStreamTieredLimits) == 0
}

// Validate checks that the operator limits contain valid values
func (o *OperatorLimits) Validate(vr *ValidationResults) {
	// negative values mean unlimited, so all numbers are valid
	if len(o.JetStreamTieredLimits) > 0 {
		if (o.JetStreamLimits != JetStreamLimits{}) {
			vr.AddError("JetStream Limits and tiered JetStream Limits are mutually exclusive")
		}
		if _, ok := o.JetStreamTieredLimits[""]; ok {
			vr.AddError(`Tiered JetStream Limits can not contain a blank "" tier name`)
		}
	}
}

// WeightedMapping for publishes
type WeightedMapping struct {
	Subject Subject `json:"subject"`
	Weight  uint8   `json:"weight,omitempty"`
	Cluster string  `json:"cluster,omitempty"`
}

func (m *WeightedMapping) GetWeight() uint8 {
	if m.Weight == 0 {
		return 100
	}
	return m.Weight
}

type Mapping map[Subject][]WeightedMapping

func (m *Mapping) Validate(vr *ValidationResults) {
	for ubFrom, wm := range (map[Subject][]WeightedMapping)(*m) {
		ubFrom.Validate(vr)
		perCluster := make(map[string]uint32)
		total := uint32(0)
		for _, e := range wm {
			e.Subject.Validate(vr)
			if e.GetWeight() > 100 {
				vr.AddError("Mapping %q has a weight %d that exceeds 100", ubFrom, e.GetWeight())
			}
			if e.Cluster != "" {
				t := perCluster[e.Cluster]
				t += uint32(e.GetWeight())
				perCluster[e.Cluster] = t
				if t > 100 {
					vr.AddError("Mapping %q in cluster %q exceeds 100%% among all of it's weighted to mappings", ubFrom, e.Cluster)
				}
			} else {
				total += uint32(e.GetWeight())
			}
		}
		if total > 100 {
			vr.AddError("Mapping %q exceeds 100%% among all of it's weighted to mappings", ubFrom)
		}
	}
}

func (a *Account) AddMapping(sub Subject, to ...WeightedMapping) {
	a.Mappings[sub] = to
}

// ExternalAuthorization enables external authorization for account users.
// AuthUsers are those users specified to bypass the authorization callout and should be used for the authorization service itself.
// AllowedAccounts specifies which accounts, if any, that the authorization service can bind an authorized user to.
// The authorization response, a user JWT, will still need to be signed by the correct account.
// If optional XKey is specified, that is the public xkey (x25519) and the server will encrypt the request such that only the
// holder of the private key can decrypt. The auth service can also optionally encrypt the response back to the server using it's
// public xkey which will be in the authorization request.
type ExternalAuthorization struct {
	AuthUsers       StringList `json:"auth_users,omitempty"`
	AllowedAccounts StringList `json:"allowed_accounts,omitempty"`
	XKey            string     `json:"xkey,omitempty"`
}

func (ac *ExternalAuthorization) IsEnabled() bool {
	return len(ac.AuthUsers) > 0
}

// HasExternalAuthorization helper function to determine if external authorization is enabled.
func (a *Account) HasExternalAuthorization() bool {
	return a.Authorization.IsEnabled()
}

// EnableExternalAuthorization helper function to setup external authorization.
// Full user public keys are normalized to canonical user IDs.
func (a *Account) EnableExternalAuthorization(users ...string) {
	for _, u := range users {
		a.Authorization.AuthUsers.Add(normalizeIDIfPublicKey(u, nkeys.PrefixByteUser))
	}
}

func (ac *ExternalAuthorization) Validate(vr *ValidationResults) {
	if len(ac.AllowedAccounts) > 0 && len(ac.AuthUsers) == 0 {
		vr.AddError("External authorization cannot have accounts without users specified")
	}
	// Make sure users are all valid user nkeys.
	// Make sure allowed accounts are all valid account nkeys.
	for _, u := range ac.AuthUsers {
		if !nkeys.IsValidUserID(u) {
			vr.AddError("AuthUser %q is not a valid user public key", u)
		}
	}
	for _, a := range ac.AllowedAccounts {
		if a == AnyAccount && len(ac.AllowedAccounts) > 1 {
			vr.AddError("AllowedAccounts can only be a list of accounts or %q", AnyAccount)
			continue
		} else if a == AnyAccount {
			continue
		} else if !nkeys.IsValidAccountID(a) {
			vr.AddError("Account %q is not a valid account public key", a)
		}
	}
	if ac.XKey != "" && !nkeys.IsValidPublicCurveKey(ac.XKey) {
		vr.AddError("XKey %q is not a valid public xkey", ac.XKey)
	}
}

const (
	ClusterTrafficSystem = "system"
	ClusterTrafficOwner  = "owner"
)

type ClusterTraffic string

func (ct ClusterTraffic) Valid() error {
	if ct == "" || ct == ClusterTrafficSystem || ct == ClusterTrafficOwner {
		return nil
	}
	return fmt.Errorf("unknown cluster traffic option: %q", ct)
}

// Account holds account specific claims data
type Account struct {
	// PublicKey holds the full encoded post-quantum public key for Subject.
	// Omitted for classical Ed25519 accounts where Subject is the public key.
	PublicKey          string                `json:"public_key,omitempty"`
	Imports            Imports               `json:"imports,omitempty"`
	Exports            Exports               `json:"exports,omitempty"`
	Limits             OperatorLimits        `json:"limits,omitempty"`
	SigningKeys        SigningKeys           `json:"signing_keys,omitempty"`
	Predecessors       []AccountPredecessor  `json:"predecessors,omitempty"`
	Revocations        RevocationList        `json:"revocations,omitempty"`
	DefaultPermissions Permissions           `json:"default_permissions,omitempty"`
	Mappings           Mapping               `json:"mappings,omitempty"`
	Authorization      ExternalAuthorization `json:"authorization,omitempty"`
	Trace              *MsgTrace             `json:"trace,omitempty"`
	ClusterTraffic     ClusterTraffic        `json:"cluster_traffic,omitempty"`
	Info
	GenericFields
}

// MsgTrace holds distributed message tracing configuration
type MsgTrace struct {
	// Destination is the subject the server will send message traces to
	// if the inbound message contains the "traceparent" header and has
	// its sampled field indicating that the trace should be triggered.
	Destination Subject `json:"dest,omitempty"`
	// Sampling is used to set the probability sampling, that is, the
	// server will get a random number between 1 and 100 and trigger
	// the trace if the number is lower than this Sampling value.
	// The valid range is [1..100]. If the value is not set Validate()
	// will set the value to 100.
	Sampling int `json:"sampling,omitempty"`
}

// Validate checks if the account is valid, based on the wrapper
func (a *Account) Validate(acct *AccountClaims, vr *ValidationResults) {
	validIDs := make([]string, 0, 1+len(a.Predecessors))
	validIDs = append(validIDs, acct.Subject)
	for _, p := range a.Predecessors {
		if p.Account != "" {
			validIDs = append(validIDs, p.Account)
		}
	}
	a.Imports.validateForAccountIDs(validIDs, vr)
	a.Exports.Validate(vr)
	a.Limits.Validate(vr)
	a.DefaultPermissions.Validate(vr)
	a.Mappings.Validate(vr)
	a.Authorization.Validate(vr)
	if a.Trace != nil {
		tvr := CreateValidationResults()
		a.Trace.Destination.Validate(tvr)
		if !tvr.IsEmpty() {
			vr.AddError("the account Trace.Destination %s", tvr.Issues[0].Description)
		}
		if a.Trace.Destination.HasWildCards() {
			vr.AddError("the account Trace.Destination subject %q is not a valid publish subject", a.Trace.Destination)
		}
		if a.Trace.Sampling < 0 || a.Trace.Sampling > 100 {
			vr.AddError("the account Trace.Sampling value '%d' is not valid, should be in the range [1..100]", a.Trace.Sampling)
		} else if a.Trace.Sampling == 0 {
			a.Trace.Sampling = 100
		}
	}

	if !a.Limits.IsEmpty() && a.Limits.Imports >= 0 && int64(len(a.Imports)) > a.Limits.Imports {
		vr.AddError("the account contains more imports than allowed by the operator")
	}

	// Check Imports and Exports for limit violations.
	if a.Limits.Imports != NoLimit {
		if int64(len(a.Imports)) > a.Limits.Imports {
			vr.AddError("the account contains more imports than allowed by the operator")
		}
	}
	if a.Limits.Exports != NoLimit {
		if int64(len(a.Exports)) > a.Limits.Exports {
			vr.AddError("the account contains more exports than allowed by the operator")
		}
		// Check for wildcard restrictions
		if !a.Limits.WildcardExports {
			for _, ex := range a.Exports {
				if ex != nil && ex.Subject.HasWildCards() {
					vr.AddError("the account contains wildcard exports that are not allowed by the operator")
				}
			}
		}
	}
	a.SigningKeys.Validate(vr)
	for k := range a.Revocations {
		if k != All && !nkeys.IsValidUserID(k) {
			vr.AddError("revocation %q is not a valid user ID", k)
		}
	}
	a.Info.Validate(vr)

	if err := a.ClusterTraffic.Valid(); err != nil {
		vr.AddError("%s", err.Error())
	}
}

// AccountClaims defines the body of an account JWT
type AccountClaims struct {
	ClaimsData
	Account `json:"nats,omitempty"`
}

// NewAccountClaims creates a new account JWT.
// For post-quantum accounts that will be signed by an operator, pass the full
// encoded public key (kp.PublicKey()) so PublicKey is populated automatically.
func NewAccountClaims(subject string) *AccountClaims {
	if subject == "" {
		return nil
	}
	c := &AccountClaims{}
	c.SigningKeys = make(SigningKeys)
	// Set to unlimited to start. We do it this way so we get compiler
	// errors if we add to the OperatorLimits.
	// JetStream is disabled by default by setting MemoryStorage and DiskStorage to zero, instead of NoLimit.
	c.Limits = OperatorLimits{
		NatsLimits{NoLimit, NoLimit, NoLimit},
		AccountLimits{NoLimit, NoLimit, true, false, NoLimit, NoLimit},
		// Default zeros implies that JetStream is not enabled by default, see OperatorLimits.IsJSEnabled().
		JetStreamLimits{0, 0, 0, 0, 0, 0, 0, false},
		JetStreamTieredLimits{},
	}
	c.Subject, c.PublicKey = normalizeSubjectKey(subject, "")
	c.Mappings = Mapping{}
	return c
}

// Encode converts account claims into a JWT string
func (a *AccountClaims) Encode(pair nkeys.KeyPair) (string, error) {
	return a.EncodeWithSigner(pair, nil)
}

func (a *AccountClaims) EncodeWithSigner(pair nkeys.KeyPair, fn SignFn) (string, error) {
	a.Subject, a.PublicKey = normalizeSubjectKey(a.Subject, a.PublicKey)
	if !nkeys.IsValidAccountID(a.Subject) {
		return "", errors.New("expected subject to be account public key")
	}
	if pair != nil && a.PublicKey == "" && pair.Algorithm().IsPostQuantum() {
		if id, err := pair.ID(); err == nil && id == a.Subject {
			if pub, err := pair.PublicKey(); err == nil {
				a.PublicKey = pub
			}
		}
	}
	if !nkeys.Algorithm(a.Subject).IsPostQuantum() && a.PublicKey == a.Subject {
		a.PublicKey = ""
	}
	if err := validateSubjectPublicKey(a.Subject, a.PublicKey, nkeys.PrefixByteAccount); err != nil {
		return "", err
	}
	subIsPQ := nkeys.Algorithm(a.Subject).IsPostQuantum()
	if pair != nil && subIsPQ && !pair.Algorithm().IsPostQuantum() {
		return "", fmt.Errorf("%w: classical issuer cannot sign post-quantum account", ErrAlgorithmMismatch)
	}
	for k, scope := range a.SigningKeys {
		if scope != nil && scope.SigningKey() != k {
			return "", fmt.Errorf("scoped signing key map entry %q does not match scope key %q", k, scope.SigningKey())
		}
		if nkeys.Algorithm(k).IsPostQuantum() {
			if !subIsPQ {
				return "", errors.New("classical account cannot have post-quantum signing keys")
			}
			if !nkeys.IsValidPublicAccountKey(k) {
				return "", fmt.Errorf("%q is not a valid account signing key", k)
			}
		}
	}
	if len(a.Predecessors) > 0 {
		if !subIsPQ {
			return "", errors.New("classical account cannot have predecessors")
		}
		if pair != nil && !pair.Algorithm().IsPostQuantum() {
			return "", fmt.Errorf("%w: account with predecessors must be signed by a post-quantum key", ErrAlgorithmMismatch)
		}
		for _, p := range a.Predecessors {
			if scope, ok := a.SigningKeys.GetScope(p.Account); ok && scope != nil {
				return "", fmt.Errorf("predecessor account %q cannot be registered as a scoped signing key", p.Account)
			}
		}
		requireAllLinkedAt := false
		if pair != nil {
			if signerID, err := pair.ID(); err == nil && signerID != a.Subject {
				requireAllLinkedAt = true
			}
		}
		if _, err := a.verifySuccessionChain(requireAllLinkedAt); err != nil {
			return "", fmt.Errorf("invalid predecessor chain: %w", err)
		}
	}
	for _, ex := range a.Exports {
		if ex == nil {
			return "", errors.New("null export is not allowed")
		}
	}
	for _, im := range a.Imports {
		if im == nil {
			return "", errors.New("null import is not allowed")
		}
		if im.Account != "" {
			im.Account = normalizeIDIfPublicKey(im.Account, nkeys.PrefixByteAccount)
		}
	}
	for idx, u := range a.Authorization.AuthUsers {
		a.Authorization.AuthUsers[idx] = normalizeIDIfPublicKey(u, nkeys.PrefixByteUser)
	}
	for idx, acc := range a.Authorization.AllowedAccounts {
		if acc != AnyAccount {
			a.Authorization.AllowedAccounts[idx] = normalizeIDIfPublicKey(acc, nkeys.PrefixByteAccount)
		}
	}
	sort.Sort(a.Exports)
	sort.Sort(a.Imports)
	a.Type = AccountClaim
	return a.ClaimsData.encode(pair, a, fn)
}

// DecodeAccountClaims decodes account claims from a JWT string
func DecodeAccountClaims(token string) (*AccountClaims, error) {
	claims, err := Decode(token)
	if err != nil {
		return nil, err
	}
	ac, ok := claims.(*AccountClaims)
	if !ok {
		return nil, errors.New("not account claim")
	}
	return ac, nil
}

func (a *AccountClaims) String() string {
	return a.ClaimsData.String(a)
}

// Payload pulls the accounts specific payload out of the claims
func (a *AccountClaims) Payload() interface{} {
	return &a.Account
}

// Validate checks the accounts contents
func (a *AccountClaims) Validate(vr *ValidationResults) {
	a.ClaimsData.Validate(vr)
	a.Account.Validate(a, vr)

	if a.Subject != "" {
		if err := validateSubjectPublicKey(a.Subject, a.PublicKey, nkeys.PrefixByteAccount); err != nil {
			vr.AddError("%s", err.Error())
		}
		subIsPQ := nkeys.Algorithm(a.Subject).IsPostQuantum()
		if subIsPQ && a.Issuer != "" && !nkeys.Algorithm(a.Issuer).IsPostQuantum() {
			vr.AddError("classical issuer cannot sign post-quantum account")
		}
		if !subIsPQ {
			for sk := range a.SigningKeys {
				if nkeys.Algorithm(sk).IsPostQuantum() {
					vr.AddError("classical account cannot have post-quantum signing keys")
				}
			}
		}
	}

	if len(a.Predecessors) > 0 {
		if !nkeys.Algorithm(a.Subject).IsPostQuantum() {
			vr.AddError("classical account cannot have predecessors")
		}
		if a.Issuer != "" && !nkeys.Algorithm(a.Issuer).IsPostQuantum() {
			vr.AddError("account with predecessors must be signed by a post-quantum key")
		}
		requireAllLinkedAt := a.Issuer != "" && !a.IsSelfSigned()
		if _, err := a.verifySuccessionChain(requireAllLinkedAt); err != nil {
			vr.AddError("invalid predecessor chain: %s", err)
		}
		for _, p := range a.Predecessors {
			if scope, ok := a.SigningKeys.GetScope(p.Account); ok && scope != nil {
				vr.AddError("predecessor account %q cannot be registered as a scoped signing key", p.Account)
			}
		}
		if a.IsSelfSigned() {
			vr.AddWarning("self-signed account JWT with predecessors requires operator signature")
		}
	}

	if nkeys.IsValidAccountID(a.ClaimsData.Issuer) {
		if !a.Limits.IsEmpty() {
			vr.AddWarning("self-signed account JWTs shouldn't contain operator limits")
		}
	}
}

func (a *AccountClaims) ClaimType() ClaimType {
	return a.Type
}

func (a *AccountClaims) updateVersion() {
	a.GenericFields.Version = libVersion
}

// ExpectedPrefixes defines the types that can encode an account jwt, account and operator
func (a *AccountClaims) ExpectedPrefixes() []nkeys.PrefixByte {
	return []nkeys.PrefixByte{nkeys.PrefixByteAccount, nkeys.PrefixByteOperator}
}

// Claims returns the accounts claims data
func (a *AccountClaims) Claims() *ClaimsData {
	return &a.ClaimsData
}
func (a *AccountClaims) GetTags() TagList {
	return a.Account.Tags
}

// SubjectPublicKey returns the full encoded NKey public key for the account's
// subject when available (PublicKey for PQ keys, or Subject for classical Ed25519).
func (a *AccountClaims) SubjectPublicKey() string {
	if a.PublicKey != "" {
		return a.PublicKey
	}
	if nkeys.IsValidPublicKey(a.Subject) {
		return a.Subject
	}
	return ""
}

// ResolveKey resolves a canonical account issuer ID to its full encoded NKey
// public key from the account subject or SigningKeys. It implements KeyResolver.
// ResolveKey provides key lookup for signature verification only; callers must
// still enforce DidSign, UserScope.ValidateScopedSigner, revocations, and Validate.
func (a *AccountClaims) ResolveKey(issuerID string) (string, bool) {
	if a == nil || issuerID == "" {
		return "", false
	}
	if issuerID == a.Subject {
		if pub := a.SubjectPublicKey(); pub != "" {
			return pub, true
		}
		return "", false
	}
	if _, ok := a.SigningKeys[issuerID]; ok {
		return issuerID, true
	}
	for sk := range a.SigningKeys {
		if nkeys.MatchPublicKeyToID(sk, issuerID) == nil {
			return sk, true
		}
	}
	return "", false
}

// CanonicalAccountID returns the oldest predecessor account ID when the
// account has rolled over, or a.Subject otherwise. Servers use this as the
// stable namespace for storage and cross-account wiring across rollovers.
func (a *AccountClaims) CanonicalAccountID() string {
	if a == nil {
		return ""
	}
	if len(a.Predecessors) > 0 {
		return a.Predecessors[0].Account
	}
	return a.Subject
}

func (a *AccountClaims) isPredecessor(id string) bool {
	if a == nil || id == "" {
		return false
	}
	for _, p := range a.Predecessors {
		if p.Account == id {
			return true
		}
	}
	return false
}

// HasAccountID reports whether id matches the account's current Subject or any
// predecessor account ID in Predecessors.
func (a *AccountClaims) HasAccountID(id string) bool {
	if a == nil || id == "" {
		return false
	}
	return id == a.Subject || a.isPredecessor(id)
}

// VerifySuccessionChain cryptographically verifies every link in Predecessors
// without applying wall-clock expiration checks (checking nbf/exp against
// LinkedAt so short-lived enrollment consent supports long-lived links).
// For operator-signed (non-self-signed) accounts, every link must have a
// positive LinkedAt timestamp.
func (a *AccountClaims) VerifySuccessionChain() ([]*SuccessionClaims, error) {
	requireAllLinkedAt := a != nil && a.Issuer != "" && !a.IsSelfSigned()
	return a.verifySuccessionChain(requireAllLinkedAt)
}

func (a *AccountClaims) verifySuccessionChain(requireAllLinkedAt bool) ([]*SuccessionClaims, error) {
	if a == nil || len(a.Predecessors) == 0 {
		return nil, nil
	}
	if len(a.Predecessors) > MaxPredecessorChain {
		return nil, fmt.Errorf("predecessor chain length %d exceeds maximum of %d", len(a.Predecessors), MaxPredecessorChain)
	}
	if !nkeys.IsValidAccountID(a.Subject) || !nkeys.Algorithm(a.Subject).IsPostQuantum() {
		return nil, errors.New("account with predecessors must have a post-quantum subject ID")
	}

	seen := make(map[string]struct{}, len(a.Predecessors)+1)
	seen[a.Subject] = struct{}{}
	out := make([]*SuccessionClaims, 0, len(a.Predecessors))
	var prevLinkedAt int64

	for i, p := range a.Predecessors {
		if !nkeys.IsValidAccountID(p.Account) {
			return nil, fmt.Errorf("predecessor[%d].account %q is not a valid account ID", i, p.Account)
		}
		if _, dup := seen[p.Account]; dup {
			return nil, fmt.Errorf("duplicate or circular predecessor account %q", p.Account)
		}
		seen[p.Account] = struct{}{}

		if p.Token == "" {
			return nil, fmt.Errorf("predecessor[%d].token is required", i)
		}
		sc, err := DecodeSuccessionClaims(p.Token)
		if err != nil {
			return nil, fmt.Errorf("predecessor[%d].token invalid: %w", i, err)
		}
		var vr ValidationResults
		sc.validateWithTimeChecks(&vr, false)
		if vr.IsBlocking(false) {
			return nil, fmt.Errorf("predecessor[%d].token validation failed: %s", i, vr.Errors()[0])
		}
		if sc.Issuer != p.Account {
			return nil, fmt.Errorf("predecessor[%d].token issuer %q does not match account %q", i, sc.Issuer, p.Account)
		}
		target := a.Subject
		if i+1 < len(a.Predecessors) {
			target = a.Predecessors[i+1].Account
		}
		if sc.Subject != target {
			return nil, fmt.Errorf("predecessor[%d].token subject %q does not match next account %q", i, sc.Subject, target)
		}
		if p.LinkedAt < 0 {
			return nil, fmt.Errorf("predecessor[%d].linked_at cannot be negative", i)
		}
		if p.AuthExpires < 0 {
			return nil, fmt.Errorf("predecessor[%d].auth_expires cannot be negative", i)
		}
		if p.AuthExpires > 0 && p.LinkedAt > 0 && p.AuthExpires <= p.LinkedAt {
			return nil, fmt.Errorf("predecessor[%d].auth_expires %d must be after linked_at %d", i, p.AuthExpires, p.LinkedAt)
		}
		needLinkedAt := requireAllLinkedAt || i < len(a.Predecessors)-1
		if needLinkedAt && p.LinkedAt == 0 {
			return nil, fmt.Errorf("predecessor[%d].linked_at is required", i)
		}
		if p.LinkedAt > 0 {
			if sc.NotBefore > 0 && p.LinkedAt < sc.NotBefore {
				return nil, fmt.Errorf("predecessor[%d].linked_at %d is before token nbf %d", i, p.LinkedAt, sc.NotBefore)
			}
			// RFC 7519 §4.1.4: exp is exclusive (current/linked time must be strictly < exp).
			if sc.Expires > 0 && p.LinkedAt >= sc.Expires {
				return nil, fmt.Errorf("predecessor[%d].linked_at %d is at or after token exp %d", i, p.LinkedAt, sc.Expires)
			}
			if prevLinkedAt > 0 && p.LinkedAt < prevLinkedAt {
				return nil, fmt.Errorf("predecessor[%d].linked_at %d precedes previous link %d", i, p.LinkedAt, prevLinkedAt)
			}
			prevLinkedAt = p.LinkedAt
		}
		out = append(out, sc)
	}
	return out, nil
}

// VerifySuccessionRequest decodes and cryptographically verifies a self-signed
// rollover enrollment CSR JWT from the successor account N, then verifies its
// succession consent(s) against expectedAudience and now. Prefer this entry
// point (or VerifySuccessionRequestFrom for multi-hop rollovers) over calling
// VerifySuccession on an unverified AccountClaims struct.
func VerifySuccessionRequest(token string, expectedAudience string, now time.Time, opts ...VerifyOption) (*AccountClaims, []*SuccessionClaims, error) {
	claims, err := DecodeWithOptions(token, opts...)
	if err != nil {
		return nil, nil, err
	}
	ac, ok := claims.(*AccountClaims)
	if !ok {
		return nil, nil, errors.New("not account claim")
	}
	scs, err := ac.VerifySuccession(expectedAudience, now)
	if err != nil {
		return nil, nil, err
	}
	return ac, scs, nil
}

// VerifySuccessionRequestFrom decodes and verifies a self-signed rollover CSR
// JWT against the Operator's previously authenticated AccountClaims for the
// direct predecessor account.
func VerifySuccessionRequestFrom(token string, prior *AccountClaims, expectedAudience string, now time.Time, opts ...VerifyOption) (*AccountClaims, []*SuccessionClaims, error) {
	claims, err := DecodeWithOptions(token, opts...)
	if err != nil {
		return nil, nil, err
	}
	ac, ok := claims.(*AccountClaims)
	if !ok {
		return nil, nil, errors.New("not account claim")
	}
	scs, err := ac.VerifySuccessionFrom(prior, expectedAudience, now)
	if err != nil {
		return nil, nil, err
	}
	return ac, scs, nil
}

// VerifySuccession validates a rollover enrollment request on an already
// signature-verified self-signed AccountClaims (see VerifySuccessionRequest).
// Every consent token in Predecessors must match expectedAudience and be
// currently valid at now; for multi-hop re-rollovers carrying historical
// expired consents, use VerifySuccessionFrom with the Operator's stored
// AccountClaims for the direct predecessor.
func (a *AccountClaims) VerifySuccession(expectedAudience string, now time.Time) ([]*SuccessionClaims, error) {
	if a == nil || len(a.Predecessors) == 0 {
		return nil, errors.New("account claim has no predecessors")
	}
	if !a.IsSelfSigned() {
		return nil, errors.New("rollover enrollment request must be self-signed by the successor account")
	}
	if !nkeys.IsValidOperatorID(expectedAudience) {
		return nil, fmt.Errorf("expected audience %q is not a valid operator ID", expectedAudience)
	}
	scs, err := a.verifySuccessionChain(false)
	if err != nil {
		return nil, err
	}
	nowUnix := now.UTC().Unix()
	for i, sc := range scs {
		if sc.Audience != expectedAudience {
			return nil, fmt.Errorf("predecessor[%d] audience %q does not match expected operator %q", i, sc.Audience, expectedAudience)
		}
		if sc.NotBefore > 0 && nowUnix < sc.NotBefore {
			return nil, fmt.Errorf("predecessor[%d] succession token is not yet valid", i)
		}
		if sc.Expires <= 0 || nowUnix >= sc.Expires {
			return nil, fmt.Errorf("predecessor[%d] succession token is expired", i)
		}
	}
	return scs, nil
}

// VerifySuccessionFrom validates a rollover enrollment request against prior,
// the Operator's previously authenticated AccountClaims for the direct
// predecessor account. It verifies that:
//   - a is self-signed by the successor N (caller must have verified the outer JWT),
//   - prior.Subject equals the newest predecessor account ID,
//   - all earlier entries in a.Predecessors exactly match prior.Predecessors
//     (preserving operator-attested tokens and LinkedAt timestamps), and
//   - the newest consent token matches expectedAudience and is valid at now.
func (a *AccountClaims) VerifySuccessionFrom(prior *AccountClaims, expectedAudience string, now time.Time) ([]*SuccessionClaims, error) {
	if prior == nil {
		return nil, errors.New("prior account claims required")
	}
	if a == nil || len(a.Predecessors) == 0 {
		return nil, errors.New("account claim has no predecessors")
	}
	if !a.IsSelfSigned() {
		return nil, errors.New("rollover enrollment request must be self-signed by the successor account")
	}
	if !nkeys.IsValidOperatorID(expectedAudience) {
		return nil, fmt.Errorf("expected audience %q is not a valid operator ID", expectedAudience)
	}
	expectedLen := len(prior.Predecessors) + 1
	if len(a.Predecessors) != expectedLen {
		return nil, fmt.Errorf("predecessor chain length %d does not match prior chain length + 1 (%d)", len(a.Predecessors), expectedLen)
	}
	for i, prev := range prior.Predecessors {
		if a.Predecessors[i] != prev {
			return nil, fmt.Errorf("predecessor[%d] does not match operator-attested prior history", i)
		}
	}
	if a.Predecessors[len(a.Predecessors)-1].Account != prior.Subject {
		return nil, fmt.Errorf("newest predecessor %q does not match prior account subject %q", a.Predecessors[len(a.Predecessors)-1].Account, prior.Subject)
	}
	scs, err := a.verifySuccessionChain(false)
	if err != nil {
		return nil, err
	}
	latest := scs[len(scs)-1]
	if latest.Audience != expectedAudience {
		return nil, fmt.Errorf("succession token audience %q does not match expected operator %q", latest.Audience, expectedAudience)
	}
	nowUnix := now.UTC().Unix()
	if latest.NotBefore > 0 && nowUnix < latest.NotBefore {
		return nil, errors.New("succession token is not yet valid")
	}
	if latest.Expires <= 0 || nowUnix >= latest.Expires {
		return nil, errors.New("succession token is expired")
	}
	return scs, nil
}

// VerifySuccessionAtCutoff verifies the predecessor chain (requiring positive
// LinkedAt on every link) and checks that any classical Ed25519 predecessor
// link was stamped with LinkedAt <= cutoff. Callers must first verify the
// outer Account JWT was signed by a trusted PQ Operator.
func (a *AccountClaims) VerifySuccessionAtCutoff(cutoff time.Time) error {
	if _, err := a.verifySuccessionChain(true); err != nil {
		return err
	}
	cutoffUnix := cutoff.UTC().Unix()
	for i, p := range a.Predecessors {
		if nkeys.Algorithm(p.Account) == nkeys.AlgEd25519 {
			if p.LinkedAt <= 0 {
				return fmt.Errorf("predecessor[%d] Ed25519 link missing linked_at timestamp", i)
			}
			if p.LinkedAt > cutoffUnix {
				return fmt.Errorf("predecessor[%d] Ed25519 link timestamp %d exceeds cutoff %d", i, p.LinkedAt, cutoffUnix)
			}
		}
	}
	return nil
}

// DidSign checks the claims against the account's public key, signing keys,
// and active predecessor signing keys during account rollover.
func (a *AccountClaims) DidSign(c Claims) bool {
	if c == nil {
		return false
	}
	issuer := c.Claims().Issuer
	var (
		issuerAcc  string
		hasIssAcct bool
	)
	switch cl := c.(type) {
	case *UserClaims:
		issuerAcc = cl.IssuerAccount
		hasIssAcct = true
	case *ActivationClaims:
		issuerAcc = cl.IssuerAccount
		hasIssAcct = true
	case *AuthorizationResponseClaims:
		issuerAcc = cl.IssuerAccount
		hasIssAcct = true
	}
	if issuer == a.Subject {
		if hasIssAcct && issuerAcc != "" {
			return a.HasAccountID(issuerAcc)
		}
		return true
	}
	if !hasIssAcct {
		return false
	}
	// Pre-rollover tokens signed directly by a predecessor principal have
	// IssuerAccount == "" and Issuer == pred.Account. They remain valid iff
	// pred.Account is still present in a.SigningKeys.
	if issuerAcc == "" {
		return a.isPredecessor(issuer) && a.SigningKeys.Contains(issuer)
	}
	if a.HasAccountID(issuerAcc) {
		return a.SigningKeys.Contains(issuer)
	}
	return false
}

// Revoke enters a revocation by public key using time.Now().
func (a *AccountClaims) Revoke(pubKey string) {
	a.RevokeAt(pubKey, time.Now())
}

// RevokeAt enters a revocation by public key and timestamp into this account
// This will revoke all jwt issued for pubKey, prior to timestamp
// If there is already a revocation for this public key that is newer, it is kept.
// The value is expected to be a public key or "*" (means all public keys)
func (a *AccountClaims) RevokeAt(pubKey string, timestamp time.Time) {
	if a.Revocations == nil {
		a.Revocations = RevocationList{}
	}
	a.Revocations.Revoke(pubKey, timestamp)
}

// ClearRevocation removes any revocation for the public key
func (a *AccountClaims) ClearRevocation(pubKey string) {
	a.Revocations.ClearRevocation(pubKey)
}

// isRevoked checks if the public key is in the revoked list with a timestamp later than the one passed in.
// Generally this method is called with the subject and issue time of the jwt to be tested.
// DO NOT pass time.Now(), it will not produce a stable/expected response.
func (a *AccountClaims) isRevoked(pubKey string, claimIssuedAt time.Time) bool {
	return a.Revocations.IsRevoked(pubKey, claimIssuedAt)
}

// IsClaimRevoked checks if the account revoked the claim passed in.
// Invalid claims (nil, no Subject or IssuedAt) will return true.
func (a *AccountClaims) IsClaimRevoked(claim *UserClaims) bool {
	if claim == nil || claim.IssuedAt == 0 || claim.Subject == "" {
		return true
	}
	return a.isRevoked(claim.Subject, time.Unix(claim.IssuedAt, 0))
}
