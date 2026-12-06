# JWT

A [JWT](https://jwt.io/) implementation that uses [nkeys](https://github.com/nats-io/nkeys) to digitally sign JWT tokens.
NKeys supports post-quantum [ML-DSA (FIPS 204)](https://csrc.nist.gov/pubs/fips/204/final) using [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html) JOSE algorithm identifiers (`"ML-DSA-44"`, `"ML-DSA-65"`, `"ML-DSA-87"`) alongside classical [Ed25519](https://ed25519.cr.yp.to/) (`"ed25519-nkey"`, and legacy v1 `"ed25519"` for decode).

[![License Apache 2](https://img.shields.io/badge/License-Apache2-blue.svg)](https://www.apache.org/licenses/LICENSE-2.0)
[![ReportCard](https://goreportcard.com/badge/github.com/nats-io/jwt)](https://goreportcard.com/report/nats-io/jwt)
[![Build Status](https://github.com/nats-io/jwt/actions/workflows/go-test.yaml/badge.svg?branch=main)](https://github.com/nats-io/jwt/actions)
[![GoDoc](https://godoc.org/github.com/nats-io/jwt?status.png)](https://godoc.org/github.com/nats-io/jwt/v2)
[![Coverage Status](https://coveralls.io/repos/github/nats-io/jwt/badge.svg?branch=main)](https://coveralls.io/github/nats-io/jwt?branch=main)

## Post-Quantum JWTs (RFC 9964 ML-DSA)

### Supported Algorithms & Policy Controls

- **Emitted JOSE** **`alg`** **values (`SigningAlgorithms()`)**: `"ML-DSA-44"`, `"ML-DSA-65"`, `"ML-DSA-87"` (exact-case pure ML-DSA with empty context per RFC 9964) and `"ed25519-nkey"`.
- **Accepted decode** **`alg`** **values (`AllowedAlgorithms()`)**: all signing algorithms plus legacy v1 `"ed25519"` (decode-only). Any algorithm not in `AllowedAlgorithms()` is rejected at parse time; callers can validate configured algorithm names with `IsAllowedAlgorithm(alg)` and restrict verification per call with `WithAllowedAlgorithms(algs...)`.
- **Top-down monotonic rule**: classical Ed25519 principals cannot list post-quantum signing keys, and classical Ed25519 signers cannot issue post-quantum `Operator`, `Account`, or `User` subjects or accounts carrying `predecessors`.

### Identities & Wire Schema

- Identity fields (`sub`, `iss`, `issuer_account`, `system_account`, `revocations`, `imports[].account`, `auth_users`, `allowed_accounts`) store compact canonical NKey IDs (`kp.ID()`, 60–111 chars for ML-DSA; 56 chars for Ed25519).
- `Operator`, `Account`, and `User` claims with a post-quantum subject carry their full encoded public key in `nats.public_key` (`SubjectPublicKey()` returns the usable full public key for both classical and PQ claims; omitted for classical Ed25519).
- `Operator.SigningKeys`, `Account.SigningKeys`, and `UserScope.Key` hold full encoded public keys (`kp.PublicKey()`), while `SigningKeys.Contains`, `GetScope`, `Remove`, `DidSign`, and `ResolveKey` match either full public keys or canonical IDs.
- `AuthorizationRequestClaims` carries `nats.server_id.public_key` bound to `server_id.id == iss` for post-quantum server signers.

### Parent-Resolved Verification & Authorization

- `Decode` and typed `Decode*Claims` always fail closed: classical Ed25519 tokens and eligible self-verifying PQ tokens (`OperatorClaims`/`AccountClaims` with `iss == sub`, `AuthorizationRequestClaims`, and `SuccessionClaims`) verify directly; non-self-verifying PQ child tokens return `ErrIssuerKeyRequired`.
- Verify child tokens against their parent using:
  - `DecodeWithKey(token, issuerPublicKey, opts...)` / `DecodeWithResolver(token, parent.ResolveKey, opts...)` (returns an error wrapping `ErrUnknownIssuer` and `ErrIssuerKeyRequired` when the resolver does not know the issuer)
  - `ParseUnverified(token)` → `*UnverifiedToken` (`Type()`, `Algorithm()`, `Issuer()`, `IssuerAccount()`, `Subject()`, `UnverifiedClaims()`, `Verify(parent.ResolveKey, opts...)`, `VerifyWithKey(pub, opts...)`) for parse-once lookup-then-verify flows.
- Full verification + authorization flow for a child token:
  1. Resolve and verify the signature with `DecodeWithResolver` (or `ParseUnverified` + `Verify`).
  2. Confirm trust/ownership with `parent.DidSign(claims)` (and for scoped users, `ValidateScopedSigner` / scope resolution).
  3. Run `claims.Validate(vr)` and check `vr.IsBlocking(false)` (and for account imports carrying PQ activations, call `ac.Imports.ValidateWithResolver(ac, resolver, vr, opts...)` or `imp.ValidateWithResolver(ac, resolver, vr, opts...)` since offline `Import.Validate` emits a non-blocking warning when it cannot resolve the exporter's PQ signing key).
- For `.creds` generation, `FormatUserConfig(userJWT, seed)` verifies classical/self-verifying JWTs and structurally checks PQ user JWTs; use `FormatUserConfigWithKey(userJWT, seed, issuerPub, opts...)` to cryptographically verify a PQ user JWT before formatting.

### Account Rollover Succession

- `SuccessionClaims` (`nats.type = "succession"`) is a principal-only consent JWT (`iss = oldPrincipal`, `sub = successorID`, `aud = operatorID`, required bounded `exp`, no `issuer_account`).
- `Account.Predecessors` holds an ordered chain of `AccountPredecessor{Account, Token, LinkedAt}` entries (max 8) attested by a post-quantum Operator signature.
- Operators verify enrollment requests with `VerifySuccessionRequest(csrJWT, operatorID, now, opts...)` (for an initial rollover) or `VerifySuccessionRequestFrom(csrJWT, prior, operatorID, now, opts...)` (for multi-hop rollovers, anchoring prior hops to the Operator's stored `prior` Account JWT). On an already-verified self-signed `AccountClaims`, `VerifySuccession(operatorID, now)` and `VerifySuccessionFrom(prior, operatorID, now)` perform the same consent checks.
- Account JWT decode automatically runs `VerifySuccessionChain()` (validating predecessor signatures, linkage, and `nbf <= linked_at < exp` on every hop); cutoff enforcement uses `VerifySuccessionAtCutoff(cutoff)`.
- `AccountClaims.CanonicalAccountID()` and `HasAccountID(id)` preserve stable storage and import/export names across rollovers, while `DidSign` honors predecessor-signed credentials only while the predecessor key remains in `SigningKeys`.

### Migration Notes

- **Go & `nkeys` version**: `jwt/v2` PQ support requires Go 1.27+ (`crypto/mldsa`) and `github.com/nats-io/nkeys` `v0.5.0`+ (where `nkeys.Create*()` defaults to `ML-DSA-44`; use `nkeys.CreatePairWithAlg(prefix, nkeys.AlgEd25519)` when generating keys for pre-PQ servers).
- **Server `max_control_line`**: ML-DSA user JWTs and signatures are larger than Ed25519 (typically ~6–10 KiB for `ML-DSA-44` up to ~15+ KiB for `ML-DSA-87`); ensure NATS servers increase `max_control_line` accordingly when accepting PQ `CONNECT` frames.
- **`WithAllowedAlgorithms` scope**: Policy options passed to `Decode*` / `Verify*` govern the verified token's outer JOSE `alg` (checked before invoking any `KeyResolver`). Multiple `WithAllowedAlgorithms` options intersect; pass the same options to `Import.ValidateWithResolver` when validating PQ activation tokens.

### Cross-Language Test Vectors

Verify-only RFC 9964 and NATS PQ JWT vectors (valid and negative cases) are published at [v2/testvectors/jwt\_pq\_vectors.json](v2/testvectors/jwt_pq_vectors.json).

## Example

```go
// create an operator key pair (private key).
// Note: nkeys.Create*() defaults to ML-DSA-44; for pre-PQ NATS servers,
// use nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgEd25519).
okp, err := nkeys.CreateOperator()
if err != nil {
  t.Fatal(err)
}
// extract the public key
opk, err := okp.PublicKey()
if err != nil {
  t.Fatal(err)
}

// create an operator claim using the public key for the identifier
oc := jwt.NewOperatorClaims(opk)
oc.Name = "O"
// add an operator signing key to sign accounts
oskp, err := nkeys.CreateOperator()
if err != nil {
  t.Fatal(err)
}
// get the public key for the signing key
ospk, err := oskp.PublicKey()
if err != nil {
  t.Fatal(err)
}
// add the signing key to the operator - this makes any account
// issued by the signing key to be valid for the operator
oc.SigningKeys.Add(ospk)

// self-sign the operator JWT - the operator trusts itself
operatorJWT, err := oc.Encode(okp)
if err != nil {
  t.Fatal(err)
}

// create an account keypair
akp, err := nkeys.CreateAccount()
if err != nil {
  t.Fatal(err)
}
// extract the public key for the account
apk, err := akp.PublicKey()
if err != nil {
  t.Fatal(err)
}
// create the claim for the account using the public key of the account
ac := jwt.NewAccountClaims(apk)
ac.Name = "A"
// create a signing key that we can use for issuing users
askp, err := nkeys.CreateAccount()
if err != nil {
  t.Fatal(err)
}
// extract the public key
aspk, err := askp.PublicKey()
if err != nil {
  t.Fatal(err)
}
// add the signing key (public) to the account
ac.SigningKeys.Add(aspk)

// now we could encode an issue the account using the operator
// key that we generated above, but this will illustrate that
// the account could be self-signed, and given to the operator
// who can then re-sign it
accountJWT, err := ac.Encode(akp)
if err != nil {
  t.Fatal(err)
}

// the operator would decode the provided token, if the token
// is not self-signed or signed by an operator or tampered with
// the decoding would fail
ac, err = jwt.DecodeAccountClaims(accountJWT)
if err != nil {
  t.Fatal(err)
}
// here the operator is going to use its private signing key to
// re-issue the account
accountJWT, err = ac.Encode(oskp)
if err != nil {
  t.Fatal(err)
}

// verify the operator-signed account JWT using the operator's resolver
decodedAcc, err := jwt.DecodeWithResolver(accountJWT, oc.ResolveKey)
if err != nil {
  t.Fatal(err)
}
ac = decodedAcc.(*jwt.AccountClaims)
if !oc.DidSign(ac) {
  t.Fatal("account was not signed by operator")
}

// now back to the account, the account can issue users
// need not be known to the operator - the users are trusted
// because they will be signed by the account. The server will
// look up the account get a list of keys the account has and
// verify that the user was issued by one of those keys
ukp, err := nkeys.CreateUser()
if err != nil {
  t.Fatal(err)
}
upk, err := ukp.PublicKey()
if err != nil {
  t.Fatal(err)
}
uc := jwt.NewUserClaims(upk)
// since the jwt will be issued by a signing key, the issuer account
// must be set to the canonical ID of the account
uc.IssuerAccount = ac.Subject
userJwt, err := uc.Encode(askp)
if err != nil {
  t.Fatal(err)
}
// the seed is a version of the keypair that is stored as text
useed, err := ukp.Seed()
if err != nil {
  t.Fatal(err)
}
// verify the user JWT against the account's keys before writing creds
decodedUser, err := jwt.DecodeWithResolver(userJwt, ac.ResolveKey)
if err != nil {
  t.Fatal(err)
}
if !ac.DidSign(decodedUser) {
  t.Fatal("user was not signed by account")
}
// generate a creds formatted file that can be used by a NATS client
creds, err := jwt.FormatUserConfigWithKey(userJwt, useed, aspk)
if err != nil {
  t.Fatal(err)
}

// now we are going to put it together into something that can be run
// we create a directory to store the server configuration, the creds
// file and a small go program that uses the creds file
dir, err := os.MkdirTemp(os.TempDir(), "jwt_example")
if err != nil {
  t.Fatal(err)
}
// print where we generated the file
t.Logf("generated example %s", dir)
t.Log("to run this example:")
t.Logf("> cd %s", dir)
t.Log("> go mod init example")
t.Log("> go mod tidy")
t.Logf("> nats-server -c %s/resolver.conf &", dir)
t.Log("> go run main.go")

// we are generating a memory resolver server configuration
// it lists the operator and all account jwts the server should
// know about
resolver := fmt.Sprintf(`operator: %s

resolver: MEMORY
resolver_preload: {
	%s: %s
}
`, operatorJWT, ac.Subject, accountJWT)
if err := os.WriteFile(path.Join(dir, "resolver.conf"),
  []byte(resolver), 0644); err != nil {
    t.Fatal(err)
}

// store the creds with owner-only permissions
credsPath := path.Join(dir, "u.creds")
if err := os.WriteFile(credsPath, creds, 0600); err != nil {
  t.Fatal(err)
}

// here we generate as small go program that connects using the creds file
// subscribes, and publishes a message
connect := fmt.Sprintf(`
package main

import (
  "fmt"
  "sync"

  "github.com/nats-io/nats.go"
)

func main() {
  var wg sync.WaitGroup
  wg.Add(1)
  nc, err := nats.Connect(nats.DefaultURL, nats.UserCredentials(%q))
  if err != nil {
	panic(err)
  }
  nc.Subscribe("hello.world", func(m *nats.Msg) {
    fmt.Println(m.Subject)
	wg.Done()
  })
  nc.Publish("hello.world", []byte("hello"))
  nc.Flush()
  wg.Wait()
  nc.Close()
}

`, credsPath)
if err := os.WriteFile(path.Join(dir, "main.go"), []byte(connect), 0644); err != nil {
  t.Fatal(err)
}
```
