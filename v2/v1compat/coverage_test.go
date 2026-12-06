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
	"testing"

	"github.com/nats-io/nkeys"
)

type testPrefixClaims struct {
	ClaimsData
	prefixes []nkeys.PrefixByte
}

func (tc *testPrefixClaims) Claims() *ClaimsData { return &tc.ClaimsData }
func (tc *testPrefixClaims) Encode(kp nkeys.KeyPair) (string, error) {
	return tc.ClaimsData.Encode(kp, tc)
}
func (tc *testPrefixClaims) ExpectedPrefixes() []nkeys.PrefixByte { return tc.prefixes }
func (tc *testPrefixClaims) Payload() interface{}                 { return nil }
func (tc *testPrefixClaims) String() string                       { return tc.ClaimsData.String(tc) }
func (tc *testPrefixClaims) Validate(vr *ValidationResults)       { tc.ClaimsData.Validate(vr) }

func TestV1CompatCoverage(t *testing.T) {
	accKP := createAccountNKey(t)
	accPub := publicKey(accKP, t)
	usrKP := createUserNKey(t)
	usrPub := publicKey(usrKP, t)
	usrSeed, _ := usrKP.Seed()
	srvKP := createServerNKey(t)
	srvPub := publicKey(srvKP, t)
	opKP := createOperatorNKey(t)
	opPub := publicKey(opKP, t)

	// claims.go: serialize error, empty subject, wrong prefix, String marshal error, Verify bad issuer
	if _, err := serialize(make(chan int)); err == nil {
		t.Fatal("expected serialize error")
	}
	emptyUC := &UserClaims{}
	if _, err := emptyUC.ClaimsData.Encode(accKP, emptyUC); err == nil {
		t.Fatal("expected empty subject error")
	}
	uc := NewUserClaims(usrPub)
	if _, err := uc.ClaimsData.Encode(usrKP, uc); err == nil {
		t.Fatal("expected prefix mismatch error")
	}
	if s := uc.ClaimsData.String(make(chan int)); s != "" {
		t.Fatalf("expected empty string on marshal error, got %q", s)
	}
	if (&ClaimsData{Issuer: "bad-key"}).Verify("payload", make([]byte, 64)) {
		t.Fatal("expected Verify to fail for invalid issuer")
	}

	// PrefixByteServer and PrefixByteUser branches in doEncode and Decode
	for _, tc := range []struct {
		kp     nkeys.KeyPair
		prefix nkeys.PrefixByte
	}{
		{srvKP, nkeys.PrefixByteServer},
		{usrKP, nkeys.PrefixByteUser},
	} {
		pub := publicKey(tc.kp, t)
		c := &testPrefixClaims{
			ClaimsData: ClaimsData{Subject: pub},
			prefixes:   []nkeys.PrefixByte{tc.prefix},
		}
		tok, err := c.Encode(tc.kp)
		if err != nil {
			t.Fatalf("expected encode success for prefix %v: %v", tc.prefix, err)
		}
		decoded := &testPrefixClaims{prefixes: []nkeys.PrefixByte{tc.prefix}}
		if err := Decode(tok, decoded); err != nil {
			t.Fatalf("expected decode success for prefix %v: %v", tc.prefix, err)
		}
	}

	// Decode bad base64url payload
	hdr, _ := serialize(&Header{TokenTypeJwt, AlgorithmNkey})
	if err := Decode(hdr+".!!!bad!!!."+encodeToString(make([]byte, 64)), &UserClaims{}); err == nil {
		t.Fatal("expected decode error for bad payload")
	}

	// creds_utils.go error paths
	if _, err := DecorateJWT("bad.jwt"); err == nil {
		t.Fatal("expected DecorateJWT error")
	}
	if _, err := DecorateSeed([]byte("SNINVALID")); err == nil {
		t.Fatal("expected DecorateSeed error")
	}
	if _, err := FormatUserConfig("bad.jwt", usrSeed); err == nil {
		t.Fatal("expected FormatUserConfig bad jwt error")
	}
	accTok, err := NewAccountClaims(accPub).Encode(opKP)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := FormatUserConfig(accTok, usrSeed); err == nil {
		t.Fatal("expected FormatUserConfig non-user error")
	}
	uTok, err := uc.Encode(accKP)
	if err != nil {
		t.Fatal(err)
	}
	accSeed, _ := accKP.Seed()
	if _, err := FormatUserConfig(uTok, accSeed); err == nil {
		t.Fatal("expected FormatUserConfig non-user seed error")
	}
	twoBlockBad := "-----BEGIN A-----\n" + uTok + "\n-----END A-----\n" +
		"-----BEGIN B-----\nNOTASEED\n-----END B-----\n"
	if _, err := ParseDecoratedNKey([]byte(twoBlockBad)); err == nil {
		t.Fatal("expected ParseDecoratedNKey non-seed error")
	}
	if _, err := ParseDecoratedNKey([]byte("SUINVALIDCHECKSUM")); err == nil {
		t.Fatal("expected ParseDecoratedNKey invalid seed error")
	}
	if _, err := ParseDecoratedUserNKey([]byte("no seed")); err == nil {
		t.Fatal("expected ParseDecoratedUserNKey error")
	}

	// exports.go: nil Export.Validate, Export.Revoke, Exports nil element, HasExportContainingSubject
	var nilExp *Export
	vr := CreateValidationResults()
	nilExp.Validate(vr)
	if !vr.IsBlocking(false) {
		t.Fatal("expected nil export validation error")
	}
	exp := &Export{Name: "s", Subject: "foo.>", Type: Stream}
	exp.Revoke(accPub)
	exps := Exports{nil, exp}
	vr = CreateValidationResults()
	_ = exps.Validate(vr)
	if !vr.IsBlocking(false) {
		t.Fatal("expected nil element export error")
	}
	expsValid := Exports{exp}
	if !expsValid.HasExportContainingSubject("foo.bar") || expsValid.HasExportContainingSubject("bar.baz") {
		t.Fatal("unexpected HasExportContainingSubject result")
	}

	// validation.go: Warnings()
	vr = CreateValidationResults()
	vr.AddWarning("warn1")
	vr.AddError("err1")
	warns := vr.Warnings()
	if len(warns) != 1 || warns[0] != "warn1" {
		t.Fatalf("unexpected warnings: %v", warns)
	}

	// server_claims.go: Validate
	sc := NewServerClaims(srvPub)
	vr = CreateValidationResults()
	sc.Validate(vr)
	if !vr.IsBlocking(false) {
		t.Fatal("expected empty cluster validation error")
	}
	sc.Cluster = opPub
	vr = CreateValidationResults()
	sc.Validate(vr)
	if vr.IsBlocking(false) {
		t.Fatalf("expected valid server claims, got %v", vr.Errors())
	}

	// user_claims.go: IsBearerToken
	uc.BearerToken = true
	if !uc.IsBearerToken() {
		t.Fatal("expected IsBearerToken true")
	}

	// types.go: ExportType MarshalJSON/UnmarshalJSON errors
	et := Unknown
	if _, err := et.MarshalJSON(); err == nil {
		t.Fatal("expected Unknown ExportType MarshalJSON error")
	}
	if err := et.UnmarshalJSON([]byte(`123`)); err == nil {
		t.Fatal("expected ExportType UnmarshalJSON error for non-string")
	}
	if err := et.UnmarshalJSON([]byte(`"bogus"`)); err == nil {
		t.Fatal("expected ExportType UnmarshalJSON error for unknown")
	}
}
