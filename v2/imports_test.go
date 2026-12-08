/*
 * Copyright 2018-2020 The NATS Authors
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
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nkeys"
)

func TestImportValidation(t *testing.T) {
	ak := createAccountNKey(t)
	ak2 := createAccountNKey(t)
	akp := publicKey(ak, t)
	akp2 := publicKey(ak2, t)
	i := &Import{Subject: "test", Account: akp2, LocalSubject: "bar", Type: Stream}

	vr := CreateValidationResults()
	i.Validate("", vr)

	if !vr.IsEmpty() {
		t.Errorf("imports should not generate an issue")
	}

	vr = CreateValidationResults()
	i.Validate("", vr)

	if !vr.IsEmpty() {
		t.Errorf("imports should not generate an issue")
	}

	activation := NewActivationClaims(akp)
	activation.Expires = time.Now().Add(time.Hour).UTC().Unix()

	activation.ImportSubject = "test"
	activation.ImportType = Stream
	actJWT := encode(activation, ak2, t)

	i.Token = actJWT
	vr = CreateValidationResults()
	i.Validate(akp, vr)

	if !vr.IsEmpty() {
		t.Errorf("imports with token should be valid")
	}
}

func TestImportValidationExpiredToken(t *testing.T) {
	ak := createAccountNKey(t)
	ak2 := createAccountNKey(t)
	akp := publicKey(ak, t)
	akp2 := publicKey(ak2, t)
	i := &Import{Subject: "test", Account: akp2, LocalSubject: "bar", Type: Stream}
	// test success, expiration is not checked
	activation := NewActivationClaims(akp)
	activation.Expires = time.Now().Add(-time.Hour).UTC().Unix()
	activation.ImportSubject = "test"
	activation.ImportType = Stream
	i.Token = encode(activation, ak2, t)
	vr := CreateValidationResults()
	i.Validate(akp, vr)
	if !vr.IsEmpty() {
		t.Errorf("Expired token should not trigger a validation issue")
	}
	// test failure, different issuer
	ak3 := createAccountNKey(t)
	activation = NewActivationClaims(akp)
	activation.Expires = time.Now().Add(-time.Hour).UTC().Unix()
	activation.ImportSubject = "test"
	activation.ImportType = Stream
	i.Token = encode(activation, ak3, t)
	vr = CreateValidationResults()
	i.Validate(akp, vr)
	if vr.IsEmpty() {
		t.Errorf("Issuer mismatch must trigger a validation issue")
	}
}

func TestImportValidationDifferentAccount(t *testing.T) {
	ak := createAccountNKey(t)
	ak2 := createAccountNKey(t)
	akp := publicKey(ak, t)
	akp2 := publicKey(ak2, t)
	otherAccount := publicKey(createAccountNKey(t), t)
	i := &Import{Subject: "test", Account: akp2, To: "bar", Type: Stream}

	activation := NewActivationClaims(otherAccount)
	activation.Expires = time.Now().Add(-time.Hour).UTC().Unix()
	activation.ImportSubject = "test"
	activation.ImportType = Stream
	i.Token = encode(activation, ak2, t)
	vr := CreateValidationResults()
	i.Validate(akp, vr)
	if vr.IsEmpty() || !vr.IsBlocking(false) {
		t.Errorf("Expired import needs to result in a time check error")
	}
}

func TestImportValidationSigningKey(t *testing.T) {
	ak := createAccountNKey(t)
	ak2 := createAccountNKey(t)
	ak2Sk := createAccountNKey(t)
	akp := publicKey(ak, t)
	akp2 := publicKey(ak2, t)
	i := &Import{Subject: "test", Account: akp2, LocalSubject: "bar", Type: Stream}

	activation := NewActivationClaims(akp)
	activation.Expires = time.Now().Add(time.Hour).UTC().Unix()
	activation.ImportSubject = "test"
	activation.ImportType = Stream
	activation.IssuerAccount = akp2
	i.Token = encode(activation, ak2Sk, t)
	vr := CreateValidationResults()
	i.Validate(akp, vr)
	if !vr.IsEmpty() {
		t.Errorf("Expired import needs to not result in an error")
	}
}

func TestInvalidImportType(t *testing.T) {
	ak := createAccountNKey(t)
	akp := publicKey(ak, t)
	i := &Import{Subject: "foo", Account: akp, To: "bar", Type: Unknown}

	vr := CreateValidationResults()
	i.Validate("", vr)

	if vr.IsEmpty() {
		t.Errorf("imports without token or url should warn the caller")
	}

	if !vr.IsBlocking(true) {
		t.Errorf("invalid type is blocking")
	}
}

func TestInvalidImportToken(t *testing.T) {
	ak := createAccountNKey(t)
	akp := publicKey(ak, t)
	i := &Import{Subject: "foo", Account: akp, Token: "bad token", To: "bar", Type: Stream}

	vr := CreateValidationResults()
	i.Validate("", vr)

	if vr.IsEmpty() {
		t.Errorf("imports with a bad token or url should cause an error")
	}

	if !vr.IsBlocking(false) {
		t.Errorf("invalid type should be blocking")
	}
}

func TestInvalidImportURL(t *testing.T) {
	ak := createAccountNKey(t)
	akp := publicKey(ak, t)
	i := &Import{Subject: "foo", Account: akp, Token: "foo://bad-token-url", To: "bar", Type: Stream}

	vr := CreateValidationResults()
	i.Validate("", vr)

	if vr.IsEmpty() {
		t.Errorf("imports with a bad token or url should warn the caller")
	}

	if !vr.IsBlocking(true) {
		t.Errorf("invalid type should be blocking")
	}
}

func TestInvalidImportTokenValuesValidation(t *testing.T) {
	ak := createAccountNKey(t)
	ak2 := createAccountNKey(t)
	akp := publicKey(ak, t)
	akp2 := publicKey(ak2, t)
	i := &Import{Subject: "test", Account: akp2, LocalSubject: "bar", Type: Service}

	vr := CreateValidationResults()
	i.Validate("", vr)

	if !vr.IsEmpty() {
		t.Errorf("imports should not generate an issue")
	}

	i.Type = Service
	vr = CreateValidationResults()
	i.Validate("", vr)

	if !vr.IsEmpty() {
		t.Errorf("imports should not generate an issue")
	}

	activation := NewActivationClaims(akp)
	activation.Expires = time.Now().Add(time.Hour).UTC().Unix()

	activation.ImportSubject = "test"
	activation.ImportType = Service
	actJWT := encode(activation, ak2, t)

	i.Token = actJWT
	vr = CreateValidationResults()
	i.Validate(akp, vr)

	if !vr.IsEmpty() {
		t.Errorf("imports with token should be valid")
	}

	actJWT = encode(activation, ak, t) // wrong issuer
	i.Token = actJWT
	vr = CreateValidationResults()
	i.Validate(akp, vr)

	if vr.IsEmpty() {
		t.Errorf("imports with wrong issuer")
	}

	activation.Subject = akp2           // wrong subject
	actJWT = encode(activation, ak2, t) // right issuer
	i.Token = actJWT
	vr = CreateValidationResults()
	i.Validate(akp, vr)

	if vr.IsEmpty() {
		t.Errorf("imports with wrong issuer")
	}
}
func TestMissingAccountInImport(t *testing.T) {
	i := &Import{Subject: "foo", LocalSubject: "bar", Type: Stream}

	vr := CreateValidationResults()
	i.Validate("", vr)

	if len(vr.Issues) != 1 {
		t.Errorf("expected only one issue")
	}

	if !vr.IsBlocking(true) {
		t.Errorf("Missing Account is blocking")
	}
}

func TestServiceImportWithWildcard(t *testing.T) {
	i := &Import{Subject: "foo.>", Account: publicKey(createAccountNKey(t), t), LocalSubject: "bar.>", Type: Service}

	vr := CreateValidationResults()
	i.Validate("", vr)

	if !vr.IsEmpty() {
		t.Errorf("expected no issue")
	}

	i.Subject = ">"
	vr = CreateValidationResults()
	i.Validate("", vr)

	if !vr.IsEmpty() {
		t.Errorf("expected no issue")
	}
}

func TestStreamImportWithWildcardPrefix(t *testing.T) {
	i := &Import{Subject: "foo.>", Account: publicKey(createAccountNKey(t), t), LocalSubject: "bar.>", Type: Stream}

	vr := CreateValidationResults()
	i.Validate("", vr)

	if !vr.IsEmpty() {
		t.Errorf("expected no issue")
	}

	i.Subject = ">"
	vr = CreateValidationResults()
	i.Validate("", vr)

	if !vr.IsEmpty() {
		t.Errorf("expected no issue")
	}
}

func TestStreamImportInformationSharing(t *testing.T) {
	ak := createAccountNKey(t)
	akp := publicKey(ak, t)
	// broken import share won't work with streams
	i := &Import{Subject: "foo", Account: akp, Type: Stream, Share: true}
	vr := CreateValidationResults()
	i.Validate("", vr)

	if len(vr.Issues) != 1 {
		t.Errorf("should have registered 1 issues with this import, got %d", len(vr.Issues))
	}
	if !vr.IsBlocking(true) {
		t.Fatalf("issue is expected to be blocking")
	}
	// import share will work with service
	i.Type = Service
	vr = CreateValidationResults()
	i.Validate("", vr)

	if len(vr.Issues) != 0 {
		t.Errorf("should have registered 0 issues with this import, got %d", len(vr.Issues))
	}
}

func TestImportsValidation(t *testing.T) {
	ak := createAccountNKey(t)
	akp := publicKey(ak, t)
	i := &Import{Subject: "foo", Account: akp, LocalSubject: "bar", Type: Stream}
	i2 := &Import{Subject: "foo.*", Account: akp, LocalSubject: "bar.*", Type: Service}

	imports := &Imports{}
	imports.Add(i, i2)

	vr := CreateValidationResults()
	imports.Validate("", vr)

	if !vr.IsEmpty() {
		t.Errorf("no issues expected")
	}
}

func TestImportsLocalSubjectExclusiveTo(t *testing.T) {
	ak := createAccountNKey(t)
	akp := publicKey(ak, t)
	i := &Import{Subject: "foo", Account: akp, LocalSubject: "bar", Type: Stream}
	i2 := &Import{Subject: "foo", Account: akp, LocalSubject: "bar", Type: Service}

	imports := &Imports{}
	imports.Add(i, i2)

	vr := CreateValidationResults()
	imports.Validate("", vr)

	if !vr.IsEmpty() {
		t.Errorf("no issues expected")
	}

	i.To = "bar"
	i2.To = "bar"
	imports = &Imports{}
	imports.Add(i, i2)

	vr = CreateValidationResults()
	imports.Validate("", vr)

	if vr.IsEmpty() {
		t.Errorf("issues expected")
	}
	if !vr.IsBlocking(false) {
		t.Errorf("issues expected to be blocking")
	}
}

func TestImportsLocalSubjectVariants(t *testing.T) {
	ak := createAccountNKey(t)
	akp := publicKey(ak, t)
	imports := &Imports{}
	imports.Add(
		&Import{Subject: "foo.*.bar.*.>", Account: akp, LocalSubject: "my.$2.$1.>", Type: Stream},
		&Import{Subject: "baz.*.bar.*.>", Account: akp, LocalSubject: "bar.*.*.>", Type: Service},
		&Import{Subject: "baz.*", Account: akp, LocalSubject: "my.$1", Type: Stream},
		&Import{Subject: "bar.*", Account: akp, LocalSubject: "baz.*", Type: Service},
		&Import{Subject: "biz.*.*.*", Account: akp, LocalSubject: "buz.*.*.*", Type: Service})
	vr := CreateValidationResults()
	imports.Validate("", vr)
	if !vr.IsEmpty() {
		t.Errorf("no issues expected")
	}
}

func TestImportSubjectValidation(t *testing.T) {
	ak := createAccountNKey(t)
	akp := publicKey(ak, t)
	activation := NewActivationClaims(akp)
	activation.Expires = time.Now().Add(time.Hour).UTC().Unix()
	activation.ImportSubject = "one.*"
	activation.ImportType = Stream

	ak2 := createAccountNKey(t)
	akp2 := publicKey(ak2, t)
	i := &Import{Subject: "one.two", Account: akp2, LocalSubject: "bar", Type: Stream}

	i.Token = encode(activation, ak2, t)
	vr := CreateValidationResults()
	i.Validate(akp, vr)

	if !vr.IsEmpty() {
		t.Log(vr.Issues[0].Description)
		t.Errorf("imports with valid contains subject should be valid")
	}

	activation.ImportSubject = "two"
	activation.ImportType = Stream
	i.Token = encode(activation, ak2, t)
	vr = CreateValidationResults()
	i.Validate(akp, vr)

	if vr.IsEmpty() {
		t.Errorf("imports with non-contains subject should be not valid")
	}

	activation.ImportSubject = ">"
	activation.ImportType = Stream
	i.Token = encode(activation, ak2, t)
	vr = CreateValidationResults()
	i.Validate(akp, vr)

	if !vr.IsEmpty() {
		t.Errorf("imports with valid contains subject should be valid")
	}
}

func TestImportServiceDoubleToSubjectsValidation(t *testing.T) {
	akp := createAccountNKey(t)
	akp2 := createAccountNKey(t)
	apk := publicKey(akp, t)
	apk2 := publicKey(akp2, t)

	account := NewAccountClaims(apk)

	i := &Import{Subject: "one.two", Account: apk2, To: "foo.bar", Type: Service}
	account.Imports.Add(i)

	vr := CreateValidationResults()
	account.Validate(vr)

	if vr.IsBlocking(true) {
		t.Fatalf("Expected no blocking validation errors")
	}

	i2 := &Import{Subject: "two.three", Account: apk2, To: "foo.bar", Type: Service}
	account.Imports.Add(i2)

	vr = CreateValidationResults()
	account.Validate(vr)

	if !vr.IsBlocking(true) {
		t.Fatalf("Expected multiple import 'to' subjects to produce an error")
	}
}

func TestWildcard(t *testing.T) {
	account := NewAccountClaims(publicKey(createAccountNKey(t), t))

	i := &Import{Subject: ">", Account: publicKey(createAccountNKey(t), t), To: "foo.bar", Type: Service}
	account.Imports.Add(i)

	vr := CreateValidationResults()
	account.Validate(vr)

	if vr.IsBlocking(true) {
		t.Fatalf("Expected no blocking validation errors")
	}
}

func TestImport_Sorting(t *testing.T) {
	var imports Imports
	pk := publicKey(createAccountNKey(t), t)
	imports.Add(&Import{Subject: "x", Type: Service, Account: pk})
	imports.Add(&Import{Subject: "z", Type: Service, Account: pk})
	imports.Add(&Import{Subject: "y", Type: Service, Account: pk})
	if imports[0].Subject != "x" {
		t.Fatal("added import not in expected order")
	}
	sort.Sort(imports)
	if imports[0].Subject != "x" && imports[1].Subject != "y" && imports[2].Subject != "z" {
		t.Fatal("imports not sorted")
	}
}

func TestImports_Validate(t *testing.T) {
	var imports Imports
	pk := publicKey(createAccountNKey(t), t)
	imports.Add(&Import{Subject: "x", LocalSubject: "foo", Type: Service, Account: pk})
	imports.Add(&Import{Subject: "z.*", LocalSubject: "*", Type: Service, Account: pk})
	imports.Add(&Import{Subject: "y.>", LocalSubject: ">", Type: Service, Account: pk})
	vr := ValidationResults{}
	imports.Validate("", &vr)
	if len(vr.Issues) != 3 || !vr.IsBlocking(false) {
		t.Fatal("expected 3 blocking issues")
	}
	for _, v := range vr.Issues {
		if !strings.HasPrefix(v.Description, "overlapping subject namespace") {
			t.Fatalf("Expected every error to contain: overlapping subject namespace")
		}
	}
}

func TestImports_Validate_ServiceConflicts(t *testing.T) {
	acctA := publicKey(createAccountNKey(t), t)
	acctB := publicKey(createAccountNKey(t), t)

	testCases := []struct {
		test    string
		imports []*Import
		valid   bool
	}{
		{
			test: "Same subject from same account",
			imports: []*Import{
				{Account: acctA, Subject: "order.create", Type: Service},
				{Account: acctA, Subject: "order.create", Type: Service},
			},
			valid: false,
		},
		{
			test: "Same subject from same account, to same local subject",
			imports: []*Import{
				{Account: acctA, Subject: "order.create", LocalSubject: "external.order.create", Type: Service},
				{Account: acctA, Subject: "order.create", LocalSubject: "external.order.create", Type: Service},
			},
			valid: false,
		},
		{
			test: "Same subject from same account, to same local subject (using To)",
			imports: []*Import{
				{Account: acctA, Subject: "order.create", To: "external.order.create", Type: Service},
				{Account: acctA, Subject: "order.create", To: "external.order.create", Type: Service},
			},
			valid: false,
		},
		{
			test: "Same subject from same account, to same local subject (using To and LocalSubject)",
			imports: []*Import{
				{Account: acctA, Subject: "order.create", To: "external.order.create", Type: Service},
				{Account: acctA, Subject: "order.create", LocalSubject: "external.order.create", Type: Service},
			},
			valid: false,
		},
		{
			test: "Same subject from same account, but different local subject",
			imports: []*Import{
				{Account: acctA, Subject: "order.create", LocalSubject: "service-a.order.create", Type: Service},
				{Account: acctA, Subject: "order.create", LocalSubject: "service-b.order.create", Type: Service},
			},
			valid: true,
		},
		{
			test: "Different subjects from same account, to same local subject",
			imports: []*Import{
				{Account: acctA, Subject: "service-a.ping", LocalSubject: "deps.ping", Type: Service},
				{Account: acctA, Subject: "service-b.ping", LocalSubject: "deps.ping", Type: Service},
			},
			valid: false, // nats-server does not allow this today, hence it should be rejected here as well.
		},
		{
			test: "Same subject from different accounts",
			imports: []*Import{
				{Account: acctA, Subject: "$JS.FC.>", Type: Service},
				{Account: acctB, Subject: "$JS.FC.>", Type: Service},
			},
			valid: true,
		},
		{
			test: "Same subject from different accounts, to same local subject",
			imports: []*Import{
				{Account: acctA, Subject: "order.create", LocalSubject: "external.order.create", Type: Service},
				{Account: acctB, Subject: "order.create", LocalSubject: "external.order.create", Type: Service},
			},
			valid: true,
		},
		{
			test: "Same subject from different accounts, but different local subject",
			imports: []*Import{
				{Account: acctA, Subject: "order.create", LocalSubject: "external.a.order.create", Type: Service},
				{Account: acctB, Subject: "order.create", LocalSubject: "external.b.order.create", Type: Service},
			},
			valid: true,
		},
		{
			test: "Different subjects from different accounts, to same local subject",
			imports: []*Import{
				{Account: acctA, Subject: "service-a.ping", LocalSubject: "deps.ping", Type: Service},
				{Account: acctB, Subject: "service-a.ping", LocalSubject: "deps.ping", Type: Service},
			},
			valid: true,
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.test, func(t *testing.T) {
			// Given
			var imports Imports
			imports.Add(testCase.imports...)
			vr := ValidationResults{}

			// When
			imports.Validate("", &vr)

			// Then
			valid := !vr.IsBlocking(true)
			if testCase.valid && !valid {
				t.Fatalf("expected valid, got: %+v", vr.Issues)
			} else if !testCase.valid && valid {
				t.Fatalf("expected error, got no blocking validation issues")
			}
		})
	}
}

func TestImportAllowTrace(t *testing.T) {
	ak2 := createAccountNKey(t)
	akp2 := publicKey(ak2, t)

	// AllowTrace is only applicable to StreamImport
	i := &Import{Subject: "foo", Account: akp2, Type: Service, AllowTrace: true}
	vr := CreateValidationResults()
	i.Validate("", vr)
	if vr.IsEmpty() {
		t.Fatalf("AllowTrace on service should have an validation issue")
	}
	issue := vr.Issues[0]
	if !strings.Contains(issue.Description, "AllowTrace only valid for stream import") {
		t.Fatalf("AllowTrace should be valid only for stream import, got %q", issue.Description)
	}

	i.Type = Stream
	vr = CreateValidationResults()
	i.Validate("", vr)
	if !vr.IsEmpty() {
		t.Fatalf("validation should have been ok, got %+v", vr.Issues)
	}
}

func TestPQImportOfflineValidation(t *testing.T) {
	expKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	expID, _ := expKP.ID()
	expPub, _ := expKP.PublicKey()
	expAC := NewAccountClaims(expPub)

	impKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	impID, _ := impKP.ID()
	impPub, _ := impKP.PublicKey()

	act := NewActivationClaims(impPub)
	AssertEquals(impID, act.Subject, t)
	act.ImportSubject = "foo.>"
	act.ImportType = Stream
	tok, err := act.Encode(expKP)
	AssertNoError(err, t)

	i := &Import{
		Name:    "pq-stream",
		Subject: "foo.bar",
		Account: expID,
		Type:    Stream,
		Token:   tok,
	}
	vr := CreateValidationResults()
	i.Validate(impID, vr)
	if vr.IsBlocking(false) {
		t.Fatalf("expected PQ import offline validation to be non-blocking, got: %+v", vr.Issues)
	}
	if len(vr.Warnings()) != 1 {
		t.Fatalf("expected 1 non-blocking warning for unverified PQ activation, got: %+v", vr.Issues)
	}

	// Online validation via ValidateWithResolver verifies the PQ activation signature cleanly.
	impACBase := NewAccountClaims(impPub)
	vr = CreateValidationResults()
	i.ValidateWithResolver(impACBase, expAC.ResolveKey, vr)
	if !vr.IsEmpty() {
		t.Fatalf("expected PQ import ValidateWithResolver to pass without issues, got: %+v", vr.Issues)
	}

	// ValidateWithResolver enforces WithAllowedAlgorithms.
	vr = CreateValidationResults()
	i.ValidateWithResolver(impACBase, expAC.ResolveKey, vr, WithAllowedAlgorithms(AlgorithmMLDSA87))
	if !vr.IsBlocking(false) {
		t.Fatal("expected ValidateWithResolver to reject ML-DSA-44 activation under ML-DSA-87-only policy")
	}

	// ValidateWithResolver with nil resolver MUST still enforce WithAllowedAlgorithms
	// before falling back to the unverified-PQ warning (blocking both disallowed PQ and Ed25519).
	vr = CreateValidationResults()
	i.ValidateWithResolver(impACBase, nil, vr, WithAllowedAlgorithms(AlgorithmMLDSA87))
	if !vr.IsBlocking(false) {
		t.Fatalf("expected nil-resolver ValidateWithResolver to block disallowed PQ activation, got: %+v", vr.Issues)
	}
	edExpAllow := createAccountNKey(t)
	edImpAllow := createAccountNKey(t)
	edImpACAllow := NewAccountClaims(publicKey(edImpAllow, t))
	edActAllow := NewActivationClaims(publicKey(edImpAllow, t))
	edActAllow.ImportSubject = "foo.>"
	edActAllow.ImportType = Stream
	edTokAllow, err := edActAllow.Encode(edExpAllow)
	AssertNoError(err, t)
	iEdAllow := &Import{
		Name:    "ed-disallowed",
		Subject: "foo.bar",
		Account: publicKey(edExpAllow, t),
		Type:    Stream,
		Token:   edTokAllow,
	}
	vr = CreateValidationResults()
	iEdAllow.ValidateWithResolver(edImpACAllow, nil, vr, WithAllowedAlgorithms(AlgorithmMLDSA44))
	if !vr.IsBlocking(false) {
		t.Fatalf("expected nil-resolver ValidateWithResolver to block Ed25519 activation under ML-DSA-only policy, got: %+v", vr.Issues)
	}

	// ValidateWithResolver rejects a forged PQ activation signed by a different key.
	otherKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	AssertNoError(err, t)
	forgedTok, err := act.Encode(otherKP)
	AssertNoError(err, t)
	iForged := &Import{
		Name:    "pq-forged",
		Subject: "foo.bar",
		Account: expID,
		Type:    Stream,
		Token:   forgedTok,
	}
	vr = CreateValidationResults()
	iForged.ValidateWithResolver(impACBase, expAC.ResolveKey, vr)
	if !vr.IsBlocking(false) {
		t.Fatal("expected forged PQ activation to fail ValidateWithResolver")
	}

	// Imports.ValidateWithResolver works with migrated classical-sub importer (sub = oldImpPub, PublicKey = impPub).
	oldImpKP := createAccountNKey(t)
	oldImpPub := publicKey(oldImpKP, t)
	actOld := NewActivationClaims(oldImpPub)
	actOld.ImportSubject = "foo.>"
	actOld.ImportType = Stream
	actOldTok, err := actOld.Encode(expKP)
	AssertNoError(err, t)
	migratedImpAC := NewAccountClaims(oldImpPub)
	migratedImpAC.PublicKey = impPub
	imps := Imports{
		&Import{
			Name:    "pq-migrated-importer",
			Subject: "foo.bar",
			Account: expID,
			Type:    Stream,
			Token:   actOldTok,
		},
	}
	vr = CreateValidationResults()
	imps.ValidateWithResolver(migratedImpAC, expAC.ResolveKey, vr)
	if !vr.IsEmpty() {
		t.Fatalf("expected Imports.ValidateWithResolver with immutable classical sub to pass, got: %+v", vr.Issues)
	}

	// Full PQ public key in Import.Account is rejected by Import.Validate,
	// while AccountClaims.Encode normalizes it to the canonical ID.
	iFullPub := &Import{
		Name:    "pq-full-pub",
		Subject: "foo.bar",
		Account: expPub,
		Type:    Stream,
	}
	vr = CreateValidationResults()
	iFullPub.Validate(impID, vr)
	if !vr.IsBlocking(false) {
		t.Fatal("expected full PQ public key in Import.Account to fail Import.Validate")
	}
	impAC := NewAccountClaims(impPub)
	impAC.Imports.Add(iFullPub)
	_, err = impAC.Encode(impKP)
	AssertNoError(err, t)
	AssertEquals(expID, iFullPub.Account, t)

	// Nil Exports/Imports entries rejected on Encode.
	impACNilImp := NewAccountClaims(impPub)
	impACNilImp.Imports = Imports{nil}
	if _, err := impACNilImp.Encode(impKP); err == nil {
		t.Fatal("expected nil import entry to fail AccountClaims.Encode")
	}
	impACNilExp := NewAccountClaims(impPub)
	impACNilExp.Exports = Exports{nil}
	if _, err := impACNilExp.Encode(impKP); err == nil {
		t.Fatal("expected nil export entry to fail AccountClaims.Encode")
	}

	// Wrong subject in PQ activation must still fail offline validation.
	i.Subject = "other.bar"
	vr = CreateValidationResults()
	i.Validate(impID, vr)
	if !vr.IsBlocking(false) {
		t.Fatal("expected subject mismatch in PQ activation to fail validation")
	}

	// Tampered classical Ed25519 activation must still fail signature verification.
	edExp := createAccountNKey(t)
	edImp := createAccountNKey(t)
	edAct := NewActivationClaims(publicKey(edImp, t))
	edAct.ImportSubject = "foo.>"
	edAct.ImportType = Stream
	edTok, err := edAct.Encode(edExp)
	AssertNoError(err, t)
	iEd := &Import{
		Name:    "ed-stream",
		Subject: "foo.bar",
		Account: publicKey(edExp, t),
		Type:    Stream,
		Token:   edTok + "A",
	}
	vr = CreateValidationResults()
	iEd.Validate(publicKey(edImp, t), vr)
	if !vr.IsBlocking(false) {
		t.Fatal("expected tampered Ed25519 activation token to fail validation")
	}
}
