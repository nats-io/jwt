/*
 * Copyright 2018 The NATS Authors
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
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nkeys"
)

func Trace(message string) string {
	lines := make([]string, 0, 32)
	err := errors.New(message)
	msg := err.Error()
	lines = append(lines, msg)

	for i := 2; true; i++ {
		_, file, line, ok := runtime.Caller(i)
		if !ok {
			break
		}
		msg := fmt.Sprintf("%s:%d", file, line)
		lines = append(lines, msg)
	}
	return strings.Join(lines, "\n")
}

func AssertEquals(expected, v interface{}, t *testing.T) {
	if expected != v {
		t.Fatalf("%v", Trace(fmt.Sprintf("The expected value %v != %v", expected, v)))
	}
}

func AssertNil(v interface{}, t *testing.T) {
	if v != nil {
		t.FailNow()
	}
}

func AssertNoError(err error, t *testing.T) {
	if err != nil {
		t.Fatal(err)
	}
}

func AssertTrue(condition bool, t *testing.T) {
	if !condition {
		t.FailNow()
	}
}

func AssertFalse(condition bool, t *testing.T) {
	if condition {
		t.FailNow()
	}
}

func createAccountNKey(t *testing.T) nkeys.KeyPair {
	kp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgEd25519)
	if err != nil {
		t.Fatal("error creating account kp", err)
	}
	return kp
}

func createUserNKey(t *testing.T) nkeys.KeyPair {
	kp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteUser, nkeys.AlgEd25519)
	if err != nil {
		t.Fatal("error creating account kp", err)
	}
	return kp
}

func createOperatorNKey(t *testing.T) nkeys.KeyPair {
	kp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgEd25519)
	if err != nil {
		t.Fatal("error creating operator kp", err)
	}
	return kp
}

func createServerNKey(t *testing.T) nkeys.KeyPair {
	kp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteServer, nkeys.AlgEd25519)
	if err != nil {
		t.Fatal("error creating server kp", err)
	}
	return kp
}

func createClusterNKey(t *testing.T) nkeys.KeyPair {
	kp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteCluster, nkeys.AlgEd25519)
	if err != nil {
		t.Fatal("error creating cluster kp", err)
	}
	return kp
}

func publicKey(kp nkeys.KeyPair, t *testing.T) string {
	pk, err := kp.PublicKey()
	if err != nil {
		t.Fatal("error reading public key", err)
	}
	return pk
}

func seedKey(kp nkeys.KeyPair, t *testing.T) []byte {
	sk, err := kp.Seed()
	if err != nil {
		t.Fatal("error reading seed", err)
	}
	return sk
}

func encode(c Claims, kp nkeys.KeyPair, t *testing.T) string {
	s, err := c.Encode(kp)
	if err != nil {
		t.Fatal("error encoding claim", err)
	}
	return s
}

// buildRawToken signs c under header h with kp without the encode checks, so
// decode can be exercised on headers encode never writes.
func buildRawToken(t *testing.T, h Header, kp nkeys.KeyPair, c Claims) string {
	t.Helper()
	cd := c.Claims()
	id, err := kp.ID()
	AssertNoError(err, t)
	cd.Issuer = id
	cd.IssuedAt = time.Now().UTC().Unix()
	cd.ID = ""
	cd.ID, err = cd.hash()
	AssertNoError(err, t)
	c.updateVersion()
	hs, err := serialize(&h)
	AssertNoError(err, t)
	p, err := serialize(c)
	AssertNoError(err, t)
	toSign := hs + "." + p
	sig, err := signJWTBytes(kp, []byte(toSign))
	AssertNoError(err, t)
	return toSign + "." + encodeToString(sig)
}
