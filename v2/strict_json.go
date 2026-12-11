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
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"reflect"
)

// ErrCaseVariantMember is returned when a token's claims payload has a member
// whose name differs from the name of a member this package reads only in
// case or Unicode case folding, such as "SUB" or "ſub" for "sub". It is never
// returned for a token header: the header's "typ" and "alg" are looked up by
// exact name, and its other members are ignored.
var ErrCaseVariantMember = errors.New("jwt: member name differs from a known member name only in case")

// strictOpts are the encoding/json (v1) decoding rules with two changes:
// member names must match field names exactly, and an object must not repeat
// a member name. Invalid UTF-8 and unpaired surrogate escapes are read as
// U+FFFD, as encoding/json reads them, because existing tokens contain them:
// jwt.js writes characters such as "é" as single Latin-1 bytes.
var strictOpts = jsonv2.JoinOptions(
	json.DefaultOptionsV1(),
	jsonv2.MatchCaseInsensitiveNames(false),
	jsontext.AllowDuplicateNames(false))

// foldOpts are strictOpts with member names matched as encoding/json (v1)
// matches them, ignoring case. Two members that match the same field are then
// repeated names.
var foldOpts = jsonv2.JoinOptions(strictOpts, jsonv2.MatchCaseInsensitiveNames(true))

// signingKeysUnmarshalers carries the options of a token decode into
// SigningKeys, whose UnmarshalJSON decodes its value again with the
// encoding/json defaults. SigningKeys is the only custom unmarshaler in this
// package that decodes into a struct, so it is the only one whose member names
// the options must reach. Only token decoding installs it: code that calls
// encoding/json or encoding/json/v2 on this package's types decodes as before.
// Repeated names inside any value are refused before any unmarshaler runs,
// because the whole document is checked first.
var signingKeysUnmarshalers = jsonv2.WithUnmarshalers(
	jsonv2.UnmarshalFromFunc(func(dec *jsontext.Decoder, sk *SigningKeys) error {
		b, err := dec.ReadValue()
		if err == nil {
			err = sk.unmarshalJSON(b, dec.Options())
		}
		return err
	}))

// unmarshalStrict decodes the JSON of a token claims payload into v, a
// non-nil pointer, with strictOpts. It then decodes the same JSON again,
// matching member names as encoding/json (v1) does, and returns
// ErrCaseVariantMember if that fails or reads a different value. A member
// whose name differs from a known member name only in case is therefore
// refused, unless no member has the exact name and the variant holds the
// value the field has without it. A token this package accepts then reads the
// same to a parser that matches member names exactly and ignores unknown
// members as to one that matches them as encoding/json (v1) does, such as
// earlier releases of this package. A parser that refuses every case variant,
// or that reads numbers or null differently, can still disagree with it.
//
// The second decode starts from a shallow copy of the value v held before, so
// defaults a caller set first compare equal. Callers set only scalar defaults
// or an empty SigningKeys map, which decoding replaces.
func unmarshalStrict(data []byte, v any) error {
	target := reflect.ValueOf(v).Elem()
	folded := reflect.New(target.Type())
	folded.Elem().Set(target)
	if err := jsonv2.Unmarshal(data, v, strictOpts, signingKeysUnmarshalers); err != nil {
		return err
	}
	if err := jsonv2.Unmarshal(data, folded.Interface(), foldOpts, signingKeysUnmarshalers); err != nil ||
		!reflect.DeepEqual(v, folded.Interface()) {
		return ErrCaseVariantMember
	}
	return nil
}

// unmarshalAgain decodes data that unmarshalStrict already accepted for a
// value with the same presets. Decoding is deterministic, so the strict decode
// alone reads the same value again, and the comparison is skipped.
func unmarshalAgain(data []byte, v any) error {
	return jsonv2.Unmarshal(data, v, strictOpts, signingKeysUnmarshalers)
}

// unmarshalStrictKey is unmarshalStrict for a caller that uses only key(v) of
// the decoded value, which must not hold SigningKeys. Its second decode reads
// the JSON exactly as encoding/json (v1) does: names matched ignoring case,
// and the last of repeated names winning. It returns ErrCaseVariantMember if
// that decode fails or gives a different key. A case variant is therefore
// accepted unless it changes the key encoding/json would read, even next to
// the exact member it folds to. Exact repeated names are still refused by the
// first decode.
func unmarshalStrictKey[T any, K comparable](data []byte, v *T, key func(*T) K) error {
	folded := *v
	if err := jsonv2.Unmarshal(data, v, strictOpts); err != nil {
		return err
	}
	if err := jsonv2.Unmarshal(data, &folded, json.DefaultOptionsV1()); err != nil || key(v) != key(&folded) {
		return ErrCaseVariantMember
	}
	return nil
}
