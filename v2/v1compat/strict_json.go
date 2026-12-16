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

var (
	strictOpts = jsonv2.JoinOptions(
		json.DefaultOptionsV1(),
		jsonv2.MatchCaseInsensitiveNames(false),
		jsontext.AllowDuplicateNames(false))
	foldOpts = jsonv2.JoinOptions(strictOpts, jsonv2.MatchCaseInsensitiveNames(true))

	// fastOpts and exactOpts are those of package github.com/nats-io/jwt/v2,
	// which says why decoding with them first gives the same results.
	fastOpts  = json.ReportErrorsWithLegacySemantics(false)
	exactOpts = jsonv2.JoinOptions(strictOpts, jsonv2.RejectUnknownMembers(true), fastOpts)

	// errCaseVariantMember is returned for a case variant in the header or the
	// claims of a v1 token: this package decodes both into structs.
	errCaseVariantMember = errors.New("jwt: member name differs from a known member name only in case")
)

// unmarshalStrict decodes the JSON of a token header or claims payload into v.
// It keeps the encoding/json (v1) decoding rules except two: member names must
// match field names exactly, and an object must not repeat a member name.
// Invalid UTF-8 and unpaired surrogate escapes are read as U+FFFD, as
// encoding/json reads them. It then decodes the same JSON again, matching
// member names as encoding/json (v1) does, and returns an error with the text
// "jwt: member name differs from a known member name only in case" if that
// fails or reads a different value. A member whose name differs from a known
// member name only in case, such as "SUB" or "ſub" for "sub", is therefore
// refused, unless no member has the exact name and the variant holds the value
// the field has without it.
//
// It is the helper of package github.com/nats-io/jwt/v2 without its
// SigningKeys unmarshalers: the only custom unmarshaler here, ExportType's,
// decodes a string. The second decode starts from a shallow copy of the value
// v held before. When v points to a Claims interface, as in parseClaims, it
// compares the claims the interface holds. Only token decoding uses these
// rules: code that calls encoding/json or encoding/json/v2 on this package's
// types decodes as before.
func unmarshalStrict(data []byte, v any) error {
	ptr := reflect.ValueOf(v)
	if e := ptr.Elem(); e.Kind() == reflect.Interface {
		ptr = e.Elem()
	}
	if ptr.Kind() != reflect.Pointer || ptr.IsNil() {
		// No claims to compare: decode into the nil target as before.
		return jsonv2.Unmarshal(data, v, strictOpts)
	}
	target := ptr.Elem()
	// Claims a caller set can point to values that a failed decode changes,
	// which setting the claims back would not undo, so only zero claims are
	// decoded with fastOpts first. Zeroing them after a failed exact decode
	// also keeps folded, copied below, from sharing a value it allocated.
	fast := target.IsZero()
	if fast {
		if jsonv2.Unmarshal(data, v, exactOpts) == nil {
			return nil
		}
		target.SetZero()
	}
	folded := reflect.New(target.Type())
	folded.Elem().Set(target)
	if err := unmarshalFast(fast, data, v, target, strictOpts); err != nil {
		return err
	}
	if err := unmarshalFast(fast, data, folded.Interface(), folded.Elem(), foldOpts); err != nil ||
		!reflect.DeepEqual(ptr.Interface(), folded.Interface()) {
		return errCaseVariantMember
	}
	return nil
}

// unmarshalFast decodes data into v with opts. If fast, it first decodes with
// opts and fastOpts, and if that fails, it zeroes target, the claims v decodes
// into, and decodes with opts alone. The error and the claims left are then
// those of opts alone.
func unmarshalFast(fast bool, data []byte, v any, target reflect.Value, opts jsonv2.Options) error {
	if fast {
		if jsonv2.Unmarshal(data, v, opts, fastOpts) == nil {
			return nil
		}
		target.SetZero()
	}
	return jsonv2.Unmarshal(data, v, opts)
}
