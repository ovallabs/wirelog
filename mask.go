// mask.go — the redaction desk: header and recursive JSON body masking,
// applied to the captured copy and never to the original.

package wirelog

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
)

// maskedValue replaces every denied header and, absent a custom Masker,
// every matched body field.
const maskedValue = "•••"

// builtinDenyHeaders are always masked, case-insensitively, on every record.
var builtinDenyHeaders = []string{
	"authorization", "proxy-authorization", "cookie", "set-cookie",
	"x-api-key", "api-key", "x-auth-token", "x-signature",
}

// denyHeaderSet folds the built-in denylist and Config.DenyHeaders into one
// lowercased lookup set; built once per transport mint, not per request.
func denyHeaderSet(extra []string) map[string]struct{} {
	deny := make(map[string]struct{}, len(builtinDenyHeaders)+len(extra))
	for _, h := range builtinDenyHeaders {
		deny[h] = struct{}{}
	}
	for _, h := range extra {
		deny[strings.ToLower(h)] = struct{}{}
	}
	return deny
}

// maskFieldSet canonicalises Config.MaskFields into a lookup set, built once per
// mint. Canonicalising (lowercase, separators stripped) makes snake_case,
// camelCase and kebab-case spellings of a field compare equal.
func maskFieldSet(fields []string) map[string]struct{} {
	set := make(map[string]struct{}, len(fields))
	for _, f := range fields {
		set[canonicalFieldName(f)] = struct{}{}
	}
	return set
}

// maskHeaders returns a masked, flattened copy; the source map is never
// mutated. Each key maps to one scalar string — repeated values are
// comma-joined — and denied headers always become the mask constant; a
// custom Masker never applies here. Empty input returns nil so the jsonb
// column maps to NULL.
func maskHeaders(src http.Header, deny map[string]struct{}) map[string]string {
	if len(src) == 0 {
		return nil
	}
	out := make(map[string]string, len(src))
	for key, vals := range src {
		if _, denied := deny[strings.ToLower(key)]; denied {
			out[key] = maskedValue
			continue
		}
		out[key] = strings.Join(vals, ", ")
	}
	return out
}

// maskBody masks the whole body, then enforces maxBytes on the masked
// output, and returns valid JSON bytes or nil for an empty body. Bodies that
// cannot be masked (not JSON or a form) or that exceed the cap are stored as
// a size-only marker, so unmasked bytes never persist.
func maskBody(body []byte, maxBytes int, fields map[string]struct{}, masker Masker, contentType string) []byte {
	if len(body) == 0 {
		return nil
	}
	// Bodies far past the cap would not fit once masked; skip the parse.
	if maxBytes > 0 && len(body) > parseLimitFactor*maxBytes {
		return omittedWrap(omittedTooLarge, len(body))
	}
	var decoded any
	if err := json.Unmarshal(body, &decoded); err != nil {
		if strings.Contains(strings.ToLower(contentType), "x-www-form-urlencoded") {
			if maskedForm, ok := maskForm(body, fields); ok {
				return capMasked(formWrap(maskedForm), maxBytes, len(body))
			}
		}
		return omittedWrap(omittedUnparsed, len(body))
	}
	masked, err := json.Marshal(maskWalk(decoded, fields, masker))
	if err != nil {
		// custom Masker returned an unmarshalable value — remask with the
		// constant rather than fall back to raw bytes and leak
		masked, _ = json.Marshal(maskWalk(decoded, fields, nil))
	}
	return capMasked(masked, maxBytes, len(body))
}

// parseLimitFactor bounds the bytes decoded per body to this many times
// MaxBodyBytes.
const parseLimitFactor = 4

// Reasons recorded under "_omitted" when a body is not stored.
const (
	omittedTooLarge = "too_large"
	omittedUnparsed = "unparsed"
)

// capMasked returns masked when it fits maxBytes, else a size-only marker.
func capMasked(masked []byte, maxBytes, size int) []byte {
	if maxBytes > 0 && len(masked) > maxBytes {
		return omittedWrap(omittedTooLarge, size)
	}
	return masked
}

// omittedWrap records why a body was not stored and its original size.
func omittedWrap(reason string, size int) []byte {
	wrapped, _ := json.Marshal(map[string]any{"_omitted": reason, "bytes": size})
	return wrapped
}

// maskForm decodes form-encoded bytes and replaces the values of matched
// keys with the mask constant (the custom Masker is JSON-body-only, like
// headers); ok is false when the bytes do not parse as a form.
func maskForm(body []byte, fields map[string]struct{}) (map[string]any, bool) {
	values, err := url.ParseQuery(string(body))
	if err != nil || len(values) == 0 {
		return nil, false
	}
	form := make(map[string]any, len(values))
	for key, vals := range values {
		if _, matched := fields[canonicalFieldName(key)]; matched {
			form[key] = maskedValue
			continue
		}
		if len(vals) == 1 {
			form[key] = vals[0]
		} else {
			form[key] = vals
		}
	}
	return form, true
}

// maskQuery replaces the values of matched parameters in a raw URL query with
// the mask constant, preserving the original key spelling and pair order for
// readability; unmatched pairs and value-less flags pass through untouched.
func maskQuery(rawQuery string, fields map[string]struct{}) string {
	if rawQuery == "" {
		return ""
	}
	pairs := strings.Split(rawQuery, "&")
	for i, pair := range pairs {
		key, _, found := strings.Cut(pair, "=")
		if !found {
			continue // a flag with no value: nothing to mask
		}
		name, err := url.QueryUnescape(key)
		if err != nil {
			name = key
		}
		if _, matched := fields[canonicalFieldName(name)]; matched {
			pairs[i] = key + "=" + maskedValue
		}
	}
	return strings.Join(pairs, "&")
}

// formWrap packages a masked form as valid JSON under "_form".
func formWrap(form map[string]any) []byte {
	wrapped, _ := json.Marshal(map[string]any{"_form": form}) // string keys/values never fail to marshal
	return wrapped
}

// maskWalk recurses through decoded JSON; on a key match it replaces the
// VALUE wholesale and never recurses into the matched subtree. The
// value was decoded locally, so in-place mutation is safe.
func maskWalk(value any, fields map[string]struct{}, masker Masker) any {
	switch node := value.(type) {
	case map[string]any:
		for key, child := range node {
			if _, matched := fields[canonicalFieldName(key)]; matched {
				if masker != nil {
					node[key] = masker(strings.ToLower(key), child)
				} else {
					node[key] = maskedValue
				}
				continue
			}
			node[key] = maskWalk(child, fields, masker)
		}
	case []any:
		for i, element := range node {
			node[i] = maskWalk(element, fields, masker)
		}
	}
	return value
}
