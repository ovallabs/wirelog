package wirelog

import (
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

// TestMaskHeadersBuiltinAndCustomDeny checks the built-in denylist plus
// Config.DenyHeaders extras all mask, while other headers pass through.
func TestMaskHeadersBuiltinAndCustomDeny(t *testing.T) {
	deny := denyHeaderSet([]string{"X-Custom-Secret"})
	src := http.Header{
		"Authorization":   {"Bearer abc"},
		"Cookie":          {"session=1", "theme=dark"},
		"X-Api-Key":       {"key123"},
		"X-Custom-Secret": {"shh"},
		"Content-Type":    {"application/json"},
	}
	got := maskHeaders(src, deny)
	want := map[string]string{
		"Authorization":   maskedValue,
		"Cookie":          maskedValue,
		"X-Api-Key":       maskedValue,
		"X-Custom-Secret": maskedValue,
		"Content-Type":    "application/json",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("maskHeaders = %v, want %v", got, want)
	}
}

// TestMaskHeadersDoesNotMutateSource checks masking builds a copy and leaves
// the source header map untouched.
func TestMaskHeadersDoesNotMutateSource(t *testing.T) {
	src := http.Header{"Authorization": {"Bearer abc"}, "Accept": {"*/*"}}
	_ = maskHeaders(src, denyHeaderSet(nil))
	if src.Get("Authorization") != "Bearer abc" || src.Get("Accept") != "*/*" {
		t.Error("source header map was mutated")
	}
}

// TestMaskHeadersFlattenMultiValues checks repeated header values comma-join
// into one scalar string per key.
func TestMaskHeadersFlattenMultiValues(t *testing.T) {
	src := http.Header{"X-Trace": {"hop-a", "hop-b"}, "Set-Cookie": {"s=1", "t=2"}}
	got := maskHeaders(src, denyHeaderSet(nil))
	if got["X-Trace"] != "hop-a, hop-b" {
		t.Errorf("X-Trace = %q, want comma-joined hop-a, hop-b", got["X-Trace"])
	}
	if got["Set-Cookie"] != maskedValue {
		t.Errorf("Set-Cookie = %q, want single mask constant", got["Set-Cookie"])
	}
}

// TestMaskHeadersCaseInsensitive confirms deny matching ignores header casing.
func TestMaskHeadersCaseInsensitive(t *testing.T) {
	src := http.Header{}
	src["AUTHORIZATION"] = []string{"Bearer abc"} // bypass canonicalization
	src["x-signature"] = []string{"sig"}
	got := maskHeaders(src, denyHeaderSet(nil))
	if got["AUTHORIZATION"] != maskedValue || got["x-signature"] != maskedValue {
		t.Errorf("case-insensitive deny failed: %v", got)
	}
}

// TestMaskHeadersEmptyIsNil checks empty input maps to nil so the jsonb
// column stores NULL.
func TestMaskHeadersEmptyIsNil(t *testing.T) {
	if got := maskHeaders(nil, denyHeaderSet(nil)); got != nil {
		t.Errorf("maskHeaders(nil) = %v, want nil", got)
	}
	if got := maskHeaders(http.Header{}, denyHeaderSet(nil)); got != nil {
		t.Errorf("maskHeaders(empty) = %v, want nil", got)
	}
}

// maskJSON runs maskBody with the default mask list and decodes the result,
// failing the test if the output is not valid JSON.
func maskJSON(t *testing.T, body string, maxBytes int, m Masker) map[string]any {
	t.Helper()
	out := maskBody([]byte(body), maxBytes, maskFieldSet(defaultMaskFields), m, "")
	var v map[string]any
	if err := json.Unmarshal(out, &v); err != nil {
		t.Fatalf("maskBody output is not valid JSON: %v (%s)", err, out)
	}
	return v
}

// TestMaskBodyNestedObjectsAndArrays checks masking reaches fields nested in
// objects and arrays while leaving unmatched siblings untouched.
func TestMaskBodyNestedObjectsAndArrays(t *testing.T) {
	body := `{
		"amount": 100,
		"msisdn": "+237670000001",
		"receiver": {"account_number": "0123456789", "bank": "GTB"},
		"parties": [{"phone": "+237670000002", "role": "sender"}]
	}`
	v := maskJSON(t, body, 16384, nil)
	if v["msisdn"] != maskedValue {
		t.Errorf("msisdn = %v, want masked", v["msisdn"])
	}
	if v["amount"] != float64(100) {
		t.Errorf("amount = %v, want 100 untouched", v["amount"])
	}
	recv := v["receiver"].(map[string]any)
	if recv["account_number"] != maskedValue || recv["bank"] != "GTB" {
		t.Errorf("receiver = %v, want account_number masked, bank untouched", recv)
	}
	party := v["parties"].([]any)[0].(map[string]any)
	if party["phone"] != maskedValue || party["role"] != "sender" {
		t.Errorf("party = %v, want phone masked, role untouched", party)
	}
}

// TestMaskBodyCaseInsensitiveKeys confirms body keys match the mask list
// regardless of casing.
func TestMaskBodyCaseInsensitiveKeys(t *testing.T) {
	v := maskJSON(t, `{"MSISDN": "+237670000001", "Account_Number": "01234"}`, 16384, nil)
	if v["MSISDN"] != maskedValue || v["Account_Number"] != maskedValue {
		t.Errorf("case-insensitive key match failed: %v", v)
	}
}

// TestMaskBodyMatchedSubtreeReplacedWholesale checks a matched key's
// entire value is replaced, with no recursion into the matched subtree.
func TestMaskBodyMatchedSubtreeReplacedWholesale(t *testing.T) {
	body := `{"token": {"access": "a", "refresh": {"deep": "b"}}, "keep": {"token": "x"}}`
	v := maskJSON(t, body, 16384, nil)
	if v["token"] != maskedValue {
		t.Errorf("matched subtree = %v, want value replaced entirely", v["token"])
	}
	if v["keep"].(map[string]any)["token"] != maskedValue {
		t.Errorf("nested match inside unmatched parent not masked: %v", v["keep"])
	}
}

// TestMaskBodyCustomMasker checks a custom Masker receives the lowercased
// field name and its return value replaces the field.
func TestMaskBodyCustomMasker(t *testing.T) {
	var seenField string
	m := func(field string, value any) any {
		seenField = field
		s, _ := value.(string)
		if len(s) > 4 {
			return "…" + s[len(s)-4:]
		}
		return "…"
	}
	v := maskJSON(t, `{"MSISDN": "+237670000001"}`, 16384, m)
	if seenField != "msisdn" {
		t.Errorf("Masker field = %q, want lowercased msisdn", seenField)
	}
	if v["MSISDN"] != "…0001" {
		t.Errorf("MSISDN = %v, want custom-masked …0001", v["MSISDN"])
	}
}

// TestMaskBodyNonJSONStoresSizeOnly checks bodies that cannot be masked
// keep only their size, never their text.
func TestMaskBodyNonJSONStoresSizeOnly(t *testing.T) {
	for _, body := range []string{"plain text, bvn=22222222222", `<x><bvn>22222222222</bvn></x>`, "1e999"} {
		out := maskBody([]byte(body), 16384, maskFieldSet(defaultMaskFields), nil, "")
		assertOmitted(t, out, omittedUnparsed, len(body))
	}
}

// assertOmitted checks out is the size-only marker with reason and size.
func assertOmitted(t *testing.T, out []byte, reason string, size int) {
	t.Helper()
	var v map[string]any
	if err := json.Unmarshal(out, &v); err != nil {
		t.Fatalf("marker is not valid JSON: %v", err)
	}
	if len(v) != 2 || v["_omitted"] != reason || v["bytes"] != float64(size) {
		t.Errorf("stored = %s, want only _omitted=%q and bytes=%d", out, reason, size)
	}
}

// TestMaskBodyFormEncodedMasksMatchedKeys checks form-encoded bodies decode
// and mask matched keys instead of persisting raw credentials, while other
// content types keep the raw wrap.
func TestMaskBodyFormEncodedMasksMatchedKeys(t *testing.T) {
	body := "msisdn=%2B237670000001&password=hunter2&amount=100&channel=wave&channel=momo"
	out := maskBody([]byte(body), 16384, maskFieldSet(defaultMaskFields), nil, "application/x-www-form-urlencoded; charset=utf-8")
	var v map[string]any
	if err := json.Unmarshal(out, &v); err != nil {
		t.Fatalf("form wrap is not valid JSON: %v", err)
	}
	form, ok := v["_form"].(map[string]any)
	if !ok {
		t.Fatalf("output = %s, want a _form object", out)
	}
	if form["msisdn"] != maskedValue || form["password"] != maskedValue {
		t.Errorf("form = %v, want msisdn and password masked", form)
	}
	if form["amount"] != "100" {
		t.Errorf("amount = %v, want unmasked 100", form["amount"])
	}
	if !reflect.DeepEqual(form["channel"], []any{"wave", "momo"}) {
		t.Errorf("channel = %v, want both repeated values kept", form["channel"])
	}
	if strings.Contains(string(out), "237670000001") || strings.Contains(string(out), "hunter2") {
		t.Errorf("raw credentials leaked into the stored copy: %s", out)
	}

	plainOut := maskBody([]byte(body), 16384, maskFieldSet(defaultMaskFields), nil, "text/plain")
	assertOmitted(t, plainOut, omittedUnparsed, len(body))
}

// TestMaskBodyOverCapNeverLeaks checks a body past the cap is masked in
// full or dropped, never stored cut and unmasked.
func TestMaskBodyOverCapNeverLeaks(t *testing.T) {
	var rows []string
	for range 300 {
		rows = append(rows, `{"email":"a@b.co","bvn":"22222222222","note":"`+strings.Repeat("x", 60)+`"}`)
	}
	big := "[" + strings.Join(rows, ",") + "]"
	cases := []struct {
		name, body, contentType string
		maxBytes                int
	}{
		{"json past cap", big, "", len(big) / 2},
		{"json far past cap", big, "", len(big) / 10},
		{"form past cap", "bvn=22222222222&note=" + strings.Repeat("x", 100), "application/x-www-form-urlencoded", 30},
	}
	for _, tc := range cases {
		out := maskBody([]byte(tc.body), tc.maxBytes, maskFieldSet(defaultMaskFields), nil, tc.contentType)
		if strings.Contains(string(out), "22222222222") {
			t.Errorf("%s: masked field leaked: %.80s", tc.name, out)
		}
		assertOmitted(t, out, omittedTooLarge, len(tc.body))
	}
}

// TestMaskBodyMaskingCanBringBodyUnderCap checks the cap applies to the
// masked output, not the raw input.
func TestMaskBodyMaskingCanBringBodyUnderCap(t *testing.T) {
	body := `{"token":"` + strings.Repeat("t", 200) + `","id":1}`
	out := maskBody([]byte(body), 100, maskFieldSet(defaultMaskFields), nil, "")
	if string(out) != `{"id":1,"token":"•••"}` {
		t.Errorf("stored = %s, want the masked body", out)
	}
}

// TestMaskBodyEmptyIsNil checks empty bodies produce nil so the jsonb column
// stores NULL.
func TestMaskBodyEmptyIsNil(t *testing.T) {
	if out := maskBody(nil, 16384, maskFieldSet(nil), nil, ""); out != nil {
		t.Errorf("maskBody(nil) = %s, want nil", out)
	}
	if out := maskBody([]byte{}, 16384, maskFieldSet(nil), nil, ""); out != nil {
		t.Errorf("maskBody(empty) = %s, want nil", out)
	}
}

// TestMaskBodyUnmarshalableMaskerResultRemasks checks a Masker returning an
// unmarshalable value falls back to constant masking, never raw bytes.
func TestMaskBodyUnmarshalableMaskerResultRemasks(t *testing.T) {
	m := func(field string, value any) any { return make(chan int) }
	out := maskBody([]byte(`{"msisdn": "+237670000001"}`), 16384, maskFieldSet(defaultMaskFields), m, "")
	var v map[string]any
	if err := json.Unmarshal(out, &v); err != nil {
		t.Fatalf("fallback is not valid JSON: %v", err)
	}
	if v["msisdn"] != maskedValue {
		t.Errorf("msisdn = %v, want constant-masked fallback, never raw", v["msisdn"])
	}
}

// TestMaskBodyCanonicalisesFieldNames confirms snake_case mask fields also mask
// camelCase and kebab-case spellings of the same key.
func TestMaskBodyCanonicalisesFieldNames(t *testing.T) {
	fields := maskFieldSet([]string{"account_number", "access_token", "first_name"})
	body := []byte(`{"accountNumber":"123","access-token":"t","AccessToken":"t2","firstName":"jane","note":"keep"}`)

	out := string(maskBody(body, 1<<20, fields, nil, "application/json"))

	for _, redacted := range []string{`"accountNumber":"` + maskedValue, `"access-token":"` + maskedValue, `"AccessToken":"` + maskedValue, `"firstName":"` + maskedValue} {
		if !strings.Contains(out, redacted) {
			t.Errorf("expected %q masked in: %s", redacted, out)
		}
	}
	if !strings.Contains(out, `"note":"keep"`) {
		t.Errorf("non-sensitive field wrongly masked: %s", out)
	}
}

// TestMaskQuery masks matched parameter values (canonically, any spelling),
// preserves unmatched pairs and value-less flags, and leaves an empty query "".
func TestMaskQuery(t *testing.T) {
	fields := maskFieldSet([]string{"token", "access_token"})

	if got := maskQuery("", fields); got != "" {
		t.Errorf("empty query = %q, want empty", got)
	}

	got := maskQuery("page=2&token=abc123&accessToken=xyz&flag", fields)
	for _, redacted := range []string{"token=" + maskedValue, "accessToken=" + maskedValue} {
		if !strings.Contains(got, redacted) {
			t.Errorf("expected %q in %q", redacted, got)
		}
	}
	if !strings.Contains(got, "page=2") {
		t.Errorf("non-sensitive param wrongly changed: %q", got)
	}
	if !strings.Contains(got, "flag") {
		t.Errorf("value-less flag dropped: %q", got)
	}
	if strings.Contains(got, "abc123") || strings.Contains(got, "xyz") {
		t.Errorf("sensitive value leaked: %q", got)
	}
}
