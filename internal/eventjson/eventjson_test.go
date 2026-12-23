package eventjson_test

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/ohstr/nmilat/nip01"
	"github.com/ohstr/nmilat/nip22"
	"github.com/ohstr/nmilat/nip23"
	"github.com/ohstr/nmilat/nip34"
	"github.com/ohstr/nmilat/nip46"
	"github.com/ohstr/nmilat/nip47"
	"github.com/ohstr/nmilat/nip57"
	"github.com/ohstr/nmilat/nip65"
	"github.com/ohstr/nmilat/nip88"
	"github.com/ohstr/nmilat/nip90"
	"github.com/ohstr/nmilat/nipAZ"
	"github.com/ohstr/nmilat/nipB0"
	"github.com/ohstr/nmilat/nipB7"
	"github.com/ohstr/nmilat/nipIC"
)

// embedding is every type of the module that embeds *nip01.Event.
var embedding = []any{
	nip22.Comment{},
	nip23.Article{},
	nip34.GraspServerList{},
	nip34.Issue{},
	nip34.Patch{},
	nip34.PullRequest{},
	nip34.PullRequestUpdate{},
	nip34.RepositoryAnnouncement{},
	nip34.RepositoryState{},
	nip34.Status{},
	nip46.RequestEvent{},
	nip46.ResponseEvent{},
	nip47.InfoEvent{},
	nip47.ResponseEvent{},
	nip57.ZapReceipt{},
	nip57.ZapRequest{},
	nip65.RelayList{},
	nip88.Poll{},
	nip88.PollResponse{},
	nip90.JobFeedback{},
	nip90.JobRequest{},
	nip90.JobResult{},
	nipAZ.AltZapReceipt{},
	nipAZ.AltZapRequest{},
	nipB0.WebBookmark{},
	nipB7.Authorization{},
	nipB7.BlossomServerList{},
	nipB7.Report{},
	nipIC.Attestation{},
	nipIC.IdentityConnection{},
}

// fill sets v to a value that depends on its type and name only.
func fill(v reflect.Value, name string, depth int) {
	if depth > 6 || !v.CanSet() {
		return
	}
	if v.Type() == reflect.TypeFor[json.RawMessage]() {
		v.SetBytes([]byte(`{"raw":1}`))
		return
	}
	switch v.Kind() {
	case reflect.String:
		v.SetString(name)
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		v.SetInt(7)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		v.SetUint(7)
	case reflect.Float32, reflect.Float64:
		v.SetFloat(1.5)
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		fill(v.Elem(), name, depth+1)
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		fill(v.Index(0), name, depth+1)
	case reflect.Array:
		for i := range v.Len() {
			fill(v.Index(i), name, depth+1)
		}
	case reflect.Map:
		k, e := reflect.New(v.Type().Key()).Elem(), reflect.New(v.Type().Elem()).Elem()
		fill(k, name, depth+1)
		fill(e, name, depth+1)
		v.Set(reflect.MakeMap(v.Type()))
		v.SetMapIndex(k, e)
	case reflect.Struct:
		for i := range v.NumField() {
			fill(v.Field(i), v.Type().Field(i).Name, depth+1)
		}
	}
}

// lines is each type's JSON, filled, filled with nil tags, and without an
// event, as "type: json" lines.
func lines(t *testing.T) string {
	t.Helper()
	var b strings.Builder
	add := func(v reflect.Value) {
		j, err := json.Marshal(v.Interface())
		if err != nil {
			t.Errorf("%s: %v", v.Type(), err)
		}
		b.WriteString(v.Type().String() + ": " + string(j) + "\n")
	}
	for _, x := range embedding {
		v := reflect.New(reflect.TypeOf(x)).Elem()
		fill(v, "", 0)
		add(v)
		v.FieldByName("Event").Interface().(*nip01.Event).Tags = nil
		add(v)
		add(reflect.New(reflect.TypeOf(x)).Elem())
	}
	return b.String()
}

// The JSON of the types that embed an event is the event's fields and
// their own: testdata/embedding.txt was written by v0.5.0-rc.54, before
// Event had a MarshalJSON for them to inherit.
func TestEmbeddingTypesKeepTheirFields(t *testing.T) {
	want, err := os.ReadFile("testdata/embedding.txt")
	if err != nil {
		t.Fatal(err)
	}
	got, wanted := strings.Split(lines(t), "\n"), strings.Split(string(want), "\n")
	if len(got) != len(wanted) {
		t.Fatalf("%d lines, want %d", len(got), len(wanted))
	}
	for i := range got {
		if got[i] != wanted[i] {
			t.Errorf("got  %s\nwant %s", got[i], wanted[i])
		}
	}
}

// The event inside is what goes to a relay, and has no null tags.
func TestEmbeddedEventIsTheWireForm(t *testing.T) {
	req := nip57.ZapRequest{Event: &nip01.Event{Kind: 9734}, Amount: 5}
	b, err := json.Marshal(req.Event)
	if err != nil || !strings.Contains(string(b), `"tags":[]`) || strings.Contains(string(b), "Amount") {
		t.Fatalf("%s, %v", b, err)
	}
}
