package main

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fakeTransport func(*http.Request) (*http.Response, error)

func (f fakeTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestRecoveryModes(t *testing.T) {
	root = t.TempDir()
	c := Customer{ID: id(), Primary: filepath.Join(root, "primary"), Secondary: filepath.Join(root, "secondary")}
	k := random(32)
	if err := atomic(cred(c, "data.key"), k); err != nil {
		t.Fatal(err)
	}
	oldClient := httpClient
	defer func() { httpClient = oldClient }()
	version := "v1"
	file2 := true
	downloads := 0
	httpClient = &http.Client{Transport: fakeTransport(func(r *http.Request) (*http.Response, error) {
		var body string
		switch {
		case strings.HasSuffix(r.URL.Path, "/users/u/drives"):
			body = `{"value":[{"id":"d","name":"Documents"}]}`
		case strings.HasSuffix(r.URL.Path, "/drives/d/root/children"):
			body = fmt.Sprintf(`{"value":[{"id":"a","name":"A.txt","file":{},"eTag":%q}`, version)
			if file2 {
				body += `,{"id":"b","name":"B.txt","file":{},"eTag":"b1"}`
			}
			body += `]}`
		case strings.HasSuffix(r.URL.Path, "/items/a/content"):
			downloads++
			body = "A-" + version
		case strings.HasSuffix(r.URL.Path, "/items/b/content"):
			downloads++
			body = "B"
		default:
			t.Fatalf("unexpected Graph path %s", r.URL.Path)
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	})}
	g := Graph{c: c, access: "test-token", expires: time.Now().Add(time.Hour)}
	run := func(mode string) Manifest {
		m := Manifest{Point: Point{ID: id(), Date: stamp(), Service: "OneDrive", Resource: "u", Root: c.Primary, Secondary: c.Secondary, Type: mode}}
		if e := capturePoint(context.Background(), &g, k, c, mode, &m); e != nil {
			t.Fatal(e)
		}
		if e := saveManifest(c, k, m); e != nil {
			t.Fatal(e)
		}
		c.Points = append([]Point{m.Point}, c.Points...)
		return m
	}
	full := run("Incremental")
	if full.Point.Type != "Full" || downloads != 2 || full.Point.Count != 2 {
		t.Fatalf("first full: %+v downloads %d", full.Point, downloads)
	}
	inc := run("Incremental")
	if inc.Point.Reused != 2 || downloads != 2 || inc.Point.BaseID != full.Point.ID {
		t.Fatalf("incremental: %+v", inc.Point)
	}
	version = "v2"
	file2 = false
	inc2 := run("Incremental")
	if inc2.Point.Count != 1 || inc2.Point.Downloaded != 1 || downloads != 3 {
		t.Fatalf("changes/deletion: %+v downloads %d", inc2.Point, downloads)
	}
	diff := run("Differential")
	if diff.Point.BaseID != full.Point.ID || downloads != 4 {
		t.Fatalf("differential: %+v downloads %d", diff.Point, downloads)
	}
	synth := run("Synthetic full")
	if synth.Point.Reused != 1 || downloads != 4 {
		t.Fatalf("synthetic: %+v", synth.Point)
	}
	// Verify recovery from the secondary even when primary data is unavailable.
	if err := os.RemoveAll(c.Primary); err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if e := restoreSelected(c, full.Point, []int{1}, &b); e != nil {
		t.Fatal(e)
	}
	z, e := zip.NewReader(bytes.NewReader(b.Bytes()), int64(b.Len()))
	if e != nil || len(z.File) != 1 {
		t.Fatalf("zip: %v", e)
	}
	r, e := z.File[0].Open()
	if e != nil {
		t.Fatal(e)
	}
	data, e := io.ReadAll(r)
	r.Close()
	if e != nil || string(data) != "B" {
		t.Fatalf("recovered %q: %v", data, e)
	}
}
func TestPermissionsAndHold(t *testing.T) {
	a := &Account{Customers: []string{"tenant1"}, Permissions: map[string]string{"Backup File Explorer": "Read only"}}
	if !authorize(a, Request{Action: "browse", ID: "tenant1"}) || authorize(a, Request{Action: "export", ID: "tenant1"}) || authorize(a, Request{Action: "browse", ID: "tenant2"}) {
		t.Fatal("authorization isolation")
	}
	c := Customer{Holds: []Hold{{Active: true, Scope: "Exchange Online", Resource: "user"}}}
	if !isHeld(c, Point{Service: "Exchange Online", Resource: "user"}) || isHeld(c, Point{Service: "OneDrive", Resource: "user"}) {
		t.Fatal("hold scope")
	}
}
