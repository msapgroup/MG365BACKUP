package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
)

type repeatReader struct{ pos int64 }

func (r *repeatReader) Read(b []byte) (int, error) {
	for i := range b {
		b[i] = byte((r.pos + int64(i)) % 251)
	}
	r.pos += int64(len(b))
	return len(b), nil
}
func TestLargeStreamingRecovery(t *testing.T) {
	root = t.TempDir()
	c := Customer{ID: id(), Primary: filepath.Join(root, "primary"), Secondary: filepath.Join(root, "secondary")}
	k := random(32)
	if e := atomic(cred(c, "data.key"), k); e != nil {
		t.Fatal(e)
	}
	const size int64 = 129 << 20
	m := Manifest{Point: Point{ID: id(), Service: "OneDrive", Resource: "user", Root: c.Primary, Secondary: c.Secondary}}
	if e := put(c, k, "large.bin", io.LimitReader(&repeatReader{}, size), &m); e != nil {
		t.Fatal(e)
	}
	if len(m.Items) != 1 || m.Items[0].Size != size {
		t.Fatal("large capture length mismatch")
	}
	h := sha256.New()
	if _, e := io.Copy(h, io.LimitReader(&repeatReader{}, size)); e != nil {
		t.Fatal(e)
	}
	want := hex.EncodeToString(h.Sum(nil))
	if m.Items[0].Blob != want {
		t.Fatal("hash mismatch")
	}
	if e := saveManifest(c, k, m); e != nil {
		t.Fatal(e)
	}
	if e := os.RemoveAll(c.Primary); e != nil {
		t.Fatal(e)
	}
	src, e := verifiedBlob(c, m.Point, k, m.Items[0])
	if e != nil {
		t.Fatal(e)
	}
	h.Reset()
	if e = decodeBlob(k, src, m.Items[0], h); e != nil || hex.EncodeToString(h.Sum(nil)) != want {
		t.Fatalf("secondary recovery: %v", e)
	}
	var b bytes.Buffer
	if e = restoreSelected(c, m.Point, []int{0}, &b); e != nil {
		t.Fatal(e)
	}
	z, e := zip.NewReader(bytes.NewReader(b.Bytes()), int64(b.Len()))
	if e != nil || len(z.File) != 1 {
		t.Fatalf("zip: %v", e)
	}
	f, e := z.File[0].Open()
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	h.Reset()
	n, e := io.Copy(h, f)
	if e != nil || n != size || hex.EncodeToString(h.Sum(nil)) != want {
		t.Fatalf("ZIP recovery %d: %v", n, e)
	}
	st, e := os.Stat(src)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Truncate(src, st.Size()-1); e != nil {
		t.Fatal(e)
	}
	if _, e = verifiedBlob(c, m.Point, k, m.Items[0]); e == nil {
		t.Fatal("truncated encrypted backup accepted")
	}
}
func TestLegacyBlobAndEmpty(t *testing.T) {
	k := random(32)
	dir := t.TempDir()
	for _, data := range [][]byte{nil, []byte("legacy data")} {
		raw, e := seal(k, data)
		if e != nil {
			t.Fatal(e)
		}
		p := filepath.Join(dir, "legacy")
		if e = os.WriteFile(p, raw, 0600); e != nil {
			t.Fatal(e)
		}
		hash := sha256.Sum256(data)
		item := Item{Size: int64(len(data)), Blob: hex.EncodeToString(hash[:])}
		var b bytes.Buffer
		if e = decodeBlob(k, p, item, &b); e != nil || !bytes.Equal(b.Bytes(), data) {
			t.Fatalf("legacy: %v", e)
		}
	}
	var encrypted bytes.Buffer
	hash, n, e := encryptStream(k, bytes.NewReader(nil), &encrypted)
	if e != nil || n != 0 {
		t.Fatalf("empty: %v", e)
	}
	p := filepath.Join(dir, "empty")
	if e = os.WriteFile(p, encrypted.Bytes(), 0600); e != nil {
		t.Fatal(e)
	}
	if e = decodeBlob(k, p, Item{Size: 0, Blob: hash}, io.Discard); e != nil {
		t.Fatal(e)
	}
}
func TestAllResourcesAttempted(t *testing.T) {
	var rs []string
	for i := 0; i < 25; i++ {
		rs = append(rs, fmt.Sprint(i))
	}
	count := 0
	e := chosen(rs, func(string) error { count++; return errors.New("failure") })
	if e == nil || count != 25 {
		t.Fatalf("attempts %d, error %v", count, e)
	}
}
