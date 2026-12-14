package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
)

// v2 blobs use independent authenticated 1 MiB chunks; the manifest's SHA-256
// and byte count authenticate the entire sequence, including its end. v1 blobs
// remain readable. No file-size cap is imposed by the backup engine.
var blobMagic = []byte("MG365-CHUNK-V2\x00\x01")

const chunkBytes = 1 << 20

var blobHashPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)

func blobAEAD(k []byte) (cipher.AEAD, error) {
	b, e := aes.NewCipher(k)
	if e != nil {
		return nil, e
	}
	return cipher.NewGCM(b)
}
func chunkAAD(i uint64) []byte { var b [8]byte; binary.BigEndian.PutUint64(b[:], i); return b[:] }
func encryptStream(k []byte, r io.Reader, w io.Writer) (string, int64, error) {
	a, e := blobAEAD(k)
	if e != nil {
		return "", 0, e
	}
	if _, e = w.Write(blobMagic); e != nil {
		return "", 0, e
	}
	h := sha256.New()
	buf := make([]byte, chunkBytes)
	var size int64
	var idx uint64
	for {
		n, er := io.ReadFull(r, buf)
		if er != nil && er != io.EOF && er != io.ErrUnexpectedEOF {
			return "", 0, er
		}
		if n > 0 {
			h.Write(buf[:n])
			size += int64(n)
			nonce := random(a.NonceSize())
			enc := a.Seal(nonce, nonce, buf[:n], chunkAAD(idx))
			var l [4]byte
			binary.BigEndian.PutUint32(l[:], uint32(len(enc)))
			if _, e = w.Write(l[:]); e != nil {
				return "", 0, e
			}
			if _, e = w.Write(enc); e != nil {
				return "", 0, e
			}
			idx++
		}
		if er != nil {
			break
		}
	}
	return hex.EncodeToString(h.Sum(nil)), size, nil
}
func decodeBlob(k []byte, path string, item Item, w io.Writer) error {
	f, e := os.Open(path)
	if e != nil {
		return e
	}
	defer f.Close()
	h := sha256.New()
	out := io.MultiWriter(w, h)
	var count int64
	prefix := make([]byte, len(blobMagic))
	n, e := io.ReadFull(f, prefix)
	if e == nil && bytes.Equal(prefix, blobMagic) {
		a, e := blobAEAD(k)
		if e != nil {
			return e
		}
		var idx uint64
		for {
			var l [4]byte
			_, e = io.ReadFull(f, l[:])
			if e == io.EOF {
				break
			}
			if e != nil {
				return e
			}
			length := binary.BigEndian.Uint32(l[:])
			if length > uint32(chunkBytes+a.NonceSize()+a.Overhead()) || length <= uint32(a.NonceSize()+a.Overhead()) {
				return errors.New("invalid encrypted chunk length")
			}
			enc := make([]byte, int(length))
			if _, e = io.ReadFull(f, enc); e != nil {
				return e
			}
			plain, e := a.Open(enc[a.NonceSize():a.NonceSize()], enc[:a.NonceSize()], enc[a.NonceSize():], chunkAAD(idx))
			if e != nil {
				return e
			}
			count += int64(len(plain))
			if count > item.Size {
				return errors.New("blob exceeds manifest length")
			}
			if _, e = out.Write(plain); e != nil {
				return e
			}
			idx++
		}
	} else {
		// Legacy v1 format was capped at 128 MiB; validate before allocating.
		if item.Size > 128<<20 || item.Size < 0 {
			return errors.New("invalid legacy blob size")
		}
		st, e := f.Stat()
		if e != nil {
			return e
		}
		if st.Size() != item.Size+28 {
			return errors.New("legacy blob size mismatch")
		}
		if _, e = f.Seek(0, 0); e != nil {
			return e
		}
		raw, e := io.ReadAll(f)
		if e != nil {
			return e
		}
		plain, e := unseal(k, raw)
		if e != nil {
			return e
		}
		count = int64(len(plain))
		if _, e = out.Write(plain); e != nil {
			return e
		}
		_ = n
	}
	if count != item.Size || hex.EncodeToString(h.Sum(nil)) != item.Blob {
		return errors.New("blob integrity mismatch")
	}
	return nil
}
func verifiedBlob(c Customer, p Point, k []byte, item Item) (string, error) {
	if !blobHashPattern.MatchString(item.Blob) || item.Size < 0 {
		return "", errors.New("invalid manifest blob")
	}
	last := errors.New("no available repository")
	for _, base := range []string{p.Root, p.Secondary} {
		if base == "" {
			continue
		}
		path := filepath.Join(repo(c, base), "blobs", item.Blob)
		if e := decodeBlob(k, path, item, io.Discard); e == nil {
			return path, nil
		} else {
			last = e
		}
	}
	return "", last
}
func copyFileAtomic(src, dest string) error {
	if e := os.MkdirAll(filepath.Dir(dest), 0700); e != nil {
		return e
	}
	f, e := os.CreateTemp(filepath.Dir(dest), ".tmp-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	defer f.Close()
	r, e := os.Open(src)
	if e != nil {
		return e
	}
	defer r.Close()
	if _, e = io.Copy(f, r); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	return os.Rename(f.Name(), dest)
}
func publishBlob(k []byte, src, dest string, item Item) error {
	if _, e := os.Stat(dest); e == nil {
		return decodeBlob(k, dest, item, io.Discard)
	} else if !os.IsNotExist(e) {
		return e
	}
	if e := copyFileAtomic(src, dest); e != nil {
		return e
	}
	if e := decodeBlob(k, dest, item, io.Discard); e != nil {
		return fmt.Errorf("new blob verification: %w", e)
	}
	return nil
}
func recordItem(m *Manifest, item Item) {
	m.Items = append(m.Items, item)
	m.Point.Bytes += item.Size
	m.Point.Count++
}
func put(c Customer, k []byte, name string, r io.Reader, m *Manifest) error {
	if c.Primary == "" {
		return errors.New("primary repository missing")
	}
	dir := filepath.Join(repo(c, c.Primary), "blobs")
	if e := os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	f, e := os.CreateTemp(dir, ".capture-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	defer f.Close()
	hash, size, e := encryptStream(k, r, f)
	if e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	item := Item{Name: name, Blob: hash, Size: size}
	if e = decodeBlob(k, f.Name(), item, io.Discard); e != nil {
		return e
	}
	dest := filepath.Join(dir, hash)
	if _, e = os.Stat(dest); os.IsNotExist(e) {
		if e = os.Rename(f.Name(), dest); e != nil {
			return e
		}
	} else if e != nil {
		return e
	} else if e = decodeBlob(k, dest, item, io.Discard); e != nil {
		return e
	}
	if c.Secondary != "" {
		if e = publishBlob(k, dest, filepath.Join(repo(c, c.Secondary), "blobs", hash), item); e != nil {
			return e
		}
	}
	recordItem(m, item)
	return nil
}
