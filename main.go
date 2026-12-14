package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	_ "embed"
	"encoding/base64"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed index.html
var ui []byte
var workloads = []string{"Exchange Online", "SharePoint", "OneDrive", "Microsoft Teams"}

type Customer struct {
	ID, Name, Domain, Tenant, Client, Primary, Secondary, Schedule, At string
	BackupType                                                         string
	Dedicated, Connected, Auto                                         bool
	Days, HistoryDays, ReportDays                                      int
	KeepForever, KeepFailures                                          bool
	Enabled                                                            []string
	Mailboxes                                                          []string
	Sites                                                              []string
	Users                                                              []string
	Teams                                                              []string
	Holds                                                              []Hold
	Points                                                             []Point
	Jobs                                                               []Job
	Audit                                                              []string
	LastRun                                                            string
}
type Hold struct {
	ID, Scope, Resource, Case, Reason, Created, Released string
	Active                                               bool
}
type Point struct {
	ID, Date, Service, Resource, Root, Secondary string
	Type, BaseID                                 string
	Reused, Downloaded                           int
	Count                                        int
	Bytes                                        int64
	Keep                                         bool
}
type Job struct {
	ID, Date, Service, Status, Error string
	Type                             string
	Reused, Downloaded               int
	Count                            int
	Bytes                            int64
	Seconds                          int
}
type Item struct {
	Name, Blob        string
	SourceID, Version string
	Size              int64
}
type Manifest struct {
	Point Point
	Items []Item
}
type Config struct {
	Customers []Customer
	Accounts  []Account
	Reports   []Report
	Mode      string
}
type Report struct {
	ID, Customer, Date, Type string
	Jobs                     []Job
}

var mu sync.Mutex
var cfg Config
var root string
var active = map[string]bool{}
var token string
var ident = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

func random(n int) []byte {
	b := make([]byte, n)
	if _, e := rand.Read(b); e != nil {
		panic(e)
	}
	return b
}
func id() string    { return hex.EncodeToString(random(16)) }
func stamp() string { return time.Now().UTC().Format(time.RFC3339) }
func atomic(path string, b []byte) error {
	if e := os.MkdirAll(filepath.Dir(path), 0700); e != nil {
		return e
	}
	f, e := os.CreateTemp(filepath.Dir(path), ".tmp-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if _, e = f.Write(b); e != nil {
		f.Close()
		return e
	}
	if e = f.Sync(); e != nil {
		f.Close()
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	return os.Rename(f.Name(), path)
}
func save() error {
	b, e := json.MarshalIndent(cfg, "", "  ")
	if e != nil {
		return e
	}
	return atomic(filepath.Join(root, "state.json"), b)
}
func customer(cid string) *Customer {
	for i := range cfg.Customers {
		if cfg.Customers[i].ID == cid {
			return &cfg.Customers[i]
		}
	}
	return nil
}
func audit(c *Customer, s string)         { c.Audit = append([]string{stamp() + " | " + s}, c.Audit...) }
func cred(c Customer, name string) string { return filepath.Join(root, "credentials", c.ID, name) }
func newCert(c Customer) error {
	if _, e := os.Stat(cred(c, "private.pem")); e == nil {
		return errors.New("certificate already exists; do not overwrite registered credential")
	}
	k, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		return e
	}
	sn, e := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if e != nil {
		return e
	}
	t := x509.Certificate{SerialNumber: sn, Subject: pkix.Name{CommonName: "MG365 Backup " + c.ID}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(1, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature, BasicConstraintsValid: true}
	der, e := x509.CreateCertificate(rand.Reader, &t, &t, &k.PublicKey, k)
	if e != nil {
		return e
	}
	if e = atomic(cred(c, "private.pem"), pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})); e != nil {
		return e
	}
	return atomic(cred(c, "public.cer"), der)
}
func b64(b []byte) string    { return base64.RawURLEncoding.EncodeToString(b) }
func jsonBytes(v any) []byte { b, _ := json.Marshal(v); return b }

var httpClient = &http.Client{Timeout: 10 * time.Minute, CheckRedirect: func(r *http.Request, via []*http.Request) error {
	if r.URL.Scheme != "https" || len(via) > 5 {
		return errors.New("unsafe redirect")
	}
	r.Header.Del("Authorization")
	return nil
}}

type Graph struct {
	c        Customer
	access   string
	expires  time.Time
	baseline *Manifest
	previous map[string]Item
}

func (g *Graph) auth(ctx context.Context) error {
	if time.Now().Before(g.expires) && g.access != "" {
		return nil
	}
	if !ident.MatchString(g.c.Tenant) || !ident.MatchString(g.c.Client) {
		return errors.New("tenant and application IDs must be GUIDs")
	}
	der, e := os.ReadFile(cred(g.c, "public.cer"))
	if e != nil {
		return e
	}
	kb, e := os.ReadFile(cred(g.c, "private.pem"))
	if e != nil {
		return e
	}
	p, _ := pem.Decode(kb)
	if p == nil {
		return errors.New("invalid private key")
	}
	k, e := x509.ParsePKCS1PrivateKey(p.Bytes)
	if e != nil {
		return e
	}
	cert, e := x509.ParseCertificate(der)
	if e != nil || time.Now().After(cert.NotAfter) {
		return errors.New("invalid or expired certificate")
	}
	endpoint := "https://login.microsoftonline.com/" + g.c.Tenant + "/oauth2/v2.0/token"
	thumb := sha256.Sum256(der)
	n := time.Now().Unix()
	jwt := b64(jsonBytes(map[string]any{"alg": "PS256", "typ": "JWT", "x5t#S256": b64(thumb[:])})) + "." + b64(jsonBytes(map[string]any{"aud": endpoint, "iss": g.c.Client, "sub": g.c.Client, "jti": id(), "iat": n, "nbf": n - 60, "exp": n + 300}))
	digest := sha256.Sum256([]byte(jwt))
	sig, e := rsa.SignPSS(rand.Reader, k, crypto.SHA256, digest[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	if e != nil {
		return e
	}
	f := url.Values{"client_id": {g.c.Client}, "scope": {"https://graph.microsoft.com/.default"}, "grant_type": {"client_credentials"}, "client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}, "client_assertion": {jwt + "." + b64(sig)}}
	req, e := http.NewRequestWithContext(ctx, "POST", endpoint, strings.NewReader(f.Encode()))
	if e != nil {
		return e
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r, e := httpClient.Do(req)
	if e != nil {
		return e
	}
	defer r.Body.Close()
	var v struct {
		Access  string `json:"access_token"`
		Expires int    `json:"expires_in"`
		Error   string `json:"error"`
	}
	if e = json.NewDecoder(io.LimitReader(r.Body, 2<<20)).Decode(&v); e != nil {
		return e
	}
	if r.StatusCode != 200 || v.Access == "" {
		return fmt.Errorf("Microsoft authentication HTTP %d: %s", r.StatusCode, v.Error)
	}
	g.access = v.Access
	g.expires = time.Now().Add(time.Duration(v.Expires-120) * time.Second)
	return nil
}
func (g *Graph) get(ctx context.Context, path string) (io.ReadCloser, error) {
	if strings.HasPrefix(path, "/") {
		path = "https://graph.microsoft.com/v1.0" + path
	}
	u, e := url.Parse(path)
	if e != nil || u.Scheme != "https" || u.Host != "graph.microsoft.com" || !strings.HasPrefix(u.Path, "/v1.0/") {
		return nil, errors.New("invalid Graph endpoint")
	}
	for attempt := 0; attempt < 5; attempt++ {
		if e = g.auth(ctx); e != nil {
			return nil, e
		}
		req, e := http.NewRequestWithContext(ctx, "GET", path, nil)
		if e != nil {
			return nil, e
		}
		req.Header.Set("Authorization", "Bearer "+g.access)
		req.Header.Set("Prefer", `IdType="ImmutableId"`)
		r, e := httpClient.Do(req)
		if e != nil {
			return nil, e
		}
		if r.StatusCode >= 200 && r.StatusCode < 300 {
			return r.Body, nil
		}
		r.Body.Close()
		if r.StatusCode == 401 && attempt == 0 {
			g.expires = time.Time{}
			continue
		}
		if r.StatusCode == 429 || r.StatusCode == 503 || r.StatusCode == 504 {
			wait := 1 << attempt
			if x, e := strconv.Atoi(r.Header.Get("Retry-After")); e == nil && x > wait {
				wait = x
			}
			if wait > 300 {
				return nil, errors.New("Graph throttled; retry later")
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(time.Duration(wait) * time.Second):
			}
			continue
		}
		return nil, fmt.Errorf("Graph HTTP %d (%s)", r.StatusCode, u.Path)
	}
	return nil, errors.New("Graph retry limit reached")
}

type Obj map[string]any

func str(o Obj, k string) string { v, _ := o[k].(string); return v }
func (g *Graph) each(ctx context.Context, path string, fn func(Obj) error) error {
	seen := map[string]bool{}
	for path != "" {
		if seen[path] {
			return errors.New("repeated Graph pagination link")
		}
		seen[path] = true
		r, e := g.get(ctx, path)
		if e != nil {
			return e
		}
		var p struct {
			Value []Obj  `json:"value"`
			Next  string `json:"@odata.nextLink"`
		}
		e = json.NewDecoder(io.LimitReader(r, 64<<20)).Decode(&p)
		r.Close()
		if e != nil {
			return e
		}
		if p.Value == nil {
			return errors.New("invalid Graph collection")
		}
		for _, o := range p.Value {
			if e = fn(o); e != nil {
				return e
			}
		}
		path = p.Next
	}
	return nil
}
func seg(s string) string { return url.PathEscape(s) }
func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 32 || strings.ContainsRune(`<>:"/\|?*`, r) {
			return '_'
		}
		return r
	}, s)
	s = strings.Trim(s, " .")
	if s == "" {
		s = "item"
	}
	if len(s) > 90 {
		s = string([]rune(s)[:min(40, len([]rune(s)))])
	}
	return "_" + s
}
func reservedName(s string) bool {
	base := strings.ToUpper(strings.Split(s, ".")[0])
	return base == "CON" || base == "PRN" || base == "AUX" || base == "NUL" || (len(base) == 4 && (strings.HasPrefix(base, "COM") || strings.HasPrefix(base, "LPT")) && base[3] >= '0' && base[3] <= '9')
}
func fileName(s string) string {
	if reservedName(s) || s == "" || s == "." || s == ".." || strings.ContainsAny(s, `<>:"/\|?*`) || strings.Trim(s, " .") != s {
		return clean(s)
	}
	return s
}
func repo(c Customer, base string) string { return filepath.Join(base, "MG365-"+c.ID) }
func key(c Customer) ([]byte, error) {
	p := cred(c, "data.key")
	b, e := os.ReadFile(p)
	if e == nil {
		if len(b) != 32 {
			return nil, errors.New("invalid repository key")
		}
		return b, nil
	}
	return nil, e
}
func seal(k, plain []byte) ([]byte, error) {
	b, e := aes.NewCipher(k)
	if e != nil {
		return nil, e
	}
	a, e := cipher.NewGCM(b)
	if e != nil {
		return nil, e
	}
	nonce := random(a.NonceSize())
	return a.Seal(nonce, nonce, plain, nil), nil
}
func unseal(k, raw []byte) ([]byte, error) {
	b, e := aes.NewCipher(k)
	if e != nil {
		return nil, e
	}
	a, e := cipher.NewGCM(b)
	if e != nil {
		return nil, e
	}
	if len(raw) < a.NonceSize() {
		return nil, errors.New("truncated encrypted blob")
	}
	return a.Open(nil, raw[:a.NonceSize()], raw[a.NonceSize():], nil)
}

const maxItem = 128 << 20

func put(c Customer, k []byte, name string, r io.Reader, m *Manifest) error {
	b, e := io.ReadAll(io.LimitReader(r, maxItem+1))
	if e != nil {
		return e
	}
	if len(b) > maxItem {
		return errors.New("item exceeds 128 MiB preview limit: " + name)
	}
	h := sha256.Sum256(b)
	hash := hex.EncodeToString(h[:])
	enc, e := seal(k, b)
	if e != nil {
		return e
	}
	for _, base := range []string{c.Primary, c.Secondary} {
		if base == "" {
			continue
		}
		p := filepath.Join(repo(c, base), "blobs", hash)
		old, e := os.ReadFile(p)
		if e == nil {
			plain, er := unseal(k, old)
			if er != nil || sha256.Sum256(plain) != h {
				return errors.New("existing blob failed integrity check")
			}
		} else if os.IsNotExist(e) {
			if e = atomic(p, enc); e != nil {
				return e
			}
		} else {
			return e
		}
	}
	m.Items = append(m.Items, Item{Name: name, Blob: hash, Size: int64(len(b))})
	m.Point.Bytes += int64(len(b))
	m.Point.Count++
	return nil
}
func pull(ctx context.Context, g *Graph, k []byte, path, name string, m *Manifest) error {
	r, e := g.get(ctx, path)
	if e != nil {
		return e
	}
	defer r.Close()
	return put(g.c, k, name, r, m)
}
func putObj(g *Graph, k []byte, o Obj, name string, m *Manifest) error {
	return put(g.c, k, name, bytes.NewReader(jsonBytes(o)), m)
}
func walkDrive(ctx context.Context, g *Graph, k []byte, drive, folder, prefix string, m *Manifest, depth int) error {
	if depth > 100 {
		return errors.New("folder nesting limit exceeded")
	}
	return g.each(ctx, "/drives/"+seg(drive)+"/"+folder+"/children?$select=id,name,file,folder,package,eTag", func(o Obj) error {
		item := str(o, "id")
		name := prefix + "/" + fileName(str(o, "name"))
		if item == "" {
			return errors.New("missing drive item ID")
		}
		if o["folder"] != nil {
			return walkDrive(ctx, g, k, drive, "items/"+seg(item), name, m, depth+1)
		}
		if o["file"] == nil {
			return fmt.Errorf("unsupported drive item %s", name)
		}
		path := "/drives/" + seg(drive) + "/items/" + seg(item) + "/content"
		return pullVersion(ctx, g, k, path, name, path, str(o, "eTag"), m)
	})
}
func chosen(list []string, fn func(string) error) error {
	if len(list) == 0 {
		return errors.New("no resources selected; discover or enter IDs first")
	}
	var errs []string
	for _, x := range list {
		if e := fn(x); e != nil {
			errs = append(errs, e.Error())
			if len(errs) >= 10 {
				break
			}
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}
func shortHash(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:8]) }
func backupResource(ctx context.Context, g *Graph, k []byte, service, resource string, m *Manifest) error {
	switch service {
	case "Exchange Online":
		base := "/users/" + seg(resource)
		if e := g.each(ctx, base+"/messages?$select=id,parentFolderId,subject,receivedDateTime,changeKey", func(o Obj) error {
			p := base + "/messages/" + seg(str(o, "id"))
			name := "mail/" + clean(str(o, "parentFolderId")) + "/" + clean(str(o, "subject")) + "-" + shortHash(str(o, "id"))
			if e := putObj(g, k, o, name+".json", m); e != nil {
				return e
			}
			return pullVersion(ctx, g, k, p+"/$value", name+".eml", p, str(o, "changeKey"), m)
		}); e != nil {
			return e
		}
		for _, kind := range []string{"calendar/events", "contacts"} {
			if e := g.each(ctx, base+"/"+kind, func(o Obj) error { return putObj(g, k, o, kind+"/"+clean(str(o, "id"))+".json", m) }); e != nil {
				return e
			}
		}
		return g.each(ctx, base+"/mailFolders?includeHiddenFolders=true", func(o Obj) error { return putObj(g, k, o, "folders/"+clean(str(o, "id"))+".json", m) })
	case "OneDrive":
		return g.each(ctx, "/users/"+seg(resource)+"/drives", func(o Obj) error {
			return walkDrive(ctx, g, k, str(o, "id"), "root", fileName(str(o, "name"))+"-"+shortHash(str(o, "id")), m, 0)
		})
	case "SharePoint":
		base := "/sites/" + seg(resource)
		if e := g.each(ctx, base+"/drives", func(o Obj) error {
			return walkDrive(ctx, g, k, str(o, "id"), "root", fileName(str(o, "name"))+"-"+shortHash(str(o, "id")), m, 0)
		}); e != nil {
			return e
		}
		return g.each(ctx, base+"/lists?$select=id,displayName,list", func(o Obj) error {
			if l, ok := o["list"].(map[string]any); ok && l["template"] == "documentLibrary" {
				return nil
			}
			lid := str(o, "id")
			return g.each(ctx, base+"/lists/"+seg(lid)+"/items?$expand=fields", func(item Obj) error {
				return putObj(g, k, item, "lists/"+clean(lid)+"/"+clean(str(item, "id"))+".json", m)
			})
		})
	case "Microsoft Teams":
		base := "/teams/" + seg(resource)
		return g.each(ctx, base+"/channels", func(o Obj) error {
			cid := str(o, "id")
			p := base + "/channels/" + seg(cid)
			prefix := "channels/" + clean(cid)
			if e := putObj(g, k, o, prefix+"/channel.json", m); e != nil {
				return e
			}
			if e := g.each(ctx, p+"/messages", func(msg Obj) error {
				mid := str(msg, "id")
				if e := putObj(g, k, msg, prefix+"/messages/"+clean(mid)+".json", m); e != nil {
					return e
				}
				return g.each(ctx, p+"/messages/"+seg(mid)+"/replies", func(reply Obj) error {
					return putObj(g, k, reply, prefix+"/replies/"+clean(mid)+"/"+clean(str(reply, "id"))+".json", m)
				})
			}); e != nil {
				return e
			}
			r, e := g.get(ctx, p+"/filesFolder")
			if e != nil {
				return e
			}
			var folder Obj
			e = json.NewDecoder(r).Decode(&folder)
			r.Close()
			if e != nil {
				return e
			}
			pr, ok := folder["parentReference"].(map[string]any)
			if !ok {
				return errors.New("missing Teams drive reference")
			}
			return walkDrive(ctx, g, k, str(pr, "driveId"), "items/"+seg(str(folder, "id")), prefix+"/files", m, 0)
		})
	}
	return errors.New("unknown workload")
}
func resources(c Customer, s string) []string {
	switch s {
	case workloads[0]:
		return c.Mailboxes
	case workloads[1]:
		return c.Sites
	case workloads[2]:
		return c.Users
	case workloads[3]:
		return c.Teams
	}
	return nil
}
func saveManifest(c Customer, k []byte, m Manifest) error {
	raw, e := seal(k, jsonBytes(m))
	if e != nil {
		return e
	}
	for _, base := range []string{c.Secondary, c.Primary} {
		if base == "" {
			continue
		}
		if e = atomic(filepath.Join(repo(c, base), "points", m.Point.ID+".enc"), raw); e != nil {
			return e
		}
	}
	return nil
}
func runBackup(cid string, selected string, requested string) {
	mu.Lock()
	cptr := customer(cid)
	if cptr == nil || active[cid] || (!cptr.Connected && requested != "Synthetic full") {
		mu.Unlock()
		return
	}
	c := *cptr
	if requested == "" {
		requested = defaultType(c.BackupType)
	}
	active[cid] = true
	mu.Unlock()
	defer func() { mu.Lock(); delete(active, cid); mu.Unlock() }()
	ctx, cancel := context.WithTimeout(context.Background(), 24*time.Hour)
	defer cancel()
	g := Graph{c: c}
	k, keyErr := key(c)
	for _, s := range c.Enabled {
		if selected != "" && s != selected {
			continue
		}
		start := time.Now()
		j := Job{ID: id(), Date: stamp(), Service: s, Status: "Success", Type: requested}
		var points []Point
		var e error
		if keyErr != nil {
			e = keyErr
		} else if c.Primary == "" {
			e = errors.New("primary repository not configured")
		} else {
			e = chosen(resources(c, s), func(r string) error {
				m := Manifest{Point: Point{ID: id(), Date: stamp(), Service: s, Resource: r, Root: c.Primary, Secondary: c.Secondary, Type: requested}}
				if er := capturePoint(ctx, &g, k, c, requested, &m); er != nil {
					return er
				}
				if er := saveManifest(c, k, m); er != nil {
					return er
				}
				points = append(points, m.Point)
				j.Count += m.Point.Count
				j.Bytes += m.Point.Bytes
				j.Reused += m.Point.Reused
				j.Downloaded += m.Point.Downloaded
				if j.Type != m.Point.Type {
					j.Type = requested + " (includes full fallback)"
				}
				return nil
			})
		}
		if e != nil {
			j.Status = "Failed"
			if len(points) > 0 {
				j.Status = "Warning"
			}
			j.Error = e.Error()
		}
		j.Seconds = int(time.Since(start).Seconds())
		mu.Lock()
		cp := customer(cid)
		if cp != nil {
			cp.Points = append(points, cp.Points...)
			cp.Jobs = append([]Job{j}, cp.Jobs...)
			audit(cp, s+": "+j.Status)
			if e = save(); e != nil {
				log.Print("CRITICAL state save: ", e)
			}
		}
		mu.Unlock()
	}
	mu.Lock()
	if cp := customer(cid); cp != nil {
		cp.LastRun = stamp()
		if e := save(); e != nil {
			log.Print(e)
		}
	}
	mu.Unlock()
}
func isHeld(c Customer, p Point) bool {
	for _, h := range c.Holds {
		if h.Active && (h.Scope == "Entire organization" || (h.Scope == p.Service && (h.Resource == "" || strings.EqualFold(h.Resource, p.Resource)))) {
			return true
		}
	}
	return false
}
func readManifest(c Customer, p Point) (Manifest, error) {
	var m Manifest
	k, e := key(c)
	if e != nil {
		return m, e
	}
	last := errors.New("no manifest available")
	for _, base := range []string{p.Root, p.Secondary} {
		if base == "" {
			continue
		}
		b, e := os.ReadFile(filepath.Join(repo(c, base), "points", p.ID+".enc"))
		if e == nil {
			var plain []byte
			plain, e = unseal(k, b)
			if e == nil {
				e = json.Unmarshal(plain, &m)
				if e == nil && m.Point.ID == p.ID && m.Point.Resource == p.Resource && m.Point.Service == p.Service {
					return m, nil
				}
				if e == nil {
					e = errors.New("manifest mismatch")
				}
			}
		}
		last = e
	}
	return Manifest{}, last
}
func readItem(c Customer, p Point, item Item) ([]byte, error) {
	if !regexp.MustCompile(`^[a-f0-9]{64}$`).MatchString(item.Blob) {
		return nil, errors.New("invalid blob hash")
	}
	k, e := key(c)
	if e != nil {
		return nil, e
	}
	var last error = errors.New("no repository available")
	for _, base := range []string{p.Root, p.Secondary} {
		if base == "" {
			continue
		}
		b, e := os.ReadFile(filepath.Join(repo(c, base), "blobs", item.Blob))
		if e == nil {
			var plain []byte
			plain, e = unseal(k, b)
			if e == nil {
				h := sha256.Sum256(plain)
				if hex.EncodeToString(h[:]) == item.Blob && int64(len(plain)) == item.Size {
					return plain, nil
				}
				e = errors.New("integrity mismatch")
			}
		}
		last = e
	}
	return nil, last
}
func restoreZip(c Customer, p Point, w io.Writer) error { return restoreSelected(c, p, nil, w) }
func restoreSelected(c Customer, p Point, indices []int, w io.Writer) error {
	m, e := readManifest(c, p)
	if e != nil {
		return e
	}
	if len(indices) > 0 {
		selected := []Item{}
		seen := map[int]bool{}
		for _, i := range indices {
			if i < 0 || i >= len(m.Items) {
				return errors.New("invalid item selection")
			}
			if !seen[i] {
				selected = append(selected, m.Items[i])
				seen[i] = true
			}
		}
		m.Items = selected
	}
	z := zip.NewWriter(w)
	used := map[string]int{}
	for _, item := range m.Items {
		if len(item.Blob) != 64 || !regexp.MustCompile(`^[a-f0-9]{64}$`).MatchString(item.Blob) {
			return errors.New("invalid blob hash")
		}
		plain, err := readItem(c, p, item)
		if err != nil {
			return err
		}
		name := item.Name
		baseName := name
		for i := 2; used[strings.ToLower(name)] > 0; i++ {
			ext := filepath.Ext(baseName)
			name = fmt.Sprintf("%s_%d%s", strings.TrimSuffix(baseName, ext), i, ext)
		}
		used[strings.ToLower(name)] = 1
		if !safeArchivePath(name) {
			return errors.New("unsafe archive path")
		}
		f, e := z.Create(name)
		if e != nil {
			return e
		}
		if _, e = f.Write(plain); e != nil {
			return e
		}
	}
	return z.Close()
}
func schedule() {
	for range time.NewTicker(time.Minute).C {
		mu.Lock()
		var due []string
		for _, c := range cfg.Customers {
			if !c.Connected || active[c.ID] || c.Schedule == "Manual" || len(c.Enabled) == 0 {
				continue
			}
			last, _ := time.Parse(time.RFC3339, c.LastRun)
			elapsed := time.Since(last)
			switch c.Schedule {
			case "Hourly":
				if elapsed >= time.Hour {
					due = append(due, c.ID)
				}
			case "Every 4 hours":
				if elapsed >= 4*time.Hour {
					due = append(due, c.ID)
				}
			case "Daily":
				if time.Now().Format("15:04") >= c.At && last.Local().Format("2006-01-02") != time.Now().Format("2006-01-02") {
					due = append(due, c.ID)
				}
			}
		}
		mu.Unlock()
		for _, cid := range due {
			go runBackup(cid, "", "")
		}
	}
}

type Request struct {
	Action, ID, Value, Scope, Resource, Case, Reason, Type, Point, Range string
	Customer                                                             Customer
	Days                                                                 int
	All                                                                  bool
	Approval                                                             bool
	Account                                                              Account
	Items                                                                []int
}

func api(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	if r.Method != "POST" || r.Header.Get("X-MG-Request") != "1" {
		http.Error(w, "Unauthorized", 401)
		return
	}
	var a Request
	if e := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20)).Decode(&a); e != nil {
		http.Error(w, "Invalid request", 400)
		return
	}
	fail := func(e error) { w.WriteHeader(400); json.NewEncoder(w).Encode(map[string]string{"error": e.Error()}) }
	out := func(v any) { json.NewEncoder(w).Encode(v) }
	mu.Lock()
	defer mu.Unlock()
	actor := current(r)
	if !authorize(actor, a) {
		w.WriteHeader(403)
		out(map[string]string{"error": "Access denied or password change required"})
		return
	}
	if a.Action == "userSave" || a.Action == "userDelete" {
		if e := manageAccount(a); e != nil {
			fail(e)
			return
		}
		out(true)
		return
	}
	c := customer(a.ID)
	if a.Action == "state" {
		var visible []Customer
		var reps []Report
		var ac []Account
		act := map[string]bool{}
		for _, x := range cfg.Customers {
			if !customerAllowed(actor, x.ID) {
				continue
			}
			if !actor.Admin {
				if !permitted(actor, "Microsoft 365 Connections", false) {
					x.Tenant = ""
					x.Client = ""
				}
				if !permitted(actor, "Storage & Repositories", false) {
					x.Primary = ""
					x.Secondary = ""
				}
				if !permitted(actor, "Compliance & Audit", false) {
					x.Audit = nil
				}
				if !permitted(actor, "Backup History & Reporting", false) && !permitted(actor, "Backup Jobs", false) {
					x.Jobs = nil
				}
				if !permitted(actor, "Restore Center", false) && !permitted(actor, "Backup File Explorer", false) && !permitted(actor, "Retention & Legal Hold", false) {
					x.Points = nil
				} else {
					x.Points = append([]Point(nil), x.Points...)
					if !permitted(actor, "Protected records", false) {
						filtered := []Point{}
						for _, p := range x.Points {
							if !isHeld(x, p) {
								filtered = append(filtered, p)
							}
						}
						x.Points = filtered
					}
					for i := range x.Points {
						x.Points[i].Root = ""
						x.Points[i].Secondary = ""
					}
				}
				if !permitted(actor, "Retention & Legal Hold", false) {
					x.Holds = nil
				}
				for i, w := range workloads {
					if !permitted(actor, w, false) {
						switch i {
						case 0:
							x.Mailboxes = nil
						case 1:
							x.Sites = nil
						case 2:
							x.Users = nil
						case 3:
							x.Teams = nil
						}
					}
				}
			}
			visible = append(visible, x)
			act[x.ID] = active[x.ID]
		}
		if actor.Admin {
			reps = cfg.Reports
			ac = publicAccounts()
		}
		out(map[string]any{"customers": visible, "reports": reps, "active": act, "mode": cfg.Mode, "accounts": ac})
		return
	}
	if a.Action == "add" {
		n := a.Customer
		if strings.TrimSpace(n.Name) == "" || strings.TrimSpace(n.Domain) == "" {
			fail(errors.New("customer name and domain required"))
			return
		}
		n = Customer{ID: id(), Name: n.Name, Domain: n.Domain, Days: 365, HistoryDays: 2555, ReportDays: 2555, Schedule: "Manual", At: "23:00", Enabled: append([]string(nil), workloads...), KeepFailures: true}
		if e := atomic(cred(n, "data.key"), random(32)); e != nil {
			fail(e)
			return
		}
		cfg.Customers = append(cfg.Customers, n)
		if e := save(); e != nil {
			cfg.Customers = cfg.Customers[:len(cfg.Customers)-1]
			fail(e)
			return
		}
		out(n)
		return
	}
	if a.Action == "mode" {
		if a.Value != "Single Business" && a.Value != "MSP / Multi-Customer" {
			fail(errors.New("invalid mode"))
			return
		}
		cfg.Mode = a.Value
		if e := save(); e != nil {
			fail(e)
			return
		}
		out(true)
		return
	}
	if c == nil {
		fail(errors.New("select a customer"))
		return
	}
	if active[c.ID] && map[string]bool{"connection": true, "certificate": true, "storage": true, "resources": true, "disconnect": true, "schedule": true}[a.Action] {
		fail(errors.New("wait for current backup to finish before changing configuration"))
		return
	}
	switch a.Action {
	case "connection":
		if !ident.MatchString(a.Customer.Tenant) || !ident.MatchString(a.Customer.Client) {
			fail(errors.New("enter valid GUIDs"))
			return
		}
		if c.Tenant != "" && (!strings.EqualFold(c.Tenant, a.Customer.Tenant) || !strings.EqualFold(c.Client, a.Customer.Client)) && len(c.Points) > 0 {
			fail(errors.New("create a separate customer for a different tenant/application"))
			return
		}
		c.Tenant = a.Customer.Tenant
		c.Client = a.Customer.Client
		c.Connected = false
		audit(c, "Connection settings changed; test required")
	case "certificate":
		if e := newCert(*c); e != nil {
			fail(e)
			return
		}
		audit(c, "Certificate generated")
	case "public":
		b, e := os.ReadFile(cred(*c, "public.cer"))
		if e != nil {
			fail(e)
			return
		}
		w.Header().Set("Content-Type", "application/pkix-cert")
		w.Header().Set("Content-Disposition", `attachment; filename="MG365-public.cer"`)
		w.Write(b)
		return
	case "test", "discover":
		cc := *c
		mu.Unlock()
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
		g := Graph{c: cc}
		e := g.auth(ctx)
		results := map[string][]Obj{}
		if e == nil {
			if a.Action == "test" {
				e = g.each(ctx, "/users?$select=id,userPrincipalName&$top=1", func(o Obj) error { results["Users"] = append(results["Users"], o); return nil })
			} else {
				paths := map[string]string{"Users": "/users?$select=id,userPrincipalName,displayName", "Sites": "/sites/getAllSites?$select=id,displayName,webUrl", "Teams": "/teams?$select=id,displayName"}
				for name, p := range paths {
					if name == "Sites" && !contains(cc.Enabled, "SharePoint") {
						continue
					}
					if name == "Teams" && !contains(cc.Enabled, "Microsoft Teams") {
						continue
					}
					er := g.each(ctx, p, func(o Obj) error { results[name] = append(results[name], o); return nil })
					if er != nil {
						e = er
						break
					}
				}
			}
		}
		cancel()
		mu.Lock()
		if e != nil {
			fail(e)
			return
		}
		c = customer(a.ID)
		if c == nil || c.Tenant != cc.Tenant || c.Client != cc.Client {
			fail(errors.New("configuration changed"))
			return
		}
		if a.Action == "test" {
			c.Connected = true
			audit(c, "Token and user discovery verified; workload access tested during backup")
			if e = save(); e != nil {
				fail(e)
				return
			}
		}
		out(results)
		return
	case "disconnect":
		c.Connected = false
		audit(c, "Connection disabled locally; revoke Entra consent separately")
	case "storage":
		n := a.Customer
		if !filepath.IsAbs(n.Primary) || n.Secondary != "" && !filepath.IsAbs(n.Secondary) {
			fail(errors.New("enter absolute local or UNC paths"))
			return
		}
		if n.Secondary != "" && pathsOverlap(n.Primary, n.Secondary) {
			fail(errors.New("primary and secondary must differ"))
			return
		}
		for _, other := range cfg.Customers {
			if other.ID != c.ID && (n.Dedicated || other.Dedicated) && (pathsOverlap(n.Primary, other.Primary) || pathsOverlap(n.Primary, other.Secondary) || pathsOverlap(n.Secondary, other.Primary) || pathsOverlap(n.Secondary, other.Secondary)) {
				fail(errors.New("dedicated repository path conflict"))
				return
			}
		}
		for _, p := range []string{n.Primary, n.Secondary} {
			if p == "" {
				continue
			}
			st, e := os.Stat(p)
			if e != nil || !st.IsDir() {
				fail(errors.New("repository folder must already exist and be accessible: " + p))
				return
			}
			f, e := os.CreateTemp(p, ".mg365-test-")
			if e != nil {
				fail(e)
				return
			}
			f.Close()
			os.Remove(f.Name())
		}
		c.Primary = filepath.Clean(n.Primary)
		c.Secondary = n.Secondary
		c.Dedicated = n.Dedicated
		audit(c, "Storage assignment changed; prior recovery points retain original paths")
	case "resources":
		n := a.Customer
		for _, s := range n.Enabled {
			if !contains(workloads, s) {
				fail(errors.New("unknown workload"))
				return
			}
		}
		c.Enabled = n.Enabled
		c.Mailboxes = unique(n.Mailboxes)
		c.Sites = unique(n.Sites)
		c.Users = unique(n.Users)
		c.Teams = unique(n.Teams)
		audit(c, "Selected resources updated")
	case "schedule":
		n := a.Customer
		if !contains([]string{"Manual", "Hourly", "Every 4 hours", "Daily"}, n.Schedule) {
			fail(errors.New("invalid schedule"))
			return
		}
		if _, e := time.Parse("15:04", n.At); e != nil {
			fail(e)
			return
		}
		if n.BackupType != "" && !contains([]string{"Full", "Incremental", "Differential"}, n.BackupType) {
			fail(errors.New("invalid scheduled backup type"))
			return
		}
		c.BackupType = defaultType(n.BackupType)
		c.Schedule = n.Schedule
		c.At = n.At
		audit(c, "Schedule updated")
	case "run":
		if a.Type == "" {
			a.Type = defaultType(c.BackupType)
		}
		if !contains([]string{"Full", "Incremental", "Differential", "Synthetic full"}, a.Type) {
			fail(errors.New("invalid backup type"))
			return
		}
		if (!c.Connected && a.Type != "Synthetic full") || c.Primary == "" || len(c.Enabled) == 0 || active[c.ID] || a.Value != "" && !contains(c.Enabled, a.Value) {
			fail(errors.New("connect tenant, configure storage and resources; check active jobs"))
			return
		}
		go runBackup(c.ID, a.Value, a.Type)
		out(true)
		return
	case "retention":
		n := a.Customer
		if n.Days < 1 || n.HistoryDays < 1 || n.ReportDays < 1 {
			fail(errors.New("retention must be positive"))
			return
		}
		c.Days = n.Days
		c.KeepForever = n.KeepForever
		c.HistoryDays = n.HistoryDays
		c.ReportDays = n.ReportDays
		c.KeepFailures = n.KeepFailures
		audit(c, "Retention preferences updated; automatic deletion disabled in preview")
	case "pin":
		found := false
		for i := range c.Points {
			if c.Points[i].ID == a.Point {
				c.Points[i].Keep = !c.Points[i].Keep
				found = true
				audit(c, "Recovery point protection changed: "+a.Point)
			}
		}
		if !found {
			fail(errors.New("unknown recovery point"))
			return
		}
	case "hold":
		if (!contains(workloads, a.Scope) && a.Scope != "Entire organization") || strings.TrimSpace(a.Case) == "" || strings.TrimSpace(a.Reason) == "" {
			fail(errors.New("scope, case and reason required"))
			return
		}
		c.Holds = append(c.Holds, Hold{ID: id(), Scope: a.Scope, Resource: strings.TrimSpace(a.Resource), Case: a.Case, Reason: a.Reason, Created: stamp(), Active: true})
		audit(c, "Backup-side preservation hold created: "+a.Case)
	case "release":
		if strings.TrimSpace(a.Reason) == "" || !a.Approval {
			fail(errors.New("release reason and authorization acknowledgement required"))
			return
		}
		found := false
		for i := range c.Holds {
			if c.Holds[i].ID == a.Point && c.Holds[i].Active {
				c.Holds[i].Active = false
				c.Holds[i].Released = stamp()
				audit(c, "Hold released (single local admin): "+c.Holds[i].Case+" / "+a.Reason)
				found = true
			}
		}
		if !found {
			fail(errors.New("hold not found"))
			return
		}
	case "browse", "export", "download", "restore":
		var p Point
		for _, q := range c.Points {
			if q.ID == a.Point {
				p = q
				break
			}
		}
		if p.ID == "" {
			fail(errors.New("recovery point not found"))
			return
		}
		cc := *c
		if isHeld(cc, p) && !actor.Admin && !permitted(actor, "Protected records", false) {
			fail(errors.New("protected records permission required"))
			return
		}
		if a.Action == "browse" {
			m, e := readManifest(cc, p)
			if e != nil {
				fail(e)
				return
			}
			out(m.Items)
			return
		}
		if a.Action == "download" {
			m, e := readManifest(cc, p)
			if e != nil {
				fail(e)
				return
			}
			if len(a.Items) != 1 || a.Items[0] < 0 || a.Items[0] >= len(m.Items) {
				fail(errors.New("select one item"))
				return
			}
			item := m.Items[a.Items[0]]
			plain, e := readItem(cc, p, item)
			if e != nil {
				fail(e)
				return
			}
			audit(c, "File exported by "+actor.Name+": "+p.ID+" / "+item.Name)
			if e = save(); e != nil {
				fail(e)
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Disposition", "attachment; filename*=UTF-8''"+url.PathEscape(filepath.Base(item.Name)))
			w.Write(plain)
			return
		}
		if a.Action == "export" && len(a.Items) == 0 {
			fail(errors.New("select items to export"))
			return
		}
		actorName := actor.Name
		mu.Unlock()
		f, e := os.CreateTemp(root, "restore-*.zip")
		if e == nil {
			defer os.Remove(f.Name())
			e = restoreSelected(cc, p, a.Items, f)
			if e == nil {
				_, e = f.Seek(0, 0)
			}
			if e == nil {
				w.Header().Set("Content-Type", "application/zip")
				w.Header().Set("Content-Disposition", `attachment; filename="MG365-restore.zip"`)
				_, e = io.Copy(w, f)
			}
			f.Close()
		}
		mu.Lock()
		if e != nil {
			fail(e)
			return
		}
		audit(customer(a.ID), "Recovery ZIP exported by "+actorName+": "+p.ID)
		if e = save(); e != nil {
			log.Print(e)
		}
		return
	case "report":
		n := Report{ID: id(), Date: stamp(), Customer: c.Name, Type: a.Type}
		list := []Customer{*c}
		if a.All {
			list = cfg.Customers
			n.Customer = "All customers"
		}
		if a.Days < 1 {
			a.Days = 30
		}
		cut := time.Now().AddDate(0, 0, -a.Days)
		for _, x := range list {
			for _, j := range x.Jobs {
				t, _ := time.Parse(time.RFC3339, j.Date)
				if t.Before(cut) || a.Type == "Backup failure report" && j.Status == "Success" || a.Type == "Mailbox backup report" && j.Service != workloads[0] {
					continue
				}
				j.Service = x.Name + " | " + j.Service
				n.Jobs = append(n.Jobs, j)
			}
		}
		cfg.Reports = append([]Report{n}, cfg.Reports...)
		if e := save(); e != nil {
			fail(e)
			return
		}
		out(n)
		return
	case "csv":
		var rep *Report
		for i := range cfg.Reports {
			if cfg.Reports[i].ID == a.Point {
				rep = &cfg.Reports[i]
			}
		}
		if rep == nil {
			fail(errors.New("report not found"))
			return
		}
		w.Header().Set("Content-Type", "text/csv")
		w.Header().Set("Content-Disposition", `attachment; filename="MG365-report.csv"`)
		cw := csv.NewWriter(w)
		cw.Write([]string{"Date", "Customer / workload", "Type", "Status", "Items", "Reused", "Downloaded", "Bytes", "Seconds", "Error"})
		for _, j := range rep.Jobs {
			cw.Write([]string{j.Date, csvSafe(j.Service), csvSafe(j.Type), j.Status, strconv.Itoa(j.Count), strconv.Itoa(j.Reused), strconv.Itoa(j.Downloaded), strconv.FormatInt(j.Bytes, 10), strconv.Itoa(j.Seconds), csvSafe(j.Error)})
		}
		cw.Flush()
		return
	default:
		fail(errors.New("unsupported action"))
		return
	}
	if e := save(); e != nil {
		fail(e)
		return
	}
	out(true)
}
func safeArchivePath(name string) bool {
	if name == "" || strings.ContainsAny(name, `\:`) {
		return false
	}
	for _, part := range strings.Split(name, "/") {
		if reservedName(part) || part == "" || part == "." || part == ".." || strings.Trim(part, " .") != part || strings.ContainsAny(part, `<>"|?*`) {
			return false
		}
	}
	return true
}
func pathsOverlap(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	a = strings.ToLower(filepath.Clean(a))
	b = strings.ToLower(filepath.Clean(b))
	return a == b || strings.HasPrefix(a, b+string(os.PathSeparator)) || strings.HasPrefix(b, a+string(os.PathSeparator))
}
func csvSafe(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r\n", rune(s[0])) {
		return "'" + s
	}
	return s
}
func contains(a []string, s string) bool {
	for _, v := range a {
		if v == s {
			return true
		}
	}
	return false
}
func unique(a []string) []string {
	r := []string{}
	for _, s := range a {
		s = strings.TrimSpace(s)
		if s != "" && !contains(r, s) {
			r = append(r, s)
		}
	}
	return r
}
func main() {
	dir := flag.String("data", "", "private data directory")
	noBrowser := flag.Bool("no-browser", false, "do not open dashboard")
	port := flag.Int("port", 8765, "dashboard port")
	bind := flag.String("bind", "127.0.0.1", "listen IP")
	tlsCert := flag.String("tls-cert", "", "TLS PEM certificate")
	tlsKey := flag.String("tls-key", "", "TLS PEM private key")
	flag.Parse()
	base, e := os.UserConfigDir()
	if e != nil {
		log.Fatal(e)
	}
	root = filepath.Join(base, "MG365Backup")
	if *dir != "" {
		root = *dir
	}
	if e = os.MkdirAll(root, 0700); e != nil {
		log.Fatal(e)
	}
	p := filepath.Join(root, "state.json")
	cfg.Mode = "MSP / Multi-Customer"
	if b, e := os.ReadFile(p); e == nil {
		if e = json.Unmarshal(b, &cfg); e != nil {
			log.Fatal("state invalid; refusing to overwrite: ", e)
		}
	} else if !os.IsNotExist(e) {
		log.Fatal(e)
	}
	if e = initAccounts(); e != nil {
		log.Fatal(e)
	}
	addr := fmt.Sprintf("%s:%d", *bind, *port)
	scheme := "http"
	if *tlsCert != "" && *tlsKey != "" {
		scheme = "https"
	} else if *bind != "127.0.0.1" {
		log.Fatal("Network access requires TLS certificate and key")
	}
	if *bind != "127.0.0.1" && cfg.Accounts[0].Default {
		log.Fatal("Change default admin password locally before enabling network access")
	}
	link := scheme + "://" + fmt.Sprintf("localhost:%d", *port)
	open := func() {
		if *noBrowser {
			return
		}
		if runtime.GOOS == "windows" {
			exec.Command("rundll32.exe", "url.dll,FileProtocolHandler", link).Start()
		} else {
			exec.Command("xdg-open", link).Start()
		}
	}
	ln, e := net.Listen("tcp", addr)
	if e != nil {
		log.Fatal("Dashboard port already in use. Open existing app from its saved URL or choose a different port: ", e)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api", api)
	mux.HandleFunc("/auth", authAPI)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Write(ui)
	})
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if *bind == "127.0.0.1" && r.Host != addr && r.Host != fmt.Sprintf("localhost:%d", *port) {
			http.Error(w, "Invalid host", 403)
			return
		}
		if o := r.Header.Get("Origin"); o != "" && o != scheme+"://"+r.Host {
			http.Error(w, "Invalid origin", 403)
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		mux.ServeHTTP(w, r)
	})
	log.Print("Dashboard: ", link)
	go schedule()
	open()
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second}
	if scheme == "https" {
		log.Fatal(srv.ServeTLS(ln, *tlsCert, *tlsKey))
	}
	log.Fatal(srv.Serve(ln))
}
