package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

type Account struct {
	Name, Salt, Hash, Created string
	Default, Admin, Disabled  bool
	Customers                 []string
	Permissions               map[string]string
}
type Session struct {
	Name    string
	Expires time.Time
}

var sessions = map[string]Session{}
var failures = map[string]struct {
	N     int
	Until time.Time
}{}

func passwordHash(p, s string) string {
	k := []byte(p)
	mac := hmac.New(sha256.New, k)
	mac.Write([]byte(s))
	mac.Write([]byte{0, 0, 0, 1})
	u := mac.Sum(nil)
	t := append([]byte(nil), u...)
	for i := 1; i < 600000; i++ {
		mac.Reset()
		mac.Write(u)
		u = mac.Sum(u[:0])
		for j := range t {
			t[j] ^= u[j]
		}
	}
	return hex.EncodeToString(t)
}
func account(name string) *Account {
	for i := range cfg.Accounts {
		if strings.EqualFold(cfg.Accounts[i].Name, name) {
			return &cfg.Accounts[i]
		}
	}
	return nil
}
func setPassword(a *Account, p string) { a.Salt = id(); a.Hash = passwordHash(p, a.Salt) }
func initAccounts() error {
	if len(cfg.Accounts) > 0 {
		return nil
	}
	a := Account{Name: "admin", Admin: true, Default: true, Created: stamp()}
	setPassword(&a, "mg365backup")
	cfg.Accounts = []Account{a}
	return save()
}
func local(r *http.Request) bool {
	h, _, _ := net.SplitHostPort(r.RemoteAddr)
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}
func current(r *http.Request) *Account {
	c, e := r.Cookie("mg_session")
	if e != nil {
		return nil
	}
	s, ok := sessions[c.Value]
	if !ok || time.Now().After(s.Expires) {
		delete(sessions, c.Value)
		return nil
	}
	a := account(s.Name)
	if a == nil || a.Disabled || a.Default && !local(r) {
		return nil
	}
	sessions[c.Value] = Session{s.Name, time.Now().Add(30 * time.Minute)}
	return a
}
func invalidate(name string) {
	for k, s := range sessions {
		if s.Name == name {
			delete(sessions, k)
		}
	}
}
func authAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != "POST" || r.Header.Get("X-MG-Request") != "1" {
		http.Error(w, "Forbidden", 403)
		return
	}
	var v struct{ Action, Name, Password, NewPassword string }
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384)).Decode(&v) != nil {
		http.Error(w, "Bad request", 400)
		return
	}
	mu.Lock()
	defer mu.Unlock()
	out := func(x any) { json.NewEncoder(w).Encode(x) }
	a := current(r)
	switch v.Action {
	case "login":
		h, _, _ := net.SplitHostPort(r.RemoteAddr)
		f := failures[h]
		if f.N >= 5 && time.Now().Before(f.Until) {
			http.Error(w, "Too many attempts; retry in 15 minutes", 429)
			return
		}
		if time.Now().After(f.Until) {
			f.N = 0
		}
		a = account(v.Name)
		if a == nil || a.Disabled || a.Default && !local(r) || subtle.ConstantTimeCompare([]byte(passwordHash(v.Password, a.Salt)), []byte(a.Hash)) != 1 {
			f.N++
			f.Until = time.Now().Add(15 * time.Minute)
			failures[h] = f
			http.Error(w, "Invalid login or local setup required", 401)
			return
		}
		delete(failures, h)
		sid := id() + id()
		sessions[sid] = Session{a.Name, time.Now().Add(30 * time.Minute)}
		http.SetCookie(w, &http.Cookie{Name: "mg_session", Value: sid, Path: "/", HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode})
	case "logout":
		if c, e := r.Cookie("mg_session"); e == nil {
			delete(sessions, c.Value)
		}
		http.SetCookie(w, &http.Cookie{Name: "mg_session", Path: "/", MaxAge: -1, HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode})
		out(true)
		return
	case "password":
		if a == nil || subtle.ConstantTimeCompare([]byte(passwordHash(v.Password, a.Salt)), []byte(a.Hash)) != 1 {
			http.Error(w, "Incorrect password", 403)
			return
		}
		if len(v.NewPassword) < 12 || v.NewPassword == "mg365backup" {
			http.Error(w, "Use at least 12 characters and a different password", 400)
			return
		}
		setPassword(a, v.NewPassword)
		a.Default = false
		invalidate(a.Name)
		if e := save(); e != nil {
			http.Error(w, e.Error(), 500)
			return
		}
		out(true)
		return
	case "status":
	default:
		http.Error(w, "Unknown action", 400)
		return
	}
	if a == nil {
		http.Error(w, "Sign in", 401)
		return
	}
	created, _ := time.Parse(time.RFC3339, a.Created)
	out(map[string]any{"name": a.Name, "admin": a.Admin, "defaultPassword": a.Default, "expired": a.Default && time.Since(created) >= 48*time.Hour, "permissions": a.Permissions})
}
func permitted(a *Account, page string, write bool) bool {
	if a.Admin {
		return true
	}
	v := a.Permissions[page]
	return v == "Full access" || !write && v == "Read only"
}
func customerAllowed(a *Account, cid string) bool { return a.Admin || contains(a.Customers, cid) }
func authorize(a *Account, r Request) bool {
	if a == nil {
		return false
	}
	if a.Default {
		t, _ := time.Parse(time.RFC3339, a.Created)
		if time.Since(t) >= 48*time.Hour {
			return false
		}
	}
	if a.Admin {
		return true
	}
	if r.Action == "state" {
		return true
	}
	if r.All || !customerAllowed(a, r.ID) {
		return false
	} // Explicit action mapping; unknown operations denied.
	switch r.Action {
	case "run":
		return permitted(a, "Backup Jobs", true)
	case "restore":
		return permitted(a, "Restore Center", true)
	case "browse":
		return permitted(a, "Backup File Explorer", false)
	case "export", "download":
		return permitted(a, "Backup File Explorer", true)
	case "report":
		return false // saved reports currently administrator-only
	case "schedule":
		return permitted(a, "Backup Schedule", true)
	case "pin":
		return false // protection removal administrator-only
	case "hold":
		return permitted(a, "Retention & Legal Hold", true)
	default:
		return false
	}
}
func publicAccounts() []Account {
	var out []Account
	for _, a := range cfg.Accounts {
		a.Salt = ""
		a.Hash = ""
		out = append(out, a)
	}
	return out
}
func manageAccount(r Request) error {
	n := r.Account
	if n.Name == "" || strings.EqualFold(n.Name, "admin") {
		return errors.New("built-in admin cannot be edited here")
	}
	if r.Action == "userDelete" {
		for i, a := range cfg.Accounts {
			if a.Name == n.Name {
				invalidate(a.Name)
				cfg.Accounts = append(cfg.Accounts[:i], cfg.Accounts[i+1:]...)
				return save()
			}
		}
		return errors.New("unknown account")
	}
	a := account(n.Name)
	if a == nil {
		if len(r.Value) < 12 {
			return errors.New("initial password must contain at least 12 characters")
		}
		n.Admin = false
		n.Default = false
		n.Created = stamp()
		setPassword(&n, r.Value)
		cfg.Accounts = append(cfg.Accounts, n)
	} else {
		a.Customers = n.Customers
		a.Permissions = n.Permissions
		a.Disabled = n.Disabled
		if r.Value != "" {
			if len(r.Value) < 12 {
				return errors.New("password must contain at least 12 characters")
			}
			setPassword(a, r.Value)
		}
		invalidate(a.Name)
	}
	return save()
}
func checkACL() error {
	if os.Getenv("MG365_TEST") != "" {
		return nil
	}
	return nil
}
