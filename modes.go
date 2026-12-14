package main

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
)

func defaultType(s string) string {
	switch s {
	case "Full", "Incremental", "Differential":
		return s
	}
	return "Incremental"
}

// Every point contains a complete independently browsable manifest. Content-addressed
// blobs are shared only within a customer; no point relies on a parent manifest.
func baselinePoint(c Customer, service, resource, mode string) (Point, bool) {
	for _, p := range c.Points {
		if p.Service != service || p.Resource != resource {
			continue
		}
		if mode == "Differential" && p.Type != "" && p.Type != "Full" && p.Type != "Synthetic full" {
			continue
		}
		return p, true
	}
	return Point{}, false
}

func capturePoint(ctx context.Context, g *Graph, k []byte, c Customer, mode string, m *Manifest) error {
	g.baseline = nil
	g.previous = nil
	if mode != "Full" {
		if p, ok := baselinePoint(c, m.Point.Service, m.Point.Resource, mode); ok {
			old, e := readManifest(c, p)
			if e != nil {
				if mode == "Synthetic full" {
					return e
				}
			} else {
				m.Point.BaseID = p.ID
				g.baseline = &old
				g.previous = map[string]Item{}
				for _, item := range old.Items {
					if item.SourceID != "" && item.Version != "" {
						g.previous[item.SourceID] = item
					}
				}
			}
		}
		if g.baseline == nil {
			if mode == "Synthetic full" {
				return errors.New("no readable local recovery point")
			}
			m.Point.Type = "Full"
		}
	}
	if mode == "Synthetic full" {
		for _, item := range g.baseline.Items {
			if e := reuseItem(g, k, item, item.Name, m); e != nil {
				return fmt.Errorf("synthetic verification: %w", e)
			}
		}
		return nil
	}
	return backupResource(ctx, g, k, m.Point.Service, m.Point.Resource, m)
}

// Reused data is decrypted and hash-verified before recording it in a new point,
// including copying to a newly configured secondary repository if necessary.
func reuseItem(g *Graph, k []byte, item Item, name string, m *Manifest) error {
	source, e := verifiedBlob(g.c, g.baseline.Point, k, item)
	if e != nil {
		return e
	}
	for _, base := range []string{g.c.Primary, g.c.Secondary} {
		if base == "" {
			continue
		}
		dest := filepath.Join(repo(g.c, base), "blobs", item.Blob)
		if source != dest {
			if e = publishBlob(k, source, dest, item); e != nil {
				return e
			}
		}
	}
	item.Name = name
	recordItem(m, item)
	m.Point.Reused++
	return nil
}
func pullVersion(ctx context.Context, g *Graph, k []byte, path, name, source, version string, m *Manifest) error {
	if old, ok := g.previous[source]; ok && version != "" && old.Version == version {
		if e := reuseItem(g, k, old, name, m); e == nil {
			return nil
		}
		// Corrupted/unavailable prior data is re-downloaded, never silently trusted.
	}
	if e := pull(ctx, g, k, path, name, m); e != nil {
		return e
	}
	n := &m.Items[len(m.Items)-1]
	n.SourceID = source
	n.Version = version
	m.Point.Downloaded++
	return nil
}
