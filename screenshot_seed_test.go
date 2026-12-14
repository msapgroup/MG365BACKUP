package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Only used by maintainers to prepare a separate, disposable screenshot instance.
func TestScreenshotFixture(t *testing.T) {
	dir := os.Getenv("MG365_SCREENSHOT_DIR")
	if dir == "" {
		t.Skip("not a screenshot session")
	}
	if _, e := os.Stat(filepath.Join(dir, "state.json")); !os.IsNotExist(e) {
		t.Fatal("fixture requires empty directory")
	}
	root = dir
	cfg = Config{Mode: "MSP / Multi-Customer"}
	if e := initAccounts(); e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"Law Office Florida (SAMPLE)", "MSAP Group LLC (SAMPLE)", "Doctor Office New York (SAMPLE)"} {
		c := Customer{ID: id(), Name: name, Domain: "example.invalid", Primary: filepath.Join(dir, "repository"), Secondary: filepath.Join(dir, "secondary"), Schedule: "Manual", At: "23:00", BackupType: "Incremental", Days: 365, HistoryDays: 2555, ReportDays: 2555, KeepFailures: true, Enabled: workloads, Mailboxes: []string{"attorney@example.invalid"}, Users: []string{"office@example.invalid"}, Sites: []string{"sample-site"}, Teams: []string{"sample-team"}}
		k := random(32)
		if e := atomic(cred(c, "data.key"), k); e != nil {
			t.Fatal(e)
		}
		m := Manifest{Point: Point{ID: id(), Date: stamp(), Service: "SharePoint", Resource: "Company Documents (sample)", Root: c.Primary, Secondary: c.Secondary, Type: "Full", Keep: true}}
		for _, file := range []string{"Company Documents/Contracts/Client Agreement.txt", "Company Documents/Contracts/Service Agreement.txt", "Company Documents/Accounting/Invoice 1024.txt", "Human Resources/Employee Handbook.txt"} {
			if e := put(c, k, file, bytes.NewBufferString("FICTIONAL SCREENSHOT SAMPLE ONLY\n"+file), &m); e != nil {
				t.Fatal(e)
			}
		}
		if e := saveManifest(c, k, m); e != nil {
			t.Fatal(e)
		}
		c.Points = []Point{m.Point}
		for i := 0; i < 14; i++ {
			for j := 0; j < 4; j++ {
				status := "Success"
				err := ""
				if (i+j)%13 == 0 {
					status = "Warning"
					err = "Sample workload unavailable"
				}
				if (i+j)%19 == 0 {
					status = "Failed"
					err = "Sample timeout"
				}
				c.Jobs = append(c.Jobs, Job{ID: id(), Date: time.Now().AddDate(0, 0, -i).Format(time.RFC3339), Service: workloads[j], Type: []string{"Full", "Incremental", "Differential", "Synthetic full"}[j], Status: status, Error: err, Count: 40 + j*20, Reused: 20, Downloaded: 5, Bytes: int64(2500000 + j*7000000), Seconds: 45 + j*22})
			}
		}
		c.Holds = []Hold{{ID: id(), Scope: "Exchange Online", Resource: "attorney@example.invalid", Case: "SAMPLE-001", Reason: "Example preservation request", Created: stamp(), Active: true}}
		cfg.Customers = append(cfg.Customers, c)
	}
	if e := save(); e != nil {
		t.Fatal(e)
	}
}
