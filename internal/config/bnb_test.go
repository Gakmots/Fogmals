package config

import (
	"os"
	"path/filepath"
	"testing"

	"dwebproxy/internal/records"
)

func TestBNBConfigDefaultsDisableAndValidation(t *testing.T) {
	for _, tc := range []struct {
		json     string
		valid    bool
		disabled bool
	}{
		{`{}`, true, false},
		{`{"bnb_rpc":"http://localhost:8545"}`, true, false},
		{`{"bnb_rpc":""}`, true, true},
		{`{"record_priority":{"bnb":[]}}`, true, true},
		{`{"record_priority":{"bnb":["ContentHash"]}}`, true, false},
		{`{"record_priority":{"bnb":null}}`, false, false},
		{`{"record_priority":{"bnb":["IPFS"]}}`, false, false},
		{`{"record_priority":{"bnb":["ContentHash","ContentHash"]}}`, false, false},
		{`{"bnb_rpc":"http://alias.localhost:18080"}`, false, false},
		{`{"bnb_rpc":"http://user:pass@rpc.example"}`, false, false},
		{`{"bnb_rpc":"socks5://localhost:8545"}`, false, false},
	} {
		p := filepath.Join(t.TempDir(), "config.json")
		if err := os.WriteFile(p, []byte(tc.json), 0600); err != nil {
			t.Fatal(err)
		}
		c, err := Load(p)
		if (err == nil) != tc.valid {
			t.Fatalf("%s: %v", tc.json, err)
		}
		if err == nil {
			disabled := c.BNBRPC == "" || len(c.RecordPriority.BNB) == 0
			if disabled != tc.disabled {
				t.Fatalf("unexpected BNB enablement: %+v", c)
			}
		}
	}
	c := Default()
	if c.BNBRPC != "https://bsc-dataseed.bnbchain.org" || len(c.RecordPriority.BNB) != 1 || c.RecordPriority.BNB[0] != records.ContentHash {
		t.Fatalf("unexpected BNB defaults: %+v", c)
	}
}
