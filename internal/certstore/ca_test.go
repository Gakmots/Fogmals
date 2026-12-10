package certstore

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestPrivateCAAndRestrictedCachedCertificates(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "ca-key.pem")
	if err := Init(certPath, keyPath); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(keyPath)
	if err := Init(certPath, keyPath); err == nil {
		t.Fatal("existing CA was overwritten")
	}
	after, _ := os.ReadFile(keyPath)
	if !bytes.Equal(before, after) {
		t.Fatal("existing key changed")
	}
	a, err := Load(certPath, keyPath, 2)
	if err != nil {
		t.Fatal(err)
	}
	pem, _ := os.ReadFile(certPath)
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		t.Fatal("invalid CA PEM")
	}
	for _, name := range []string{"example.eth", "sub.example.sns", "example.ton", "example.bnb", "sub.example.bnb"} {
		cert, err := a.Certificate(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cert.Leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: name}); err != nil {
			t.Fatal(err)
		}
		cached, err := a.Certificate(name)
		if err != nil || cached != cert {
			t.Fatal("certificate was not reused")
		}
	}
	for _, name := range []string{"example.com", "example.eth.evil", "*.eth", "a..eth", "bad/host.eth", "Example.eth"} {
		if _, err := a.Certificate(name); err == nil {
			t.Errorf("CA signed %s", name)
		}
	}
	if runtime.GOOS == "windows" {
		return
	}
	if err := os.Chmod(keyPath, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(certPath, keyPath, 2); err == nil {
		t.Fatal("publicly readable private key accepted")
	}
}

func TestSharedHostnameRulesKeepCertificatePolicy(t *testing.T) {
	for _, name := range []string{"example.eth", "a.b.c.sns", "a.b.c.ton", "a.b.c.bnb"} {
		if !validName(name) {
			t.Errorf("rejected %s", name)
		}
	}
	for _, name := range []string{"Example.eth", "é.eth", "example.com", "*.eth", "a..eth", "a_b.ton"} {
		if validName(name) {
			t.Errorf("accepted %s", name)
		}
	}
}

func TestInitRequiresPathsEvenWhenHTTPSIsNotUsed(t *testing.T) {
	for _, emptyCert := range []bool{false, true} {
		dir := t.TempDir()
		cert, key := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "key.pem")
		if emptyCert {
			cert = ""
		} else {
			key = ""
		}
		if err := Init(cert, key); err == nil {
			t.Fatal("accepted empty CA path")
		}
		entries, err := os.ReadDir(dir)
		if err != nil || len(entries) != 0 {
			t.Fatalf("invalid CA initialization wrote files: %v %v", entries, err)
		}
	}
}

func TestExistingCAConstraintsAreRespectedWithoutReplacingFiles(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "key.pem")
	if err := Init(certPath, keyPath); err != nil {
		t.Fatal(err)
	}
	a, err := Load(certPath, keyPath, 4)
	if err != nil {
		t.Fatal(err)
	}
	old := *a.ca.Leaf
	old.PermittedDNSDomains = []string{".eth", ".sns", ".ton"}
	der, err := x509.CreateCertificate(rand.Reader, &old, &old, old.PublicKey, a.ca.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	certBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(certPath, certBytes, 0644); err != nil {
		t.Fatal(err)
	}
	keyBytes, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	a, err = Load(certPath, keyPath, 4)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Certificate("example.eth"); err != nil {
		t.Fatalf("old CA stopped serving existing suffix: %v", err)
	}
	if _, err := a.Certificate("example.bnb"); !errors.Is(err, ErrCAUnsupported) {
		t.Fatalf("old CA produced unusable .bnb certificate: %v", err)
	}
	if _, ok := a.cache.Get("example.bnb"); ok {
		t.Fatal("invalid leaf was cached")
	}
	actualCert, _ := os.ReadFile(certPath)
	actualKey, _ := os.ReadFile(keyPath)
	if !bytes.Equal(certBytes, actualCert) || !bytes.Equal(keyBytes, actualKey) {
		t.Fatal("existing CA files changed implicitly")
	}
}
