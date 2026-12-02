package apply

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/lego"
)

func ariTestClient(t *testing.T, renewalInfo http.HandlerFunc) *lego.Client {
	t.Helper()
	mux := http.NewServeMux()
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	mux.HandleFunc("/directory", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"newNonce":    srv.URL + "/new-nonce",
			"newAccount":  srv.URL + "/new-account",
			"newOrder":    srv.URL + "/new-order",
			"renewalInfo": srv.URL + "/renewal-info",
		})
	})
	mux.HandleFunc("/renewal-info/", renewalInfo)

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	config := lego.NewConfig(&MyUser{Email: "ari@example.com", key: key})
	config.CADirURL = srv.URL + "/directory"
	config.HTTPClient = srv.Client()
	client, err := lego.NewClient(config)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func ariTestCert(t *testing.T) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:   big.NewInt(0x4195bc3d),
		Subject:        pkix.Name{CommonName: "uat.example.com"},
		DNSNames:       []string{"uat.example.com"},
		NotBefore:      time.Now().Add(-time.Hour),
		NotAfter:       time.Now().Add(90 * 24 * time.Hour),
		AuthorityKeyId: []byte{0x0e, 0x53, 0xb3, 0x73},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	certID, err := certificate.MakeARICertID(leaf)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), certID
}

// LiteSSL 对别家 CA 签的证书返回的就是这个 400。
func unknownCertARI(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(http.StatusBadRequest)
	_, _ = w.Write([]byte(`{"type":"urn:ietf:params:acme:error:malformed","detail":"Unsupported ARI keyIdentifier: 0E53B373"}`))
}

func TestShouldSkipByARI(t *testing.T) {
	certPEM, certID := ariTestCert(t)
	renewNow := func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"suggestedWindow": map[string]time.Time{
			"start": time.Now().Add(-2 * time.Hour),
			"end":   time.Now().Add(-time.Hour),
		}})
	}

	endOnly := func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"suggestedWindow": map[string]any{
			"start": nil,
			"end":   time.Now().Add(30 * 24 * time.Hour),
		}})
	}

	cases := []struct {
		name         string
		renewalInfo  http.HandlerFunc
		daysLeft     float64
		endDay       int
		wantSkip     bool
		wantReplaces string
	}{
		{"CA does not know the cert, not due yet", unknownCertARI, 196, 5, true, ""},
		{"CA does not know the cert, due by end_day", unknownCertARI, 3, 5, false, ""},
		{"CA does not know an expired cert", unknownCertARI, -1, 5, false, ""},
		{"expired cert renews even with a negative end_day", unknownCertARI, -0.5, -1, false, ""},
		{"window without a start is invalid", endOnly, 196, 5, true, ""},
		{"CA suggests renewing now", renewNow, 30, 5, false, certID},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client := ariTestClient(t, tc.renewalInfo)
			matched := &MatchedCert{Data: map[string]any{"cert": certPEM}, DaysLeft: tc.daysLeft}
			skip, replaces := shouldSkipByARI(client, matched, tc.endDay, testLogger(t))
			if skip != tc.wantSkip || replaces != tc.wantReplaces {
				t.Fatalf("got skip=%v replaces=%q, want skip=%v replaces=%q", skip, replaces, tc.wantSkip, tc.wantReplaces)
			}
		})
	}
}

// 建 ACME 客户端失败时 Apply 直接用这个判断决定是否复用本地证书。
func TestFallbackNeverReusesExpiredCert(t *testing.T) {
	matched := &MatchedCert{DaysLeft: -0.5}
	if fallbackLocalRenewalDecision(matched, -1, testLogger(t)) {
		t.Fatal("an expired certificate must not be reused, whatever end_day is")
	}
}
