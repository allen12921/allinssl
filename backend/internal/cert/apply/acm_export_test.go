package apply

import (
	"ALLinSSL/backend/public"
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/acm"
	acmtypes "github.com/aws/aws-sdk-go-v2/service/acm/types"
	"github.com/youmark/pkcs8"
)

func TestParseACMExportURL(t *testing.T) {
	cases := []struct {
		raw      string
		ok       bool
		wantErr  bool
		region   string
		accessID string
	}{
		{raw: "https://acme-v02.api.letsencrypt.org/directory", ok: false},
		{raw: "", ok: false},
		{raw: "acm://ap-northeast-1?access_id=17", ok: true, region: "ap-northeast-1", accessID: "17"},
		{raw: "  ACM://us-east-1/?access_id=3 ", ok: true, region: "us-east-1", accessID: "3"},
		{raw: "acm://cn-northwest-1?access_id=2", ok: true, region: "cn-northwest-1", accessID: "2"},
		{raw: "acm://ap-northeast-1", ok: true, wantErr: true},
		{raw: "acm://ap-northeast-1?access_id=abc", ok: true, wantErr: true},
		{raw: "acm://tokyo?access_id=1", ok: true, wantErr: true},
	}
	for _, c := range cases {
		target, ok, err := parseACMExportURL(c.raw)
		if ok != c.ok || (err != nil) != c.wantErr {
			t.Fatalf("%q: ok=%v err=%v, want ok=%v wantErr=%v", c.raw, ok, err, c.ok, c.wantErr)
		}
		if c.ok && !c.wantErr && (target.Region != c.region || target.AccessID != c.accessID) {
			t.Fatalf("%q: got %+v", c.raw, target)
		}
	}
}

func TestSameDomainSet(t *testing.T) {
	if !sameDomainSet([]string{"*.Example.com", "example.com"}, []string{"example.com.", " *.example.com"}) {
		t.Fatal("same set in different order/case should match")
	}
	if sameDomainSet([]string{"example.com"}, []string{"example.com", "*.example.com"}) {
		t.Fatal("subset must not match")
	}
	if sameDomainSet(nil, nil) {
		t.Fatal("empty sets must not match")
	}
}

func TestACMPendingRecordsDedupesWildcard(t *testing.T) {
	rec := &acmtypes.ResourceRecord{Name: aws.String("_abc.example.com."), Value: aws.String("_xyz.acm-validations.aws."), Type: acmtypes.RecordTypeCname}
	opts := []acmtypes.DomainValidation{
		{DomainName: aws.String("example.com"), ResourceRecord: rec, ValidationStatus: acmtypes.DomainStatusPendingValidation},
		{DomainName: aws.String("*.example.com"), ResourceRecord: rec, ValidationStatus: acmtypes.DomainStatusPendingValidation},
		{DomainName: aws.String("ok.example.com"), ValidationStatus: acmtypes.DomainStatusSuccess,
			ResourceRecord: &acmtypes.ResourceRecord{Name: aws.String("_done.ok.example.com."), Value: aws.String("_v.acm-validations.aws."), Type: acmtypes.RecordTypeCname}},
	}
	got := acmPendingRecords(opts)
	if len(got) != 1 || got[0].Name != "_abc.example.com." || got[0].Value != "_xyz.acm-validations.aws." {
		t.Fatalf("got %+v", got)
	}
}

func TestSameKeyAlgorithm(t *testing.T) {
	if !sameKeyAlgorithm("RSA-2048", acmtypes.KeyAlgorithmRsa2048) || !sameKeyAlgorithm("EC-prime256v1", acmtypes.KeyAlgorithmEcPrime256v1) {
		t.Fatal("RSA-2048 from DescribeCertificate should equal the RSA_2048 enum")
	}
	if sameKeyAlgorithm("RSA-2048", acmtypes.KeyAlgorithmEcPrime256v1) {
		t.Fatal("different algorithms must not match")
	}
}

func TestNormalizeACMSerialMatchesBigInt(t *testing.T) {
	n, _ := new(big.Int).SetString("0a1b2c3d4e", 16)
	if normalizeACMSerial("00:0a:1B:2c:3d:4e") != strings.ToLower(n.Text(16)) {
		t.Fatalf("serial mismatch: %s vs %s", normalizeACMSerial("00:0a:1B:2c:3d:4e"), n.Text(16))
	}
}

func TestDecryptACMPrivateKey(t *testing.T) {
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	for _, c := range []struct {
		key      crypto.Signer
		pemType  string
		testName string
	}{
		{rsaKey, "RSA PRIVATE KEY", "rsa"},
		{ecKey, "EC PRIVATE KEY", "ec"},
	} {
		t.Run(c.testName, func(t *testing.T) {
			pass := []byte("0123456789abcdef")
			encPEM := encryptPKCS8(t, c.key, pass)
			got, err := decryptACMPrivateKey(encPEM, pass)
			if err != nil {
				t.Fatal(err)
			}
			block, _ := pem.Decode([]byte(got))
			if block == nil || block.Type != c.pemType {
				t.Fatalf("unexpected PEM: %q", got)
			}
			parsed, err := public.ParsePrivateKey([]byte(got))
			if err != nil {
				t.Fatal(err)
			}
			if !parsed.(interface{ Equal(crypto.PrivateKey) bool }).Equal(c.key) {
				t.Fatal("decrypted key differs from original")
			}
			if _, err := decryptACMPrivateKey(encPEM, []byte("wrong-passphrase")); err == nil {
				t.Fatal("wrong passphrase should fail")
			}
		})
	}
	if _, err := decryptACMPrivateKey("-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----\n", []byte("x")); err == nil {
		t.Fatal("unencrypted PEM should be rejected")
	}
}

// ---- runACMExport with a fake ACM ----

type fakeACM struct {
	certs       map[string]*acmtypes.CertificateDetail
	describes   map[string]int // describe 次数，用来模拟状态推进
	onDescribe  func(arn string, n int, d *acmtypes.CertificateDetail)
	exports     int
	requests    []*acm.RequestCertificateInput
	exportPEM   [3]string // cert, chain, plain key PEM (encrypted on the fly)
	nextARN     string
	listFilters []*acmtypes.Filters
	notFoundN   int // 新申请的证书前 N 次 describe 返回 ResourceNotFoundException
}

func (f *fakeACM) GetCertificate(_ context.Context, in *acm.GetCertificateInput, _ ...func(*acm.Options)) (*acm.GetCertificateOutput, error) {
	if _, ok := f.certs[aws.ToString(in.CertificateArn)]; !ok {
		return nil, &acmtypes.ResourceNotFoundException{}
	}
	return &acm.GetCertificateOutput{Certificate: aws.String(f.exportPEM[0]), CertificateChain: aws.String(f.exportPEM[1])}, nil
}

func (f *fakeACM) ListCertificates(_ context.Context, in *acm.ListCertificatesInput, _ ...func(*acm.Options)) (*acm.ListCertificatesOutput, error) {
	f.listFilters = append(f.listFilters, in.Includes)
	out := &acm.ListCertificatesOutput{}
	for arn, d := range f.certs {
		export := acmtypes.CertificateExportDisabled
		if d.Options != nil {
			export = d.Options.Export
		}
		if in.Includes != nil && in.Includes.ExportOption != "" && in.Includes.ExportOption != export {
			continue
		}
		out.CertificateSummaryList = append(out.CertificateSummaryList, acmtypes.CertificateSummary{
			ExportOption:                         export,
			CertificateArn:                       aws.String(arn),
			SubjectAlternativeNameSummaries:      d.SubjectAlternativeNames,
			HasAdditionalSubjectAlternativeNames: aws.Bool(false),
			Status:                               d.Status,
			Type:                                 d.Type,
		})
	}
	return out, nil
}

func (f *fakeACM) DescribeCertificate(_ context.Context, in *acm.DescribeCertificateInput, _ ...func(*acm.Options)) (*acm.DescribeCertificateOutput, error) {
	arn := aws.ToString(in.CertificateArn)
	d, ok := f.certs[arn]
	if !ok {
		return nil, &acmtypes.ResourceNotFoundException{Message: aws.String("not found")}
	}
	f.describes[arn]++
	if arn == f.nextARN && f.describes[arn] <= f.notFoundN {
		return nil, &acmtypes.ResourceNotFoundException{Message: aws.String("not visible yet")}
	}
	if f.onDescribe != nil {
		f.onDescribe(arn, f.describes[arn], d)
	}
	cp := *d
	return &acm.DescribeCertificateOutput{Certificate: &cp}, nil
}

func (f *fakeACM) RequestCertificate(_ context.Context, in *acm.RequestCertificateInput, _ ...func(*acm.Options)) (*acm.RequestCertificateOutput, error) {
	f.requests = append(f.requests, in)
	sans := append([]string{aws.ToString(in.DomainName)}, in.SubjectAlternativeNames...)
	f.certs[f.nextARN] = &acmtypes.CertificateDetail{
		CertificateArn:          aws.String(f.nextARN),
		DomainName:              in.DomainName,
		SubjectAlternativeNames: sans,
		Status:                  acmtypes.CertificateStatusPendingValidation,
		Type:                    acmtypes.CertificateTypeAmazonIssued,
		KeyAlgorithm:            acmtypes.KeyAlgorithm(strings.ReplaceAll(string(in.KeyAlgorithm), "_", "-")),
		Options:                 in.Options,
		CreatedAt:               aws.Time(time.Now()),
	}
	return &acm.RequestCertificateOutput{CertificateArn: aws.String(f.nextARN)}, nil
}

func (f *fakeACM) ExportCertificate(_ context.Context, in *acm.ExportCertificateInput, _ ...func(*acm.Options)) (*acm.ExportCertificateOutput, error) {
	f.exports++
	key, err := public.ParsePrivateKey([]byte(f.exportPEM[2]))
	if err != nil {
		return nil, err
	}
	enc, err := pkcs8.MarshalPrivateKey(key, in.Passphrase, nil)
	if err != nil {
		return nil, err
	}
	return &acm.ExportCertificateOutput{
		Certificate:      aws.String(f.exportPEM[0]),
		CertificateChain: aws.String(f.exportPEM[1]),
		PrivateKey:       aws.String(string(pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: enc}))),
	}, nil
}

type testCert struct {
	leafPEM, chainPEM, keyPEM string
	serialHex                 string
	notAfter                  time.Time
}

func newTestCert(t *testing.T, domains []string, serial int64) testCert {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(400 * 24 * time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	caCert, _ := x509.ParseCertificate(caDER)
	leafKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	notAfter := time.Now().Add(198 * 24 * time.Hour).UTC().Truncate(time.Second)
	leafTpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: domains[0]},
		DNSNames: domains, NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return testCert{
		leafPEM:   string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})),
		chainPEM:  string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})),
		keyPEM:    string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(leafKey)})),
		serialHex: big.NewInt(serial).Text(16),
		notAfter:  notAfter,
	}
}

func acmSerialFormat(hexSerial string) string {
	if len(hexSerial)%2 == 1 {
		hexSerial = "0" + hexSerial
	}
	var parts []string
	for i := 0; i < len(hexSerial); i += 2 {
		parts = append(parts, hexSerial[i:i+2])
	}
	return strings.Join(parts, ":")
}

func testLogger(t *testing.T) *public.Logger {
	t.Helper()
	l, err := public.NewLogger(filepath.Join(t.TempDir(), "test.log"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(l.Close)
	return l
}

type recorder struct {
	upserts   [][]acmValidationRecord
	saved     []string
	local     map[string]any // 本地证书库里的一行
	upsertErr error
}

func (r *recorder) deps() acmExportDeps {
	return acmExportDeps{
		upsertCNAMEs: func(_ context.Context, records []acmValidationRecord) error {
			r.upserts = append(r.upserts, records)
			return r.upsertErr
		},
		findLocalByLeaf: func(leafDER []byte) (map[string]any, error) {
			if r.local == nil {
				return nil, nil
			}
			block, _ := pem.Decode([]byte(r.local["cert"].(string)))
			if block != nil && bytes.Equal(block.Bytes, leafDER) {
				return r.local, nil
			}
			return nil, nil
		},
		saveCert: func(key, certPEM, issuerPEM string) error {
			r.saved = append(r.saved, certPEM)
			return nil
		},
		pollInterval: time.Millisecond,
		recordsWait:  time.Second,
	}
}

func TestRunACMExportNewCertificate(t *testing.T) {
	domains := []string{"acme-test.example.com", "*.acme-test.example.com"}
	tc := newTestCert(t, domains, 0x1234)
	rec := &acmtypes.ResourceRecord{Name: aws.String("_h.acme-test.example.com."), Value: aws.String("_v.acm-validations.aws."), Type: acmtypes.RecordTypeCname}
	f := &fakeACM{certs: map[string]*acmtypes.CertificateDetail{}, describes: map[string]int{}, nextARN: "arn:new",
		exportPEM: [3]string{tc.leafPEM, tc.chainPEM, tc.keyPEM}, notFoundN: 2}
	f.onDescribe = func(arn string, n int, d *acmtypes.CertificateDetail) {
		switch {
		case n <= 3: // 前两次查不到，第三次查到了但 CNAME 还没生成
		case n == 4:
			d.DomainValidationOptions = []acmtypes.DomainValidation{
				{DomainName: aws.String(domains[0]), ResourceRecord: rec, ValidationStatus: acmtypes.DomainStatusPendingValidation},
				{DomainName: aws.String(domains[1]), ResourceRecord: rec, ValidationStatus: acmtypes.DomainStatusPendingValidation},
			}
		case n >= 6:
			d.Status = acmtypes.CertificateStatusIssued
			d.Serial = aws.String(acmSerialFormat(tc.serialHex))
			d.NotAfter = aws.Time(tc.notAfter)
		}
	}
	r := &recorder{}
	out, err := runACMExport(context.Background(), f, domains, acmtypes.KeyAlgorithmRsa2048, time.Second, r.deps(), testLogger(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(f.requests) != 1 {
		t.Fatalf("want 1 request, got %d", len(f.requests))
	}
	req := f.requests[0]
	if aws.ToString(req.DomainName) != domains[0] || len(req.SubjectAlternativeNames) != 1 || req.SubjectAlternativeNames[0] != domains[1] ||
		req.Options.Export != acmtypes.CertificateExportEnabled || req.ValidationMethod != acmtypes.ValidationMethodDns ||
		len(aws.ToString(req.IdempotencyToken)) > 32 {
		t.Fatalf("unexpected request: %+v", req)
	}
	if len(r.upserts) != 1 || len(r.upserts[0]) != 1 {
		t.Fatalf("want one deduped CNAME upsert, got %+v", r.upserts)
	}
	if f.exports != 1 || len(r.saved) != 1 {
		t.Fatalf("exports=%d saved=%d", f.exports, len(r.saved))
	}
	if _, err := tls.X509KeyPair([]byte(out["cert"].(string)), []byte(out["key"].(string))); err != nil {
		t.Fatal(err)
	}
	if out["issuerCert"].(string) != tc.chainPEM || !strings.HasPrefix(out["cert"].(string), strings.TrimSpace(tc.leafPEM)) {
		t.Fatal("cert bundle should be leaf followed by chain")
	}
	if _, ok := out["skip"]; ok {
		t.Fatal("new certificate must not be marked skip")
	}
	if inc := f.listFilters[0]; inc.ExportOption != acmtypes.CertificateExportEnabled || len(inc.KeyTypes) != 1 || inc.KeyTypes[0] != acmtypes.KeyAlgorithmRsa2048 {
		t.Fatalf("unexpected list filters: %+v", inc)
	}
}

func issuedDetail(arn string, domains []string, tc testCert) *acmtypes.CertificateDetail {
	return &acmtypes.CertificateDetail{
		CertificateArn:          aws.String(arn),
		DomainName:              aws.String(domains[0]),
		SubjectAlternativeNames: domains,
		Status:                  acmtypes.CertificateStatusIssued,
		Type:                    acmtypes.CertificateTypeAmazonIssued,
		KeyAlgorithm:            "RSA-2048", // DescribeCertificate 实际返回的写法
		Options:                 &acmtypes.CertificateOptions{Export: acmtypes.CertificateExportEnabled},
		Serial:                  aws.String(acmSerialFormat(tc.serialHex)),
		NotAfter:                aws.Time(tc.notAfter),
	}
}

func TestRunACMExportReusesUnchangedCertificate(t *testing.T) {
	domains := []string{"a.example.com"}
	tc := newTestCert(t, domains, 0xabcdef)
	f := &fakeACM{certs: map[string]*acmtypes.CertificateDetail{"arn:1": issuedDetail("arn:1", domains, tc)}, describes: map[string]int{},
		exportPEM: [3]string{tc.leafPEM, tc.chainPEM, tc.keyPEM}}
	r := &recorder{local: map[string]any{"cert": tc.leafPEM + tc.chainPEM, "key": tc.keyPEM, "issuer_cert": tc.chainPEM}}
	out, err := runACMExport(context.Background(), f, domains, acmtypes.KeyAlgorithmRsa2048, time.Second, r.deps(), testLogger(t))
	if err != nil {
		t.Fatal(err)
	}
	if f.exports != 0 || len(r.saved) != 0 || len(f.requests) != 0 {
		t.Fatalf("unchanged cert must not export/save/request: exports=%d saved=%d requests=%d", f.exports, len(r.saved), len(f.requests))
	}
	if out["skip"] != true {
		t.Fatal("reused cert should be marked skip")
	}
}

func TestRunACMExportExportsRenewedCertificate(t *testing.T) {
	domains := []string{"a.example.com"}
	oldCert := newTestCert(t, domains, 0x01)
	renewed := newTestCert(t, domains, 0x02)
	f := &fakeACM{certs: map[string]*acmtypes.CertificateDetail{"arn:1": issuedDetail("arn:1", domains, renewed)}, describes: map[string]int{},
		exportPEM: [3]string{renewed.leafPEM, renewed.chainPEM, renewed.keyPEM}}
	r := &recorder{local: map[string]any{"cert": oldCert.leafPEM, "key": oldCert.keyPEM}}
	out, err := runACMExport(context.Background(), f, domains, acmtypes.KeyAlgorithmRsa2048, time.Second, r.deps(), testLogger(t))
	if err != nil {
		t.Fatal(err)
	}
	if f.exports != 1 || len(r.saved) != 1 {
		t.Fatalf("renewed cert should be exported once: exports=%d saved=%d", f.exports, len(r.saved))
	}
	leaf, err := public.ParseCertificate([]byte(out["cert"].(string)))
	if err != nil || leaf.SerialNumber.Text(16) != renewed.serialHex {
		t.Fatalf("exported cert is not the renewed one: %v", err)
	}
}

func TestRunACMExportIgnoresNonMatchingCertificates(t *testing.T) {
	domains := []string{"a.example.com"}
	tc := newTestCert(t, domains, 0x05)
	other := issuedDetail("arn:other", []string{"a.example.com", "b.example.com"}, tc)
	noExport := issuedDetail("arn:noexport", domains, tc)
	noExport.Options = &acmtypes.CertificateOptions{Export: acmtypes.CertificateExportDisabled}
	emailValidated := issuedDetail("arn:email", domains, tc)
	emailValidated.DomainValidationOptions = []acmtypes.DomainValidation{{DomainName: aws.String(domains[0]), ValidationMethod: acmtypes.ValidationMethodEmail}}
	clientOnly := issuedDetail("arn:client", domains, tc)
	clientOnly.ExtendedKeyUsages = []acmtypes.ExtendedKeyUsage{{Name: acmtypes.ExtendedKeyUsageNameTlsWebClientAuthentication}}
	f := &fakeACM{certs: map[string]*acmtypes.CertificateDetail{"arn:other": other, "arn:noexport": noExport, "arn:email": emailValidated, "arn:client": clientOnly}, describes: map[string]int{},
		nextARN: "arn:new", exportPEM: [3]string{tc.leafPEM, tc.chainPEM, tc.keyPEM}}
	f.onDescribe = func(arn string, n int, d *acmtypes.CertificateDetail) {
		if arn == "arn:new" && n >= 1 {
			d.Status = acmtypes.CertificateStatusIssued
			d.Serial = aws.String(acmSerialFormat(tc.serialHex))
			d.NotAfter = aws.Time(tc.notAfter)
		}
	}
	r := &recorder{}
	if _, err := runACMExport(context.Background(), f, domains, acmtypes.KeyAlgorithmRsa2048, time.Second, r.deps(), testLogger(t)); err != nil {
		t.Fatal(err)
	}
	if len(f.requests) != 1 {
		t.Fatalf("should request a new certificate when none matches exactly, got %d requests", len(f.requests))
	}
}

func TestRunACMExportPendingTimeout(t *testing.T) {
	domains := []string{"a.example.com"}
	rec := &acmtypes.ResourceRecord{Name: aws.String("_h.a.example.com."), Value: aws.String("_v.acm-validations.aws."), Type: acmtypes.RecordTypeCname}
	d := &acmtypes.CertificateDetail{CertificateArn: aws.String("arn:p"), SubjectAlternativeNames: domains,
		Status: acmtypes.CertificateStatusPendingValidation, Type: acmtypes.CertificateTypeAmazonIssued,
		KeyAlgorithm: "RSA-2048", Options: &acmtypes.CertificateOptions{Export: acmtypes.CertificateExportEnabled},
		DomainValidationOptions: []acmtypes.DomainValidation{{DomainName: aws.String(domains[0]), ResourceRecord: rec, ValidationStatus: acmtypes.DomainStatusPendingValidation}}}
	f := &fakeACM{certs: map[string]*acmtypes.CertificateDetail{"arn:p": d}, describes: map[string]int{}}
	r := &recorder{}
	_, err := runACMExport(context.Background(), f, domains, acmtypes.KeyAlgorithmRsa2048, 20*time.Millisecond, r.deps(), testLogger(t))
	if err == nil || !strings.Contains(err.Error(), "下次执行会继续") {
		t.Fatalf("want pending timeout error, got %v", err)
	}
	if len(f.requests) != 0 || len(r.upserts) != 1 {
		t.Fatalf("pending cert should be reused (requests=%d) and CNAME upserted once (upserts=%d)", len(f.requests), len(r.upserts))
	}
}

func encryptPKCS8(t *testing.T, key crypto.Signer, pass []byte) string {
	t.Helper()
	der, err := pkcs8.MarshalPrivateKey(key, pass, nil)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: der}))
}

func TestRunACMExportFailsWhenRenewalRepairFails(t *testing.T) {
	domains := []string{"a.example.com"}
	tc := newTestCert(t, domains, 0x07)
	d := issuedDetail("arn:1", domains, tc)
	d.RenewalSummary = &acmtypes.RenewalSummary{
		RenewalStatus: acmtypes.RenewalStatusPendingValidation,
		DomainValidationOptions: []acmtypes.DomainValidation{{DomainName: aws.String(domains[0]), ValidationStatus: acmtypes.DomainStatusPendingValidation,
			ResourceRecord: &acmtypes.ResourceRecord{Name: aws.String("_h.a.example.com."), Value: aws.String("_v.acm-validations.aws."), Type: acmtypes.RecordTypeCname}}},
	}
	f := &fakeACM{certs: map[string]*acmtypes.CertificateDetail{"arn:1": d}, describes: map[string]int{},
		exportPEM: [3]string{tc.leafPEM, tc.chainPEM, tc.keyPEM}}
	r := &recorder{local: map[string]any{"cert": tc.leafPEM, "key": tc.keyPEM}, upsertErr: errors.New("access denied")}
	_, err := runACMExport(context.Background(), f, domains, acmtypes.KeyAlgorithmRsa2048, time.Second, r.deps(), testLogger(t))
	if err == nil || !strings.Contains(err.Error(), "补写 CNAME 失败") {
		t.Fatalf("renewal repair failure must fail the node, got %v", err)
	}
}

func TestRunACMExportFailsOnRenewalFailure(t *testing.T) {
	domains := []string{"a.example.com"}
	tc := newTestCert(t, domains, 0x08)
	d := issuedDetail("arn:1", domains, tc)
	d.RenewalSummary = &acmtypes.RenewalSummary{RenewalStatus: acmtypes.RenewalStatusFailed, RenewalStatusReason: acmtypes.FailureReasonCaaError}
	f := &fakeACM{certs: map[string]*acmtypes.CertificateDetail{"arn:1": d}, describes: map[string]int{},
		exportPEM: [3]string{tc.leafPEM, tc.chainPEM, tc.keyPEM}}
	r := &recorder{local: map[string]any{"cert": tc.leafPEM, "key": tc.keyPEM}}
	_, err := runACMExport(context.Background(), f, domains, acmtypes.KeyAlgorithmRsa2048, time.Second, r.deps(), testLogger(t))
	if err == nil || !strings.Contains(err.Error(), "续期失败") || !strings.Contains(err.Error(), string(acmtypes.FailureReasonCaaError)) {
		t.Fatalf("renewal failure must fail the node, got %v", err)
	}
}

func TestNormalizeACMDomainsIDNA(t *testing.T) {
	got, err := normalizeACMDomains([]string{"*.Bücher.Example.", "bu\u0308cher.example", "xn--bcher-kva.example"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != "*.xn--bcher-kva.example" || got[1] != "xn--bcher-kva.example" {
		t.Fatalf("got %v", got)
	}
}

func TestRunACMExportReuseKeepsACMChain(t *testing.T) {
	domains := []string{"a.example.com"}
	tc := newTestCert(t, domains, 0x09)
	f := &fakeACM{certs: map[string]*acmtypes.CertificateDetail{"arn:1": issuedDetail("arn:1", domains, tc)}, describes: map[string]int{},
		exportPEM: [3]string{tc.leafPEM, tc.chainPEM, tc.keyPEM}}
	// 本地那行只有叶子证书（比如手动上传的），复用时也要带上 ACM 的证书链。
	r := &recorder{local: map[string]any{"cert": tc.leafPEM, "key": tc.keyPEM, "issuer_cert": ""}}
	out, err := runACMExport(context.Background(), f, domains, acmtypes.KeyAlgorithmRsa2048, time.Second, r.deps(), testLogger(t))
	if err != nil {
		t.Fatal(err)
	}
	if f.exports != 0 || out["skip"] != true {
		t.Fatalf("should reuse without export: exports=%d skip=%v", f.exports, out["skip"])
	}
	if strings.Count(out["cert"].(string), "BEGIN CERTIFICATE") != 2 || out["issuerCert"] != tc.chainPEM {
		t.Fatal("reused bundle should contain the ACM chain")
	}
}

func TestACMCommonNameWithin64(t *testing.T) {
	long := strings.Repeat("a", 60) + ".example.com"
	cn, sans, err := acmCommonNameAndSANs([]string{long, "short.example.com", "x.example.com"})
	if err != nil || cn != "short.example.com" || len(sans) != 2 || sans[0] != long || sans[1] != "x.example.com" {
		t.Fatalf("cn=%s sans=%v err=%v", cn, sans, err)
	}
	if _, _, err := acmCommonNameAndSANs([]string{long}); err == nil {
		t.Fatal("all names over 64 should fail")
	}
}
