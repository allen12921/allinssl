package apply

// fork: AWS ACM 可导出公有证书（RequestCertificate Export=ENABLED + ExportCertificate）。
//
// 用法：在 CA 管理里添加自定义 CA，地址填 acm://<region>?access=<aws 类型授权的名称>（也兼容 access_id=<授权 id>），
// 申请节点选这个 CA 时走这里，不走 ACME。证书由 ACM 签发（198 天）并在到期前自动续期，
// allinssl 每次执行只查一次 ACM，序列号变了才导出一次，再交给后面的部署节点。
// 第一次申请时用申请节点的 DNS 授权自动写入 ACM 的验证 CNAME（aws=Route53、aliyun=云解析）；
// 已有同名不同值的记录时不覆盖、报错。这条记录要一直保留，ACM 续期也靠它。

import (
	"ALLinSSL/backend/internal/access"
	"ALLinSSL/backend/internal/cert"
	"ALLinSSL/backend/public"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	openapi "github.com/alibabacloud-go/darabonba-openapi/v2/client"
	"github.com/alibabacloud-go/tea/dara"
	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/acm"
	acmtypes "github.com/aws/aws-sdk-go-v2/service/acm/types"
	"github.com/aws/aws-sdk-go-v2/service/route53"
	r53types "github.com/aws/aws-sdk-go-v2/service/route53/types"
	alidns "github.com/go-acme/alidns-20150109/v4/client"
	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/challenge/dns01"
	"github.com/youmark/pkcs8"
	"golang.org/x/net/idna"
)

const (
	acmExportScheme = "acm://"
	// 等签发的时间按节点的 certificate_timeout，最少 30 秒。调度器要等整批工作流跑完才进入下一分钟，
	// 不能长时间占着；没等到就报失败，下次执行接着等。首次申请建议把证书超时设成 600 秒。
	acmMinWait         = 30 * time.Second
	acmPollInterval    = 10 * time.Second
	acmRecordsWait     = 2 * time.Minute
	acmTagKey          = "managed-by"
	acmTagValue        = "allinssl"
	acmCNAMETTL        = 300
	aliDNSDefaultRegin = "cn-hangzhou"
)

var acmRegionPattern = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]+$`)

// ACM 公有证书只支持这三种密钥。
var acmKeyAlgorithms = map[string]acmtypes.KeyAlgorithm{
	"RSA2048": acmtypes.KeyAlgorithmRsa2048,
	"EC256":   acmtypes.KeyAlgorithmEcPrime256v1,
	"EC384":   acmtypes.KeyAlgorithmEcSecp384r1,
}

type acmExportTarget struct {
	Region     string
	AccessName string // acm://<region>?access=<aws 授权名称>：界面上看得到名称、看不到 id，推荐用这个
	AccessID   string // acm://<region>?access_id=<aws 授权 id>：兼容旧写法
}

func (t *acmExportTarget) accessLabel() string {
	if t.AccessName != "" {
		return t.AccessName
	}
	return "id " + t.AccessID
}

type acmValidationRecord struct {
	Name  string
	Value string
}

func (r acmValidationRecord) String() string {
	return fmt.Sprintf("%s CNAME %s", r.Name, r.Value)
}

// acmAPI 是用到的 ACM 接口，测试里换成假的实现。
type acmAPI interface {
	ListCertificates(ctx context.Context, params *acm.ListCertificatesInput, optFns ...func(*acm.Options)) (*acm.ListCertificatesOutput, error)
	DescribeCertificate(ctx context.Context, params *acm.DescribeCertificateInput, optFns ...func(*acm.Options)) (*acm.DescribeCertificateOutput, error)
	RequestCertificate(ctx context.Context, params *acm.RequestCertificateInput, optFns ...func(*acm.Options)) (*acm.RequestCertificateOutput, error)
	GetCertificate(ctx context.Context, params *acm.GetCertificateInput, optFns ...func(*acm.Options)) (*acm.GetCertificateOutput, error)
	ExportCertificate(ctx context.Context, params *acm.ExportCertificateInput, optFns ...func(*acm.Options)) (*acm.ExportCertificateOutput, error)
}

type acmExportRequest struct {
	Target      *acmExportTarget
	Domains     []string
	Algorithm   string
	Provider    string
	ProviderID  string
	NameServers []string
	Proxy       string
	RunID       string
	WaitTimeout time.Duration
}

type acmExportDeps struct {
	ensureCNAMEs func(ctx context.Context, records []acmValidationRecord) error
	// findLocalByLeaf 在本地证书库里找叶子证书完全相同的证书（含私钥），找不到返回 nil。
	findLocalByLeaf func(leafDER []byte) (map[string]any, error)
	saveCert        func(key, certPEM, issuerPEM string) error
	pollInterval    time.Duration
	recordsWait     time.Duration
}

// 同一张 ACM 证书同时只让一个节点做「查本地 → 导出 → 存库」，避免重复导出私钥、重复存库。
var acmCertLocks sync.Map

func lockACMCert(arn string) func() {
	m, _ := acmCertLocks.LoadOrStore(arn, &sync.Mutex{})
	mu := m.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

// parseACMExportURL 解析自定义 CA 地址；不是 acm:// 开头时 ok=false，走原来的 ACME 流程。
func parseACMExportURL(raw string) (target *acmExportTarget, ok bool, err error) {
	raw = strings.TrimSpace(raw)
	if !strings.HasPrefix(strings.ToLower(raw), acmExportScheme) {
		return nil, false, nil
	}
	const format = "acm://<region>?access=<aws 授权名称>"
	u, err := url.Parse(raw)
	if err != nil {
		return nil, true, fmt.Errorf("ACM CA 地址格式错误（应为 %s）：%w", format, err)
	}
	region := strings.ToLower(u.Host)
	if !acmRegionPattern.MatchString(region) {
		return nil, true, fmt.Errorf("ACM CA 地址里的区域无效：%q（应为 %s）", u.Host, format)
	}
	// 选哪个授权决定了用哪个 AWS 账号签证书：查询串写坏、参数重复都直接报错，不能静默取第一个。
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return nil, true, fmt.Errorf("ACM CA 地址的参数格式错误（授权名称里的特殊字符要按 URL 编码，应为 %s）：%w", format, err)
	}
	if n := len(q["access"]) + len(q["access_id"]); n != 1 {
		return nil, true, fmt.Errorf("ACM CA 地址里 access / access_id 要正好填一个，现在是 %d 个（应为 %s）", n, format)
	}
	name := strings.TrimSpace(q.Get("access"))
	accessID := strings.TrimSpace(q.Get("access_id"))
	switch {
	case name != "":
		return &acmExportTarget{Region: region, AccessName: name}, true, nil
	case accessID != "":
		if n, err := strconv.Atoi(accessID); err != nil || n <= 0 {
			return nil, true, fmt.Errorf("ACM CA 地址里的 access_id 无效：%q（应为 %s）", accessID, format)
		}
		return &acmExportTarget{Region: region, AccessID: accessID}, true, nil
	default:
		return nil, true, fmt.Errorf("ACM CA 地址缺少 access（aws 授权名称，应为 %s）", format)
	}
}

// resolveACMAccessID 把 CA 地址里的授权换成授权 id：按名称时只在 aws 类型的授权里找，
// 同名的有多个时报错，不随便挑一个。
func resolveACMAccessID(t *acmExportTarget) (string, error) {
	if t.AccessName == "" {
		return t.AccessID, nil
	}
	s, err := access.GetSqlite()
	if err != nil {
		return "", err
	}
	defer s.Close()
	rows, err := s.Where("name=? and type=?", []interface{}{t.AccessName, "aws"}).Select()
	if err != nil {
		return "", fmt.Errorf("查询授权 %s 失败：%w", t.AccessName, err)
	}
	return pickACMAccessID(rows, t.AccessName)
}

func pickACMAccessID(rows []map[string]any, name string) (string, error) {
	switch len(rows) {
	case 0:
		return "", fmt.Errorf("没有名为 %s 的 aws 授权（请在授权管理里确认名称）", name)
	case 1:
		return fmt.Sprint(rows[0]["id"]), nil
	default:
		return "", fmt.Errorf("有 %d 个名为 %s 的 aws 授权，请先改名，让名称唯一", len(rows), name)
	}
}

// lookupACMExportTarget 按申请节点的 email + ca 找 CA 账号，地址是 acm:// 时返回目标。
// 内置 CA 和查不到账号时返回 ok=false，走原有 ACME 流程；数据库出错时报错，
// 不能退回 ACME 流程（那边可能直接复用本地旧证书，ACM 工作流就不再检查 ACM 了）。
func lookupACMExportTarget(email, ca string) (*acmExportTarget, bool, error) {
	if ca == "" || ca == "letsencrypt" || CADirURLMap[ca] != "" {
		return nil, false, nil
	}
	db, err := GetSqlite()
	if err != nil {
		return nil, false, fmt.Errorf("打开 CA 账号数据库失败：%w", err)
	}
	defer db.Close()
	rows, err := db.Where(`email=? and type=?`, []interface{}{email, ca}).Select()
	if err != nil {
		return nil, false, fmt.Errorf("查询 CA 账号失败：%w", err)
	}
	if len(rows) == 0 {
		return nil, false, nil
	}
	dirURL, _ := rows[0]["CADirURL"].(string)
	return parseACMExportURL(dirURL)
}

func applyACMExport(req acmExportRequest, logger *public.Logger) (map[string]any, error) {
	logger.Debug(fmt.Sprintf("CA 是 AWS ACM 可导出证书（区域 %s，授权 %s），不走 ACME", req.Target.Region, req.Target.accessLabel()))
	keyAlg, ok := acmKeyAlgorithms[req.Algorithm]
	if !ok {
		return nil, fmt.Errorf("ACM 只支持 RSA2048、EC256、EC384 三种密钥算法，当前是 %s", req.Algorithm)
	}
	domains, err := normalizeACMDomains(req.Domains)
	if err != nil {
		return nil, err
	}
	if req.WaitTimeout < acmMinWait {
		req.WaitTimeout = acmMinWait
	}
	ctx, cancel := context.WithTimeout(context.Background(), req.WaitTimeout+5*time.Minute)
	defer cancel()

	accessID, err := resolveACMAccessID(req.Target)
	if err != nil {
		return nil, err
	}
	creds, accessType, err := loadAccessCreds(accessID)
	if err != nil {
		return nil, err
	}
	if accessType != "aws" {
		return nil, fmt.Errorf("ACM CA 用的授权 %s 不是 aws 类型（当前 %s）", req.Target.accessLabel(), accessType)
	}
	awsCfg, err := newAWSConfig(ctx, creds, req.Target.Region, req.Proxy)
	if err != nil {
		return nil, err
	}
	deps := acmExportDeps{
		ensureCNAMEs: func(ctx context.Context, records []acmValidationRecord) error {
			return ensureACMValidationCNAMEs(ctx, req.Provider, req.ProviderID, req.NameServers, req.Proxy, records, logger)
		},
		findLocalByLeaf: findLocalCertByLeaf,
		saveCert: func(key, certPEM, issuerPEM string) error {
			_, err := cert.SaveCert("workflow", key, certPEM, issuerPEM, req.RunID)
			return err
		},
		pollInterval: acmPollInterval,
		recordsWait:  acmRecordsWait,
	}
	return runACMExport(ctx, acm.NewFromConfig(awsCfg), domains, keyAlg, req.WaitTimeout, deps, logger)
}

func runACMExport(ctx context.Context, c acmAPI, domains []string, keyAlg acmtypes.KeyAlgorithm, waitTimeout time.Duration, deps acmExportDeps, logger *public.Logger) (map[string]any, error) {
	// 等 CNAME 和等签发共用一个截止时间，整个节点不超过配置的证书超时。
	deadline := time.Now().Add(waitTimeout)
	recordsWait := func() time.Duration { return min(deps.recordsWait, max(time.Until(deadline), 0)) }
	detail, err := findACMCertificate(ctx, c, domains, keyAlg)
	if err != nil {
		return nil, err
	}
	var arn string
	if detail == nil {
		arn, err = requestACMCertificate(ctx, c, domains, keyAlg)
		if err != nil {
			return nil, err
		}
		logger.Debug("ACM 里没有对应的可导出证书，已申请新证书：" + arn)
		// 刚申请的证书要过几秒才能查到详情，这里会重试。
		detail, err = waitACMValidationRecords(ctx, c, arn, recordsWait(), deps.pollInterval)
		if err != nil {
			return nil, err
		}
	} else {
		arn = aws.ToString(detail.CertificateArn)
		logger.Debug(fmt.Sprintf("找到 ACM 证书 %s，状态 %s", arn, detail.Status))
	}

	switch detail.Status {
	case acmtypes.CertificateStatusIssued:
	case acmtypes.CertificateStatusPendingValidation:
		detail, err = waitACMValidationRecords(ctx, c, arn, recordsWait(), deps.pollInterval)
		if err != nil {
			return nil, err
		}
		records := acmPendingRecords(detail.DomainValidationOptions)
		if len(records) > 0 {
			logger.Debug("检查/写入 ACM 验证 CNAME：" + formatACMRecords(records))
			if err := deps.ensureCNAMEs(ctx, records); err != nil {
				return nil, fmt.Errorf("处理 ACM 验证 CNAME 失败（需要的记录：%s）：%w", formatACMRecords(records), err)
			}
		}
		detail, err = waitACMIssued(ctx, c, arn, max(time.Until(deadline), 0), deps.pollInterval, logger)
		if err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("ACM 证书 %s 状态是 %s，无法使用（%s）", arn, detail.Status, detail.FailureReason)
	}

	if err := checkACMRenewal(ctx, detail, deps, logger); err != nil {
		return nil, err
	}

	unlock := lockACMCert(arn)
	defer unlock()

	serial := normalizeACMSerial(aws.ToString(detail.Serial))
	notAfter := aws.ToTime(detail.NotAfter).Format(time.DateTime)
	// 用 ACM 当前的证书在本地证书库里找同一张：找到就说明已经导出过，复用本地私钥，
	// 证书链用 ACM 返回的（本地那行可能是别人手动上传的、不带中间证书）。
	leafDER, leafPEM, chainPEM, err := currentACMCert(ctx, c, arn)
	if err != nil {
		return nil, err
	}
	local, err := deps.findLocalByLeaf(leafDER)
	if err != nil {
		return nil, fmt.Errorf("查询本地证书失败：%w", err)
	}
	if local != nil {
		fullChain := joinPEM(leafPEM, chainPEM)
		key, _ := local["key"].(string)
		if _, err := tls.X509KeyPair([]byte(fullChain), []byte(key)); err == nil {
			logger.Debug(fmt.Sprintf("ACM 证书没有变化（序列号 %s，到期 %s UTC），复用本地证书", serial, notAfter))
			return map[string]any{
				"cert":       fullChain,
				"key":        key,
				"issuerCert": chainPEM,
				"skip":       true,
			}, nil
		}
		logger.Debug("本地同一张证书的私钥不匹配，重新从 ACM 导出")
	}

	certPEM, exportChainPEM, keyPEM, err := exportACMCertificate(ctx, c, arn)
	if err != nil {
		return nil, err
	}
	fullChain := joinPEM(certPEM, exportChainPEM)
	if _, err := tls.X509KeyPair([]byte(fullChain), []byte(keyPEM)); err != nil {
		return nil, fmt.Errorf("ACM 导出的证书和私钥不匹配：%w", err)
	}
	if err := deps.saveCert(keyPEM, fullChain, exportChainPEM); err != nil {
		return nil, err
	}
	logger.Debug(fmt.Sprintf("已从 ACM 导出证书（序列号 %s，到期 %s UTC）", serial, notAfter))
	return map[string]any{
		"cert":       fullChain,
		"key":        keyPEM,
		"issuerCert": exportChainPEM,
	}, nil
}

// checkACMRenewal 处理 ACM 的续期状态：
// 正常情况下验证 CNAME 一直在，续期不需要处理；记录被删导致续期卡在待验证时补上，补不上或续期已失败时
// 让节点失败，否则旧证书还有效期间每天都显示成功，直到证书过期。
func checkACMRenewal(ctx context.Context, detail *acmtypes.CertificateDetail, deps acmExportDeps, logger *public.Logger) error {
	rs := detail.RenewalSummary
	if rs == nil {
		return nil
	}
	switch rs.RenewalStatus {
	case acmtypes.RenewalStatusPendingValidation:
		if records := acmPendingRecords(rs.DomainValidationOptions); len(records) > 0 {
			logger.Debug("ACM 续期在等待 DNS 验证，检查/补写 CNAME：" + formatACMRecords(records))
			if err := deps.ensureCNAMEs(ctx, records); err != nil {
				return fmt.Errorf("ACM 续期在等待 DNS 验证，检查/补写 CNAME 失败（需要的记录：%s）：%w", formatACMRecords(records), err)
			}
		}
	case acmtypes.RenewalStatusFailed:
		return fmt.Errorf("ACM 证书 %s 续期失败（%s），当前证书 %s UTC 到期，请到 ACM 控制台处理",
			aws.ToString(detail.CertificateArn), rs.RenewalStatusReason, aws.ToTime(detail.NotAfter).Format(time.DateTime))
	}
	return nil
}

// currentACMCert 取 ACM 当前的证书和证书链（GetCertificate 不含私钥，不算导出）。
func currentACMCert(ctx context.Context, c acmAPI, arn string) (leafDER []byte, leafPEM, chainPEM string, err error) {
	out, err := c.GetCertificate(ctx, &acm.GetCertificateInput{CertificateArn: aws.String(arn)})
	if err != nil {
		return nil, "", "", fmt.Errorf("读取 ACM 证书 %s 失败：%w", arn, err)
	}
	leafPEM = aws.ToString(out.Certificate)
	block, _ := pem.Decode([]byte(leafPEM))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, "", "", fmt.Errorf("ACM 证书 %s 返回的内容不是证书", arn)
	}
	return block.Bytes, leafPEM, aws.ToString(out.CertificateChain), nil
}

// findLocalCertByLeaf 在本地证书库里找叶子证书和 leafDER 完全相同的证书。
// cert.sha256 就是叶子证书 DER 的 SHA256（public.GetSHA256），按它精确查；
// 不看工作流和来源：同一张 ACM 证书被多个工作流用时只导出一次。
func findLocalCertByLeaf(leafDER []byte) (map[string]any, error) {
	s, err := public.NewSqlite("data/data.db", "")
	if err != nil {
		return nil, err
	}
	defer s.Close()
	s.TableName = "cert"
	sum := sha256.Sum256(leafDER)
	rows, err := s.Where("sha256=?", []interface{}{hex.EncodeToString(sum[:])}).Select()
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		certStr, _ := row["cert"].(string)
		block, _ := pem.Decode([]byte(certStr))
		if block != nil && block.Type == "CERTIFICATE" && bytes.Equal(block.Bytes, leafDER) {
			if key, _ := row["key"].(string); key != "" {
				return row, nil
			}
		}
	}
	return nil, nil
}

// normalizeACMDomains 小写、去掉结尾的点、去重，中文域名转成 punycode（ACM 只认 ASCII）。
func normalizeACMDomains(domains []string) ([]string, error) {
	seen := make(map[string]bool, len(domains))
	out := make([]string, 0, len(domains))
	for _, d := range domains {
		d = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
		if d == "" {
			continue
		}
		prefix := ""
		if strings.HasPrefix(d, "*.") {
			prefix, d = "*.", d[2:]
		}
		// Lookup 规则会先做 Unicode 规范化，同一个字的不同写法得到同一个域名。
		ascii, err := idna.Lookup.ToASCII(d)
		if err != nil {
			return nil, fmt.Errorf("域名 %s 无法转换成 ASCII：%w", d, err)
		}
		d = prefix + strings.ToLower(ascii)
		if seen[d] {
			continue
		}
		seen[d] = true
		out = append(out, d)
	}
	if len(out) == 0 {
		return nil, errors.New("域名不能为空")
	}
	return out, nil
}

func sameDomainSet(a, b []string) bool {
	na, _ := normalizeACMDomains(a)
	nb, _ := normalizeACMDomains(b)
	if len(na) == 0 || len(na) != len(nb) {
		return false
	}
	set := make(map[string]bool, len(na))
	for _, d := range na {
		set[d] = true
	}
	for _, d := range nb {
		if !set[d] {
			return false
		}
	}
	return true
}

// findACMCertificate 找域名集合、密钥算法都一致的可导出证书；已签发的优先，其次是最新的待验证证书。
func findACMCertificate(ctx context.Context, c acmAPI, domains []string, keyAlg acmtypes.KeyAlgorithm) (*acmtypes.CertificateDetail, error) {
	input := &acm.ListCertificatesInput{
		CertificateStatuses: []acmtypes.CertificateStatus{
			acmtypes.CertificateStatusIssued,
			acmtypes.CertificateStatusPendingValidation,
		},
		Includes: &acmtypes.Filters{
			KeyTypes:     []acmtypes.KeyAlgorithm{keyAlg},
			ExportOption: acmtypes.CertificateExportEnabled,
		},
	}
	var best *acmtypes.CertificateDetail
	for {
		out, err := c.ListCertificates(ctx, input)
		if err != nil {
			return nil, fmt.Errorf("查询 ACM 证书列表失败：%w", err)
		}
		for _, s := range out.CertificateSummaryList {
			if s.Type != acmtypes.CertificateTypeAmazonIssued {
				continue
			}
			if !aws.ToBool(s.HasAdditionalSubjectAlternativeNames) && !sameDomainSet(s.SubjectAlternativeNameSummaries, domains) {
				continue
			}
			// 列表里的 SAN 可能被截断，以详情为准。
			d, err := describeACMCertificate(ctx, c, aws.ToString(s.CertificateArn))
			if err != nil {
				return nil, err
			}
			if !sameDomainSet(d.SubjectAlternativeNames, domains) || !sameKeyAlgorithm(d.KeyAlgorithm, keyAlg) {
				continue
			}
			// 列表已按 ExportOption=ENABLED 过滤；详情里明确是 DISABLED 时再排除一次。
			if s.ExportOption == acmtypes.CertificateExportDisabled ||
				(d.Options != nil && d.Options.Export == acmtypes.CertificateExportDisabled) {
				continue
			}
			if !acmUsableForServer(d) || !acmDNSValidated(d) {
				continue
			}
			if betterACMCandidate(d, best) {
				best = d
			}
		}
		if aws.ToString(out.NextToken) == "" {
			return best, nil
		}
		input.NextToken = out.NextToken
	}
}

// acmUsableForServer 排除不能做服务器认证的证书（比如只能做客户端认证的证书）。
func acmUsableForServer(d *acmtypes.CertificateDetail) bool {
	if len(d.ExtendedKeyUsages) == 0 {
		return true
	}
	for _, u := range d.ExtendedKeyUsages {
		if u.Name == acmtypes.ExtendedKeyUsageNameTlsWebServerAuthentication {
			return true
		}
	}
	return false
}

// acmDNSValidated 只用 DNS 验证的证书：邮件验证的拿不到 CNAME，也不能靠 CNAME 自动续期。
func acmDNSValidated(d *acmtypes.CertificateDetail) bool {
	for _, o := range d.DomainValidationOptions {
		if o.ValidationMethod != "" && o.ValidationMethod != acmtypes.ValidationMethodDns {
			return false
		}
	}
	return true
}

// sameKeyAlgorithm 比较密钥算法：SDK 枚举是 RSA_2048，DescribeCertificate 实际返回 RSA-2048。
func sameKeyAlgorithm(a, b acmtypes.KeyAlgorithm) bool {
	norm := func(k acmtypes.KeyAlgorithm) string { return strings.ReplaceAll(string(k), "-", "_") }
	return strings.EqualFold(norm(a), norm(b))
}

func betterACMCandidate(d, best *acmtypes.CertificateDetail) bool {
	if best == nil {
		return true
	}
	dIssued := d.Status == acmtypes.CertificateStatusIssued
	bIssued := best.Status == acmtypes.CertificateStatusIssued
	if dIssued != bIssued {
		return dIssued
	}
	if dIssued {
		return aws.ToTime(d.NotAfter).After(aws.ToTime(best.NotAfter))
	}
	return aws.ToTime(d.CreatedAt).After(aws.ToTime(best.CreatedAt))
}

func describeACMCertificate(ctx context.Context, c acmAPI, arn string) (*acmtypes.CertificateDetail, error) {
	out, err := c.DescribeCertificate(ctx, &acm.DescribeCertificateInput{CertificateArn: aws.String(arn)})
	if err != nil {
		return nil, fmt.Errorf("查询 ACM 证书 %s 失败：%w", arn, err)
	}
	if out.Certificate == nil {
		return nil, fmt.Errorf("ACM 证书 %s 没有返回详情", arn)
	}
	return out.Certificate, nil
}

// acmIdempotencyToken 让一小时内的重复申请返回同一张证书（ACM 要求 \w+，最长 32 位）。
func acmIdempotencyToken(domains []string, keyAlg acmtypes.KeyAlgorithm) string {
	sorted := append([]string(nil), domains...)
	sort.Strings(sorted)
	sum := sha256.Sum256([]byte(strings.Join(sorted, ",") + "|" + string(keyAlg)))
	return "allinssl" + hex.EncodeToString(sum[:])[:24]
}

// acmCommonNameAndSANs 选第一个不超过 64 个字符的域名做 CN（ACM 的 DomainName 上限 64，SAN 没有这个限制）。
func acmCommonNameAndSANs(domains []string) (string, []string, error) {
	for i, d := range domains {
		if len(d) <= 64 {
			sans := make([]string, 0, len(domains)-1)
			sans = append(sans, domains[:i]...)
			sans = append(sans, domains[i+1:]...)
			return d, sans, nil
		}
	}
	return "", nil, errors.New("ACM 要求至少有一个域名不超过 64 个字符（用作证书 CN）")
}

func requestACMCertificate(ctx context.Context, c acmAPI, domains []string, keyAlg acmtypes.KeyAlgorithm) (string, error) {
	cn, sans, err := acmCommonNameAndSANs(domains)
	if err != nil {
		return "", err
	}
	input := &acm.RequestCertificateInput{
		DomainName:       aws.String(cn),
		ValidationMethod: acmtypes.ValidationMethodDns,
		KeyAlgorithm:     keyAlg,
		IdempotencyToken: aws.String(acmIdempotencyToken(domains, keyAlg)),
		Options:          &acmtypes.CertificateOptions{Export: acmtypes.CertificateExportEnabled},
		Tags:             []acmtypes.Tag{{Key: aws.String(acmTagKey), Value: aws.String(acmTagValue)}},
	}
	if len(sans) > 0 {
		input.SubjectAlternativeNames = sans
	}
	out, err := c.RequestCertificate(ctx, input)
	if err != nil {
		return "", fmt.Errorf("ACM 申请证书失败：%w", err)
	}
	return aws.ToString(out.CertificateArn), nil
}

// waitACMValidationRecords 等 ACM 把验证 CNAME 填进详情。刚申请的证书要几秒钟才查得到，
// 这期间 DescribeCertificate 返回 ResourceNotFoundException，要重试。
func waitACMValidationRecords(ctx context.Context, c acmAPI, arn string, wait, interval time.Duration) (*acmtypes.CertificateDetail, error) {
	deadline := time.Now().Add(wait)
	for {
		d, err := describeACMCertificate(ctx, c, arn)
		var notFound *acmtypes.ResourceNotFoundException
		switch {
		case err != nil && errors.As(err, &notFound) && time.Now().Before(deadline):
		case err != nil:
			return nil, err
		case d.Status != acmtypes.CertificateStatusPendingValidation || acmRecordsReady(d.DomainValidationOptions):
			return d, nil
		case time.Now().After(deadline):
			return nil, fmt.Errorf("ACM 证书 %s 等了 %s 还没给出验证 CNAME，下次执行会继续", arn, wait)
		}
		if err := sleepCtx(ctx, interval); err != nil {
			return nil, err
		}
	}
}

func acmRecordsReady(opts []acmtypes.DomainValidation) bool {
	if len(opts) == 0 {
		return false
	}
	for _, o := range opts {
		if o.ValidationStatus == acmtypes.DomainStatusSuccess {
			continue
		}
		if o.ResourceRecord == nil || aws.ToString(o.ResourceRecord.Name) == "" || aws.ToString(o.ResourceRecord.Value) == "" {
			return false
		}
	}
	return true
}

// acmPendingRecords 取出还没验证通过的 CNAME；通配符和裸域名是同一条记录，去重。
func acmPendingRecords(opts []acmtypes.DomainValidation) []acmValidationRecord {
	seen := map[string]bool{}
	var out []acmValidationRecord
	for _, o := range opts {
		if o.ValidationStatus == acmtypes.DomainStatusSuccess || o.ResourceRecord == nil {
			continue
		}
		if o.ResourceRecord.Type != "" && o.ResourceRecord.Type != acmtypes.RecordTypeCname {
			continue
		}
		name := strings.ToLower(dns01.ToFqdn(aws.ToString(o.ResourceRecord.Name)))
		value := strings.ToLower(dns01.ToFqdn(aws.ToString(o.ResourceRecord.Value)))
		if name == "." || value == "." || seen[name] {
			continue
		}
		seen[name] = true
		out = append(out, acmValidationRecord{Name: name, Value: value})
	}
	return out
}

func formatACMRecords(records []acmValidationRecord) string {
	parts := make([]string, len(records))
	for i, r := range records {
		parts[i] = r.String()
	}
	return strings.Join(parts, "；")
}

func waitACMIssued(ctx context.Context, c acmAPI, arn string, wait, interval time.Duration, logger *public.Logger) (*acmtypes.CertificateDetail, error) {
	deadline := time.Now().Add(wait)
	for {
		d, err := describeACMCertificate(ctx, c, arn)
		if err != nil {
			return nil, err
		}
		switch d.Status {
		case acmtypes.CertificateStatusIssued:
			logger.Debug("ACM 证书已签发：" + arn)
			return d, nil
		case acmtypes.CertificateStatusPendingValidation:
			for _, o := range d.DomainValidationOptions {
				if o.ValidationStatus == acmtypes.DomainStatusFailed {
					return nil, fmt.Errorf("ACM 域名验证失败：%s", aws.ToString(o.DomainName))
				}
			}
		default:
			return nil, fmt.Errorf("ACM 证书 %s 状态变成 %s（%s）", arn, d.Status, d.FailureReason)
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("ACM 证书 %s 等了 %s 还在等待 DNS 验证（CNAME 已写入：%s），下次执行会继续等待",
				arn, wait, formatACMRecords(acmPendingRecords(d.DomainValidationOptions)))
		}
		if err := sleepCtx(ctx, interval); err != nil {
			return nil, err
		}
	}
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// normalizeACMSerial 把 ACM 的 "0a:1b:..." 转成和 big.Int.Text(16) 一样的写法。
func normalizeACMSerial(s string) string {
	s = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(s), ":", ""))
	s = strings.TrimLeft(s, "0")
	return s
}

func joinPEM(parts ...string) string {
	var b strings.Builder
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		b.WriteString(p)
		b.WriteString("\n")
	}
	return b.String()
}

func exportACMCertificate(ctx context.Context, c acmAPI, arn string) (certPEM, chainPEM, keyPEM string, err error) {
	// 口令只在这次调用里用；hex 不含 ACM 禁止的 # $ %。
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", "", "", err
	}
	passphrase := []byte(hex.EncodeToString(raw))
	out, err := c.ExportCertificate(ctx, &acm.ExportCertificateInput{
		CertificateArn: aws.String(arn),
		Passphrase:     passphrase,
	})
	if err != nil {
		return "", "", "", fmt.Errorf("ACM 导出证书失败：%w", err)
	}
	keyPEM, err = decryptACMPrivateKey(aws.ToString(out.PrivateKey), passphrase)
	if err != nil {
		return "", "", "", err
	}
	return aws.ToString(out.Certificate), aws.ToString(out.CertificateChain), keyPEM, nil
}

// decryptACMPrivateKey 解密 ACM 导出的加密 PKCS#8 私钥，转成和 lego 一样的 PEM（RSA/EC PRIVATE KEY）。
func decryptACMPrivateKey(encPEM string, passphrase []byte) (string, error) {
	block, _ := pem.Decode([]byte(encPEM))
	if block == nil || block.Type != "ENCRYPTED PRIVATE KEY" {
		return "", errors.New("ACM 导出的私钥不是加密的 PKCS#8 PEM")
	}
	key, err := pkcs8.ParsePKCS8PrivateKey(block.Bytes, passphrase)
	if err != nil {
		return "", fmt.Errorf("解密 ACM 私钥失败：%w", err)
	}
	pemBlock := certcrypto.PEMBlock(key)
	if pemBlock == nil {
		return "", fmt.Errorf("不支持的私钥类型 %T", key)
	}
	return string(pem.EncodeToMemory(pemBlock)), nil
}

func loadAccessCreds(accessID string) (map[string]string, string, error) {
	data, err := access.GetAccess(accessID)
	if err != nil {
		return nil, "", err
	}
	accessType, _ := data["type"].(string)
	raw, ok := data["config"].(string)
	if !ok {
		return nil, accessType, fmt.Errorf("授权 %s 的配置格式错误", accessID)
	}
	var creds map[string]string
	if err := json.Unmarshal([]byte(raw), &creds); err != nil {
		return nil, accessType, fmt.Errorf("授权 %s 的配置格式错误：%w", accessID, err)
	}
	return creds, accessType, nil
}

func newAWSConfig(ctx context.Context, creds map[string]string, region, proxy string) (aws.Config, error) {
	ak, sk := creds["access_key_id"], creds["secret_access_key"]
	if ak == "" || sk == "" {
		return aws.Config{}, errors.New("aws 授权缺少 access_key_id 或 secret_access_key")
	}
	if region == "" {
		region = "us-east-1"
	}
	opts := []func(*awsconfig.LoadOptions) error{
		awsconfig.WithRegion(region),
		awsconfig.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(ak, sk, "")),
	}
	// 申请节点配置了代理时，ACM 和 Route53 请求也走代理（保留证书校验）。
	if proxy != "" {
		proxyURL, err := url.Parse(proxy)
		if err != nil {
			return aws.Config{}, fmt.Errorf("无效的代理地址: %v", err)
		}
		opts = append(opts, awsconfig.WithHTTPClient(awshttp.NewBuildableClient().WithTransportOptions(func(tr *http.Transport) {
			tr.Proxy = http.ProxyURL(proxyURL)
		})))
	}
	return awsconfig.LoadDefaultConfig(ctx, opts...)
}

// ensureACMValidationCNAMEs 用申请节点的 DNS 授权写入验证 CNAME：已有同名同值的跳过，
// 同名不同值的不覆盖、直接报错（可能是别的账号或别的用途的记录），没有才新建。
func ensureACMValidationCNAMEs(ctx context.Context, provider, providerID string, nameServers []string, proxy string, records []acmValidationRecord, logger *public.Logger) error {
	if len(records) == 0 {
		return nil
	}
	creds, _, err := loadAccessCreds(providerID)
	if err != nil {
		return err
	}
	switch provider {
	case "aws":
		return ensureRoute53CNAMEs(ctx, creds, nameServers, proxy, records, logger)
	case "aliyun":
		return ensureAliDNSCNAMEs(ctx, creds, nameServers, proxy, records, logger)
	default:
		return fmt.Errorf("DNS 授权类型 %s 不支持自动写入 CNAME", provider)
	}
}

// checkExistingCNAME 比较已有记录和 ACM 要求的值：相同返回 true；不同返回错误，调用方不能覆盖。
func checkExistingCNAME(r acmValidationRecord, existingValue string) (bool, error) {
	// ACM 也接受去掉开头下划线的值（有的 DNS 服务商不允许值以下划线开头），记录名的下划线不能去。
	norm := func(v string) string {
		return strings.TrimPrefix(strings.ToLower(dns01.UnFqdn(strings.TrimSpace(v))), "_")
	}
	if norm(existingValue) == norm(r.Value) {
		return true, nil
	}
	return false, fmt.Errorf("已有同名 CNAME %s → %s，和 ACM 要求的 %s 不同，没有覆盖，请人工确认这条记录的用途",
		r.Name, existingValue, r.Value)
}

func findZone(fqdn string, nameServers []string) (string, error) {
	// 前端新建节点时 name_server 是空字符串，解析后是 [""]，要过滤掉；不带端口的补 53。
	var servers []string
	for _, s := range nameServers {
		if s = strings.TrimSpace(s); s != "" {
			servers = append(servers, s)
		}
	}
	// 不用 lego 的全局解析器（别的 ACME 节点会改它），没填时和 Apply 的默认值一致。
	if len(servers) == 0 {
		servers = []string{"8.8.8.8:53", "1.1.1.1:53"}
	}
	return dns01.FindZoneByFqdnCustom(fqdn, dns01.ParseNameservers(servers))
}

func ensureRoute53CNAMEs(ctx context.Context, creds map[string]string, nameServers []string, proxy string, records []acmValidationRecord, logger *public.Logger) error {
	cfg, err := newAWSConfig(ctx, creds, creds["region"], proxy)
	if err != nil {
		return err
	}
	client := route53.NewFromConfig(cfg)
	for _, r := range records {
		zone, err := findZone(r.Name, nameServers)
		if err != nil {
			return fmt.Errorf("找不到 %s 所在的 DNS 区域：%w", r.Name, err)
		}
		zoneID, err := findRoute53ZoneID(ctx, client, zone)
		if err != nil {
			return err
		}
		existing, found, err := getRoute53CNAME(ctx, client, zoneID, r.Name)
		if err != nil {
			return err // 查询失败，或同名有带路由策略的记录
		}
		if found {
			if _, err := checkExistingCNAME(r, existing); err != nil {
				return err
			}
			logger.Debug(fmt.Sprintf("Route53 区域 %s 已有这条记录，跳过：%s", zone, r))
			continue
		}
		// 用 CREATE 不用 UPSERT：查完到写入之间如果有人建了同名记录，Route53 会拒绝，不会覆盖。
		_, err = client.ChangeResourceRecordSets(ctx, &route53.ChangeResourceRecordSetsInput{
			HostedZoneId: aws.String(zoneID),
			ChangeBatch: &r53types.ChangeBatch{
				Comment: aws.String("ACM DNS validation (allinssl)"),
				Changes: []r53types.Change{{
					Action: r53types.ChangeActionCreate,
					ResourceRecordSet: &r53types.ResourceRecordSet{
						Name:            aws.String(r.Name),
						Type:            r53types.RRTypeCname,
						TTL:             aws.Int64(acmCNAMETTL),
						ResourceRecords: []r53types.ResourceRecord{{Value: aws.String(r.Value)}},
					},
				}},
			},
		})
		if err != nil {
			// 并发：别的节点刚建了同一条记录。再查一次，值相同就算成功。
			if existing, found, getErr := getRoute53CNAME(ctx, client, zoneID, r.Name); getErr != nil && found {
				return getErr
			} else if getErr == nil && found {
				if _, cmpErr := checkExistingCNAME(r, existing); cmpErr != nil {
					return cmpErr
				}
				logger.Debug(fmt.Sprintf("Route53 区域 %s 已有这条记录（并发创建），跳过：%s", zone, r))
				continue
			}
			return fmt.Errorf("Route53 写入 %s 失败：%w", r.Name, err)
		}
		logger.Debug(fmt.Sprintf("已在 Route53 区域 %s（%s）新建 %s", zone, zoneID, r))
	}
	return nil
}

// getRoute53CNAME 查同名 CNAME 记录，返回它的值。同名有多条（加权、故障转移等路由策略）时
// ACM 可能解析到其中任意一条，不好判断，当成冲突报错。
func getRoute53CNAME(ctx context.Context, client *route53.Client, zoneID, name string) (string, bool, error) {
	out, err := client.ListResourceRecordSets(ctx, &route53.ListResourceRecordSetsInput{
		HostedZoneId:    aws.String(zoneID),
		StartRecordName: aws.String(name),
		StartRecordType: r53types.RRTypeCname,
		MaxItems:        aws.Int32(10),
	})
	if err != nil {
		return "", false, fmt.Errorf("查询 Route53 记录 %s 失败：%w", name, err)
	}
	var matches []r53types.ResourceRecordSet
	for _, rr := range out.ResourceRecordSets {
		if rr.Type == r53types.RRTypeCname && strings.EqualFold(dns01.ToFqdn(aws.ToString(rr.Name)), dns01.ToFqdn(name)) {
			matches = append(matches, rr)
		}
	}
	switch {
	case len(matches) == 0:
		return "", false, nil
	case len(matches) > 1 || aws.ToString(matches[0].SetIdentifier) != "":
		return "", true, fmt.Errorf("Route53 里 %s 有带路由策略的 CNAME 记录，没有覆盖，请人工确认这条记录的用途", name)
	case len(matches[0].ResourceRecords) == 0:
		// 别名记录等没有普通值的情况，当成不同值处理，不覆盖。
		return "(非普通 CNAME 记录)", true, nil
	default:
		return aws.ToString(matches[0].ResourceRecords[0].Value), true, nil
	}
}

// findRoute53ZoneID 找同名的公有区域；有多个同名公有区域时（比如迁移中）不猜，直接报错。
func findRoute53ZoneID(ctx context.Context, client *route53.Client, zone string) (string, error) {
	out, err := client.ListHostedZonesByName(ctx, &route53.ListHostedZonesByNameInput{DNSName: aws.String(zone)})
	if err != nil {
		return "", fmt.Errorf("查询 Route53 区域 %s 失败：%w", zone, err)
	}
	var ids []string
	for _, hz := range out.HostedZones {
		if !strings.EqualFold(aws.ToString(hz.Name), dns01.ToFqdn(zone)) {
			continue
		}
		if hz.Config != nil && hz.Config.PrivateZone {
			continue
		}
		ids = append(ids, strings.TrimPrefix(aws.ToString(hz.Id), "/hostedzone/"))
	}
	switch len(ids) {
	case 0:
		return "", fmt.Errorf("Route53 里找不到公有区域 %s", zone)
	case 1:
		return ids[0], nil
	default:
		return "", fmt.Errorf("Route53 里有多个同名公有区域 %s（%s），无法确定写哪个", zone, strings.Join(ids, "、"))
	}
}

func ensureAliDNSCNAMEs(ctx context.Context, creds map[string]string, nameServers []string, proxy string, records []acmValidationRecord, logger *public.Logger) error {
	ak, sk := creds["access_key_id"], creds["access_key_secret"]
	if ak == "" || sk == "" {
		return errors.New("aliyun 授权缺少 access_key_id 或 access_key_secret")
	}
	cfg := new(openapi.Config).SetRegionId(aliDNSDefaultRegin).SetAccessKeyId(ak).SetAccessKeySecret(sk)
	if proxy != "" {
		cfg = cfg.SetHttpProxy(proxy).SetHttpsProxy(proxy)
	}
	client, err := alidns.NewClient(cfg)
	if err != nil {
		return fmt.Errorf("创建阿里云解析客户端失败：%w", err)
	}
	for _, r := range records {
		zone, err := findZone(r.Name, nameServers)
		if err != nil {
			return fmt.Errorf("找不到 %s 所在的 DNS 区域：%w", r.Name, err)
		}
		rr, err := dns01.ExtractSubDomain(r.Name, zone)
		if err != nil {
			return err
		}
		zoneName := dns01.UnFqdn(zone)
		existing, err := getAliDNSCNAME(ctx, client, zoneName, rr, r)
		if err != nil {
			return err
		}
		if existing != nil {
			if err := acceptAliDNSCNAME(ctx, client, zoneName, r, existing, logger); err != nil {
				return err
			}
			continue
		}
		add := new(alidns.AddDomainRecordRequest).SetDomainName(zoneName).SetRR(rr).SetType("CNAME").
			SetValue(dns01.UnFqdn(r.Value)).SetTTL(600).SetLine("default")
		if _, err := alidns.AddDomainRecordWithContext(ctx, client, add, &dara.RuntimeOptions{}); err != nil {
			// 并发：别的节点刚加了同一条记录。再查一次，值相同就算成功；查到冲突要把冲突信息报出来。
			again, getErr := getAliDNSCNAME(ctx, client, zoneName, rr, r)
			if getErr != nil {
				return fmt.Errorf("添加阿里云解析记录 %s 失败（%v）：%w", r.Name, err, getErr)
			}
			if again != nil {
				logger.Debug(fmt.Sprintf("阿里云解析 %s 添加时发现已有同名记录（并发添加）：%s", zoneName, r))
				if err := acceptAliDNSCNAME(ctx, client, zoneName, r, again, logger); err != nil {
					return err
				}
				continue
			}
			return fmt.Errorf("添加阿里云解析记录 %s 失败：%w", r.Name, err)
		}
		logger.Debug(fmt.Sprintf("已在阿里云解析 %s 新建 %s", zoneName, r))
		// 新建只看默认线路；再查一次，确认这期间其他线路上没有出现冲突记录。
		if _, err := getAliDNSCNAME(ctx, client, zoneName, rr, r); err != nil {
			return fmt.Errorf("新建后复查阿里云解析记录 %s：%w", r.Name, err)
		}
	}
	return nil
}

// getAliDNSCNAME 按完整子域名精确查所有线路、所有类型的记录（DescribeDomainRecords 的 RRKeyWord 是模糊匹配），
// 交给 pickAliDNSRecord 判断。
func getAliDNSCNAME(ctx context.Context, client *alidns.Client, zoneName, rr string, r acmValidationRecord) (*alidns.DescribeSubDomainRecordsResponseBodyDomainRecordsRecord, error) {
	records, err := collectAliDNSPages(func(page int64) (*alidns.DescribeSubDomainRecordsResponseBody, error) {
		req := new(alidns.DescribeSubDomainRecordsRequest).SetDomainName(zoneName).
			SetSubDomain(dns01.UnFqdn(r.Name)).SetPageSize(100).SetPageNumber(page)
		resp, err := alidns.DescribeSubDomainRecordsWithContext(ctx, client, req, &dara.RuntimeOptions{})
		if err != nil {
			return nil, err
		}
		return resp.Body, nil
	})
	if err != nil {
		return nil, fmt.Errorf("查询阿里云解析记录 %s 失败：%w", r.Name, err)
	}
	return pickAliDNSRecord(records, rr, r)
}

// collectAliDNSPages 读完所有分页。所有线路的记录都要看完再判断，后面页里的冲突记录不能漏：
// 缺 TotalCount、没读够条数就遇到空页、翻到上限还没读完，都报错，不拿不完整的结果做判断。
func collectAliDNSPages(fetch func(page int64) (*alidns.DescribeSubDomainRecordsResponseBody, error)) ([]*alidns.DescribeSubDomainRecordsResponseBodyDomainRecordsRecord, error) {
	const maxPages = 50
	var records []*alidns.DescribeSubDomainRecordsResponseBodyDomainRecordsRecord
	seen := map[string]bool{}
	total := int64(-1)
	for page := int64(1); ; page++ {
		body, err := fetch(page)
		if err != nil {
			return nil, err
		}
		if body == nil || body.TotalCount == nil {
			return nil, errors.New("返回结果缺少 TotalCount，无法确认是否读完")
		}
		// 以第一页的总数为准；翻页期间记录有增删时分页会错位，可能漏记录，直接报错，下次执行再查。
		if total < 0 {
			total = *body.TotalCount
		} else if *body.TotalCount != total {
			return nil, fmt.Errorf("翻页期间记录数从 %d 变成 %d，结果可能不完整，不做判断", total, *body.TotalCount)
		}
		var got []*alidns.DescribeSubDomainRecordsResponseBodyDomainRecordsRecord
		if body.DomainRecords != nil {
			got = body.DomainRecords.Record
		}
		// 记录在翻页期间移动时，后一页可能重复前一页的记录而漏掉别的，重复就报错。
		for _, rec := range got {
			if id := dara.StringValue(rec.RecordId); id != "" {
				if seen[id] {
					return nil, fmt.Errorf("第 %d 页出现重复记录 %s，结果可能不完整，不做判断", page, id)
				}
				seen[id] = true
			}
		}
		records = append(records, got...)
		if int64(len(records)) >= total {
			return records, nil
		}
		if len(got) == 0 {
			return nil, fmt.Errorf("第 %d 页没有返回记录，只读到 %d/%d 条，不做判断", page, len(records), total)
		}
		if page >= maxPages {
			return nil, fmt.Errorf("记录太多（%d 条），翻了 %d 页还没读完，不做判断", total, maxPages)
		}
	}
}

// pickAliDNSRecord 在同名 CNAME 里找默认线路上可以复用的那条：
//   - 任何线路上有不同值的 CNAME 或其他类型的记录都报冲突、不覆盖：这个名字被别的用途占用了，而且 ACM 从海外查询时
//     可能解析到「境外」等线路上的那条；
//   - 默认线路上有多条（负载均衡）也报冲突；
//   - 返回默认线路上同值的记录，没有就返回 nil（调用方新建默认线路记录）。
func pickAliDNSRecord(records []*alidns.DescribeSubDomainRecordsResponseBodyDomainRecordsRecord, rr string, r acmValidationRecord) (*alidns.DescribeSubDomainRecordsResponseBodyDomainRecordsRecord, error) {
	var defaults []*alidns.DescribeSubDomainRecordsResponseBodyDomainRecordsRecord
	for _, rec := range records {
		if !strings.EqualFold(dara.StringValue(rec.RR), rr) {
			continue
		}
		line := dara.StringValue(rec.Line)
		if line == "" {
			line = "default"
		}
		// 同名的其他类型记录（比如境外线路上的 A 记录）也会让 ACM 解析不到验证 CNAME，算冲突。
		if typ := dara.StringValue(rec.Type); !strings.EqualFold(typ, "CNAME") {
			return nil, fmt.Errorf("阿里云解析线路 %s 上已有同名 %s 记录 %s → %s，和 ACM 验证 CNAME 冲突，没有覆盖，请人工确认这条记录的用途",
				line, typ, r.Name, dara.StringValue(rec.Value))
		}
		if _, err := checkExistingCNAME(r, dara.StringValue(rec.Value)); err != nil {
			return nil, fmt.Errorf("阿里云解析线路 %s 上%w", line, err)
		}
		if line == "default" {
			defaults = append(defaults, rec)
		}
	}
	if len(defaults) > 1 {
		return nil, fmt.Errorf("阿里云解析里 %s 默认线路有 %d 条 CNAME 记录，没有覆盖，请人工确认这些记录的用途", r.Name, len(defaults))
	}
	if len(defaults) == 1 {
		return defaults[0], nil
	}
	return nil, nil
}

// acceptAliDNSCNAME 接受已有的同名记录：值不同报错；值相同但被停用时重新启用（不改记录内容）。
func acceptAliDNSCNAME(ctx context.Context, client *alidns.Client, zoneName string, r acmValidationRecord, rec *alidns.DescribeSubDomainRecordsResponseBodyDomainRecordsRecord, logger *public.Logger) error {
	if _, err := checkExistingCNAME(r, dara.StringValue(rec.Value)); err != nil {
		return err
	}
	if strings.EqualFold(dara.StringValue(rec.Status), "ENABLE") {
		logger.Debug(fmt.Sprintf("阿里云解析 %s 已有这条记录，跳过：%s", zoneName, r))
		return nil
	}
	st := new(alidns.SetDomainRecordStatusRequest).SetRecordId(dara.StringValue(rec.RecordId)).SetStatus("Enable")
	if _, err := alidns.SetDomainRecordStatusWithContext(ctx, client, st, &dara.RuntimeOptions{}); err != nil {
		return fmt.Errorf("启用阿里云解析记录 %s 失败：%w", r.Name, err)
	}
	logger.Debug(fmt.Sprintf("已在阿里云解析 %s 启用 %s", zoneName, r))
	return nil
}
