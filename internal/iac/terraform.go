package iac

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/aditya-c7/scanbase/internal/cfgparse"
	"github.com/aditya-c7/scanbase/internal/finding"
)

var (
	sensitivePorts = []int{22, 3389, 5432, 3306, 6379, 27017, 9200, 5984, 11211, 2379, 6443, 2375, 2376, 1433, 5601}
	reAnywhere     = regexp.MustCompile(`"(0\.0\.0\.0/0|::/0)"`)
	rePublicACL    = regexp.MustCompile(`^"(public-read|public-read-write|authenticated-read)"$`)
	reTFSecretKey  = regexp.MustCompile(`(?i)^(password|master_password|admin_password|secret_key|access_key|client_secret|token|api_key|private_key)$`)
	reVarRef       = regexp.MustCompile(`^var\.([A-Za-z_][\w-]*)$`)
)

type tf struct {
	f    cfgparse.File
	vars map[string]string
	out  *[]finding.Finding
}

func (t tf) add(line int, sym, rule string, sev finding.Severity, conf finding.Confidence, cat finding.Category, cwe, title, desc, fix string) {
	fd := t.f.Issue(line, rule, sev, conf, cat, cwe, title, desc, fix)
	fd.EnclosingSymbol = sym
	*t.out = append(*t.out, fd)
}

// resolve returns an attribute's expression, following a same-module variable default.
// viaDefault lowers confidence; unknown expressions stay as written.
func (t tf) resolve(a cfgparse.Attr) (val string, viaDefault bool) {
	if m := reVarRef.FindStringSubmatch(a.Value); m != nil {
		if d, ok := t.vars[m[1]]; ok {
			return d, true
		}
	}
	return a.Value, false
}

func (t tf) is(b *cfgparse.Block, name, want string) (cfgparse.Attr, finding.Confidence, bool) {
	a, ok := b.Attr(name)
	if !ok {
		return a, "", false
	}
	v, def := t.resolve(a)
	conf := finding.ConfidenceHigh
	if def {
		conf = finding.ConfidenceMedium
	}
	return a, conf, v == want
}

// ingress checks one rule body whose sources are in srcAttr and ports in from/to.
func (t tf) ingress(b *cfgparse.Block, sym string) {
	var src cfgparse.Attr
	conf := finding.ConfidenceHigh
	found := false
	for _, k := range []string{"cidr_blocks", "ipv6_cidr_blocks", "cidr_ipv4", "cidr_ipv6"} {
		if a, ok := b.Attr(k); ok {
			v, def := t.resolve(a)
			if reAnywhere.MatchString(v) {
				src, found = a, true
				if def {
					conf = finding.ConfidenceMedium
				}
				break
			}
		}
	}
	if !found {
		return
	}
	num := func(k string) (int, bool) {
		a, ok := b.Attr(k)
		if !ok {
			return 0, false
		}
		v, _ := t.resolve(a)
		n, err := strconv.Atoi(strings.Trim(v, `"`))
		return n, err == nil
	}
	from, ok1 := num("from_port")
	to, ok2 := num("to_port")
	proto := ""
	for _, k := range []string{"protocol", "ip_protocol"} {
		if a, ok := b.Attr(k); ok {
			proto = strings.Trim(a.Value, `"`)
		}
	}
	all := proto == "-1" || proto == "all"
	if !all && (!ok1 || !ok2) {
		return
	}
	var hit []string
	critical := all
	for _, p := range sensitivePorts {
		if all || (p >= from && p <= to) {
			hit = append(hit, strconv.Itoa(p))
			if p != 22 && p != 3389 {
				critical = true
			}
		}
	}
	if len(hit) == 0 {
		return
	}
	sev := finding.SeverityHigh
	if critical {
		sev = finding.SeverityCritical
	}
	what := "ports " + strings.Join(hit, ", ")
	if all || len(hit) > 4 {
		what = "administrative and database ports"
	}
	t.add(src.Line, sym, "tf.open-sensitive-ingress", sev, conf, finding.CatIaC, "CWE-284", "Security group opens "+what+" to the internet", "Ingress from 0.0.0.0/0 or ::/0 reaches a sensitive port.", "Restrict sources to known CIDRs, a bastion or a VPN.")
}

func (t tf) secrets(b *cfgparse.Block, sym string) {
	for _, a := range b.Attrs {
		v := a.Value
		if !reTFSecretKey.MatchString(a.Name) || len(v) < 2 || v[0] != '"' || v[len(v)-1] != '"' || placeholder(v) {
			continue
		}
		sev := finding.SeverityHigh
		if a.Name == "secret_key" || a.Name == "access_key" {
			sev = finding.SeverityCritical
		}
		t.add(a.Line, sym, "tf.hardcoded-secret", sev, finding.ConfidenceHigh, finding.CatSecret, "CWE-798", "Hardcoded credential in "+a.Name, "A literal credential is committed in Terraform.", "Use a secret manager or a sensitive variable without a default.")
	}
	for _, c := range b.Blocks {
		t.secrets(c, sym)
	}
}

func (t tf) resource(b *cfgparse.Block) {
	typ := b.Label(0)
	sym := typ + "." + b.Label(1)
	const high, med = finding.ConfidenceHigh, finding.ConfidenceMedium
	cat := finding.CatIaC
	switch typ {
	case "aws_s3_bucket", "aws_s3_bucket_acl":
		if a, ok := b.Attr("acl"); ok {
			v, def := t.resolve(a)
			if rePublicACL.MatchString(v) {
				conf := high
				if def {
					conf = med
				}
				t.add(a.Line, sym, "tf.s3-public-acl", finding.SeverityHigh, conf, cat, "CWE-732", "S3 bucket ACL is public", "acl = "+v+" lets anyone access the bucket.", "Use a private ACL and a public access block.")
			}
		}
	case "aws_s3_bucket_public_access_block":
		for _, k := range []string{"block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"} {
			if a, conf, ok := t.is(b, k, "false"); ok {
				t.add(a.Line, sym, "tf.s3-public-access-block-off", finding.SeverityMedium, conf, cat, "CWE-732", "S3 public access block disabled", k+" = false", "Set all four flags to true.")
				break
			}
		}
	case "aws_s3_bucket_policy":
		if a, ok := b.Attr("policy"); ok {
			p := strings.Join(strings.Fields(a.Value), "")
			if (strings.Contains(p, `Principal="*"`) || strings.Contains(p, `"Principal":"*"`) || strings.Contains(p, `Principal={AWS="*"}`)) && !strings.Contains(p, "Condition") && !strings.Contains(p, "Deny") {
				t.add(a.Line, sym, "tf.s3-policy-public", finding.SeverityHigh, med, cat, "CWE-732", "Bucket policy allows any principal", "Principal \"*\" without a condition.", "Restrict principals.")
			}
		}
	case "google_storage_bucket_iam_member", "google_storage_bucket_iam_binding":
		for _, k := range []string{"member", "members"} {
			if a, ok := b.Attr(k); ok && (strings.Contains(a.Value, "allUsers") || strings.Contains(a.Value, "allAuthenticatedUsers")) {
				t.add(a.Line, sym, "tf.gcs-public", finding.SeverityHigh, high, cat, "CWE-732", "Storage bucket is public", "Access is granted to allUsers.", "Remove public members.")
			}
		}
	case "aws_security_group", "aws_default_security_group":
		for _, c := range b.Blocks {
			if c.Type == "ingress" {
				t.ingress(c, sym)
			}
			if c.Type == "dynamic" {
				continue
			}
		}
	case "aws_security_group_rule":
		if _, _, ok := t.is(b, "type", `"ingress"`); ok {
			t.ingress(b, sym)
		}
	case "aws_vpc_security_group_ingress_rule":
		t.ingress(b, sym)
	case "aws_db_instance", "aws_rds_cluster", "aws_rds_cluster_instance":
		if a, conf, ok := t.is(b, "publicly_accessible", "true"); ok {
			t.add(a.Line, sym, "tf.db-public", finding.SeverityHigh, conf, cat, "CWE-284", "Database is publicly accessible", "publicly_accessible = true", "Keep databases private.")
		}
	case "aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy":
		if a, ok := b.Attr("policy"); ok {
			p := strings.Join(strings.Fields(a.Value), "")
			p = strings.NewReplacer(`"`, "", ":", "=", "[", "", "]", "").Replace(p)
			if strings.Contains(p, "Action=*,") && strings.Contains(p, "Resource=*") || strings.Contains(p, "Action=*Resource=*") {
				t.add(a.Line, sym, "tf.iam-wildcard", finding.SeverityHigh, med, cat, "CWE-269", "IAM policy allows every action on every resource", "Action * with Resource *.", "Apply least privilege.")
			}
		}
	}
	for _, k := range []string{"storage_encrypted", "encrypted"} {
		if a, conf, ok := t.is(b, k, "false"); ok && strings.HasPrefix(typ, "aws_") {
			t.add(a.Line, sym, "tf.unencrypted-storage", finding.SeverityMedium, conf, cat, "CWE-311", "Storage encryption disabled", k+" = false", "Enable encryption.")
		}
	}
	for _, c := range b.Blocks {
		if c.Type == "metadata_options" {
			if a, conf, ok := t.is(c, "http_tokens", `"optional"`); ok {
				t.add(a.Line, sym, "tf.imdsv1", finding.SeverityMedium, conf, cat, "CWE-918", "IMDSv1 is allowed", "http_tokens = optional lets SSRF read instance credentials.", "Set http_tokens = \"required\".")
			}
		}
	}
}

// terraform audits the .tf files of one module directory. Remote modules are not resolved.
func terraform(files []cfgparse.File) []finding.Finding {
	var out []finding.Finding
	vars := map[string]string{}
	roots := make([]*cfgparse.Block, len(files))
	for i, f := range files {
		roots[i] = cfgparse.HCL(f.Content)
		for _, b := range roots[i].Blocks {
			if b.Type == "variable" {
				if a, ok := b.Attr("default"); ok {
					vars[b.Label(0)] = a.Value
				}
			}
		}
	}
	for i, f := range files {
		t := tf{f, vars, &out}
		for _, b := range roots[i].Blocks {
			switch b.Type {
			case "resource":
				t.resource(b)
				t.secrets(b, b.Label(0)+"."+b.Label(1))
			case "provider", "module", "locals":
				t.secrets(b, b.Type+"."+b.Label(0))
			}
		}
	}
	return out
}
