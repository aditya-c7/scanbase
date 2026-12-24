package iac

import (
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/aditya-c7/scanbase/internal/cfgparse"
	"github.com/aditya-c7/scanbase/internal/finding"
)

type workload struct {
	svc    Service
	labels map[string]string
}

type k8sService struct {
	selector map[string]string
}

// cluster accumulates workloads and externally reachable Services across manifests.
type cluster struct {
	workloads []workload
	exposed   []k8sService
	findings  []finding.Finding
}

func (c *cluster) finish(res *Result) {
	res.Findings = append(res.Findings, c.findings...)
	for _, w := range c.workloads {
		for _, s := range c.exposed {
			match := len(s.selector) > 0
			for k, v := range s.selector {
				match = match && w.labels[k] == v
			}
			w.svc.Public = w.svc.Public || match
		}
		res.Services = append(res.Services, w.svc)
	}
}

func labelMap(n *yaml.Node) map[string]string {
	out := map[string]string{}
	for _, kv := range cfgparse.Pairs(n) {
		out[kv.Key] = cfgparse.Str(kv.Val)
	}
	return out
}

func (c *cluster) document(f cfgparse.File, doc *yaml.Node) {
	const high, med = finding.ConfidenceHigh, finding.ConfidenceMedium
	kind := cfgparse.Str(cfgparse.Get(doc, "kind"))
	name := kind + "/" + cfgparse.Str(cfgparse.Get(doc, "metadata", "name"))
	var out []finding.Finding
	cat := finding.CatK8s
	add := func(line int, rule string, sev finding.Severity, conf finding.Confidence, c finding.Category, cwe, title, desc, fix string) {
		fd := f.Issue(line, rule, sev, conf, c, cwe, title, desc, fix)
		fd.EnclosingSymbol = name
		out = append(out, fd)
	}
	switch kind {
	case "Role", "ClusterRole":
		for _, r := range cfgparse.Items(cfgparse.Get(doc, "rules")) {
			for _, k := range []string{"apiGroups", "resources", "verbs"} {
				wild := false
				for _, it := range cfgparse.Items(cfgparse.Get(r, k)) {
					wild = wild || cfgparse.Str(it) == "*"
				}
				// apiGroups "*" alone is common and harmless without a wildcard resource or verb.
				if wild && k != "apiGroups" {
					sev := finding.SeverityMedium
					if kind == "ClusterRole" {
						sev = finding.SeverityHigh
					}
					p, _ := cfgparse.Lookup(r, k)
					add(p.Line, "k8s.rbac-wildcard", sev, high, cat, "CWE-269", "Wildcard RBAC "+k+" in "+name, "The role grants far more than needed.", "List resources and verbs explicitly.")
				}
			}
		}
	case "Service":
		typ := cfgparse.Str(cfgparse.Get(doc, "spec", "type"))
		if typ == "LoadBalancer" || typ == "NodePort" {
			c.exposed = append(c.exposed, k8sService{labelMap(cfgparse.Get(doc, "spec", "selector"))})
			for _, p := range cfgparse.Items(cfgparse.Get(doc, "spec", "ports")) {
				ds := datastorePorts[atoi(cfgparse.Str(cfgparse.Get(p, "targetPort")))]
				if ds == "" {
					ds = datastorePorts[atoi(cfgparse.Str(cfgparse.Get(p, "port")))]
				}
				if ds != "" {
					add(p.Line, "k8s.datastore-exposed", finding.SeverityHigh, med, cat, "CWE-668", ds+" exposed through a "+typ+" Service", "The datastore is reachable from outside the cluster.", "Use ClusterIP.")
				}
			}
		}
	}

	var spec, meta *yaml.Node
	switch kind {
	case "Pod":
		spec, meta = cfgparse.Get(doc, "spec"), cfgparse.Get(doc, "metadata")
	case "CronJob":
		t := cfgparse.Get(doc, "spec", "jobTemplate", "spec", "template")
		spec, meta = cfgparse.Get(t, "spec"), cfgparse.Get(t, "metadata")
	default:
		t := cfgparse.Get(doc, "spec", "template")
		spec, meta = cfgparse.Get(t, "spec"), cfgparse.Get(t, "metadata")
	}
	if spec == nil || cfgparse.Get(spec, "containers") == nil {
		c.findings = append(c.findings, out...)
		return
	}
	for _, k := range []string{"hostPID", "hostIPC", "hostNetwork"} {
		if p, ok := cfgparse.Lookup(spec, k); ok && cfgparse.True(p.Val) {
			rule, sev := "k8s.host-pid-ipc", finding.SeverityHigh
			if k == "hostNetwork" {
				rule, sev = "k8s.host-network", finding.SeverityMedium
			}
			add(p.Line, rule, sev, high, cat, "CWE-668", k+" enabled on "+name, "The pod shares a host namespace.", "Remove "+k+".")
		}
	}
	for _, v := range cfgparse.Items(cfgparse.Get(spec, "volumes")) {
		p, ok := cfgparse.Lookup(cfgparse.Get(v, "hostPath"), "path")
		if !ok {
			continue
		}
		hp := strings.TrimRight(cfgparse.Str(p.Val), "/")
		switch {
		case hp == "" || strings.HasSuffix(hp, "docker.sock") || strings.HasSuffix(hp, "containerd.sock"):
			add(p.Line, "k8s.hostpath-sensitive", finding.SeverityCritical, high, cat, "CWE-732", "Host root or container socket mounted in "+name, "The pod can take over the node.", "Use a PVC or projected volume.")
		case hp == "/etc" || hp == "/proc" || hp == "/root" || hp == "/var/lib/kubelet":
			add(p.Line, "k8s.hostpath-sensitive", finding.SeverityHigh, high, cat, "CWE-732", "Sensitive hostPath in "+name, "Host files are exposed to the pod: "+hp, "Use a PVC or projected volume.")
		}
	}
	podSC := cfgparse.Get(spec, "securityContext")
	var latest, bare []string
	latestLine, bareLine := 0, 0
	for _, group := range []string{"initContainers", "containers", "ephemeralContainers"} {
		for _, ct := range cfgparse.Items(cfgparse.Get(spec, group)) {
			cname := cfgparse.Str(cfgparse.Get(ct, "name"))
			sc := cfgparse.Get(ct, "securityContext")
			if p, ok := cfgparse.Lookup(sc, "privileged"); ok && cfgparse.True(p.Val) {
				add(p.Line, "k8s.privileged", finding.SeverityCritical, high, cat, "CWE-250", "Privileged container in "+name, "privileged: true is equivalent to root on the node.", "Set privileged: false.")
			}
			if p, ok := cfgparse.Lookup(sc, "allowPrivilegeEscalation"); ok && cfgparse.True(p.Val) {
				add(p.Line, "k8s.priv-esc", finding.SeverityHigh, high, cat, "CWE-250", "allowPrivilegeEscalation enabled in "+name, "The process can gain more privileges than its parent.", "Set allowPrivilegeEscalation: false.")
			}
			for _, it := range cfgparse.Items(cfgparse.Get(sc, "capabilities", "add")) {
				if cp := strings.TrimPrefix(strings.ToUpper(cfgparse.Str(it)), "CAP_"); dangerousCaps[cp] {
					add(it.Line, "k8s.dangerous-caps", finding.SeverityHigh, high, cat, "CWE-250", "Dangerous capability "+cp+" in "+name, "The capability allows escape or host network control.", "Drop ALL and add only what is needed.")
				}
			}
			// Container settings override pod settings.
			for _, k := range []string{"runAsUser", "runAsNonRoot"} {
				p, ok := cfgparse.Lookup(sc, k)
				if !ok {
					p, ok = cfgparse.Lookup(podSC, k)
				}
				if ok && (k == "runAsUser" && cfgparse.Str(p.Val) == "0" || k == "runAsNonRoot" && cfgparse.False(p.Val)) {
					add(p.Line, "k8s.run-as-root", finding.SeverityMedium, high, cat, "CWE-250", name+" may run as root", k+" allows UID 0.", "Set runAsNonRoot: true with a non-zero UID.")
					break
				}
			}
			if sc == nil && podSC == nil {
				bare = append(bare, cname)
				if bareLine == 0 {
					bareLine = ct.Line
				}
			}
			if p, ok := cfgparse.Lookup(ct, "image"); ok {
				img := cfgparse.Str(p.Val)
				last := img[strings.LastIndex(img, "/")+1:]
				if !strings.Contains(img, "@sha256:") && !strings.Contains(img, "{{") && (!strings.Contains(last, ":") || strings.HasSuffix(last, ":latest")) {
					latest = append(latest, img)
					if latestLine == 0 {
						latestLine = p.Line
					}
				}
			}
			for _, e := range cfgparse.Items(cfgparse.Get(ct, "env")) {
				k := cfgparse.Str(cfgparse.Get(e, "name"))
				if p, ok := cfgparse.Lookup(e, "value"); ok && reSecretName.MatchString(k) && !reNotSecret.MatchString(k) && !placeholder(cfgparse.Str(p.Val)) {
					add(p.Line, "k8s.secret-in-env", finding.SeverityMedium, med, finding.CatSecret, "CWE-798", "Plaintext credential in env: "+k, "The value is committed in the manifest.", "Use a Secret or external secret store.")
				}
			}
		}
	}
	if len(bare) > 0 {
		add(bareLine, "k8s.no-securitycontext", finding.SeverityLow, med, cat, "CWE-1188", "No securityContext on "+name, "Containers: "+strings.Join(bare, ", "), "Apply the restricted Pod Security profile.")
	}
	if len(latest) > 0 {
		add(latestLine, "k8s.latest-tag", finding.SeverityLow, high, cat, "CWE-1104", "Image not pinned in "+name, strings.Join(latest, ", "), "Pin a version or digest.")
	}
	c.findings = append(c.findings, out...)
	c.workloads = append(c.workloads, workload{Service{File: f.Path, Rel: f.Rel, Name: name, Line: doc.Line}, labelMap(cfgparse.Get(meta, "labels"))})
}
