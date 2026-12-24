package osv

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aditya-c7/scanbase/internal/finding"
)

const (
	defaultEPSSURL = "https://api.first.org/data/v1/epss"
	defaultKEVURL  = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	epssBatch      = 100
	intelTTL       = 24 * time.Hour
)

// DefaultCacheDir is the per-user cache directory, or empty when unavailable.
func DefaultCacheDir() string {
	d, err := os.UserCacheDir()
	if err != nil {
		return ""
	}
	return filepath.Join(d, "scanbase")
}

func hashName(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:16])
}

func readJSON(path string, v any) bool {
	if path == "" {
		return false
	}
	b, err := os.ReadFile(path)
	return err == nil && json.Unmarshal(b, v) == nil
}

func writeJSON(path string, v any) {
	if path == "" {
		return
	}
	b, err := json.Marshal(v)
	if err != nil || os.MkdirAll(filepath.Dir(path), 0o700) != nil {
		return
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return
	}
	_, werr := tmp.Write(b)
	cerr := tmp.Close()
	if werr != nil || cerr != nil || os.Rename(tmp.Name(), path) != nil {
		os.Remove(tmp.Name())
	}
}

// Intel enriches dependency findings with EPSS scores and the CISA KEV catalog.
type Intel struct {
	HTTP     *http.Client
	EPSSURL  string
	KEVURL   string
	CacheDir string
	Offline  bool
}

// NewIntel returns a client with short timeouts and the default cache.
func NewIntel() *Intel {
	return &Intel{HTTP: &http.Client{Timeout: 5 * time.Second}, EPSSURL: defaultEPSSURL, KEVURL: defaultKEVURL, CacheDir: DefaultCacheDir()}
}

type epssEntry struct {
	Score      float64 `json:"score"`
	Percentile float64 `json:"percentile"`
	Date       string  `json:"date"`
	Fetched    int64   `json:"fetched"`
	Missing    bool    `json:"missing,omitempty"`
}

type kevEntry struct {
	CVE        string `json:"cveID"`
	DateAdded  string `json:"dateAdded"`
	Ransomware string `json:"knownRansomwareCampaignUse"`
}

type kevCatalog struct {
	Version         string     `json:"catalogVersion"`
	Vulnerabilities []kevEntry `json:"vulnerabilities"`
	Fetched         int64      `json:"fetched"`
}

func (in *Intel) get(ctx context.Context, url string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := in.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(v)
}

func (in *Intel) file(name string) string {
	if in.CacheDir == "" {
		return ""
	}
	return filepath.Join(in.CacheDir, name)
}

// Enrich annotates findings that carry CVE aliases. It never fails the scan;
// problems come back as warnings and the affected values stay unknown.
func (in *Intel) Enrich(ctx context.Context, fs []finding.Finding) []string {
	set := map[string]bool{}
	for _, f := range fs {
		for _, c := range f.CVEs {
			set[c] = true
		}
	}
	if len(set) == 0 {
		return nil
	}
	if in.HTTP == nil {
		in.HTTP = &http.Client{Timeout: 5 * time.Second}
	}
	var warnings []string
	epss, err := in.loadEPSS(ctx, sortedKeys(set))
	if err != nil {
		warnings = append(warnings, "EPSS unavailable, using cache where present: "+err.Error())
	}
	kev, ok, err := in.loadKEV(ctx)
	if err != nil {
		warnings = append(warnings, "CISA KEV refresh failed: "+err.Error())
	}
	for i := range fs {
		f := &fs[i]
		if len(f.CVEs) == 0 {
			continue
		}
		var best *epssEntry
		for _, c := range f.CVEs {
			if e, have := epss[c]; have && !e.Missing && (best == nil || e.Score > best.Score) {
				best = &e
			}
		}
		if best != nil {
			score := best.Score
			f.EPSS = &score
			f.Evidence = append(f.Evidence, fmt.Sprintf("EPSS %.3f (percentile %.1f, %s)", best.Score, best.Percentile*100, best.Date))
		} else {
			f.Evidence = append(f.Evidence, "EPSS unknown")
		}
		if !ok {
			f.Evidence = append(f.Evidence, "CISA KEV status unknown")
			continue
		}
		for _, c := range f.CVEs {
			e, hit := kev[c]
			if !hit {
				continue
			}
			f.KEV = true
			note := "CISA KEV: known exploited, added " + e.DateAdded
			if strings.EqualFold(e.Ransomware, "Known") {
				f.Ransomware = true
				note += ", used in ransomware"
			}
			f.Evidence = append(f.Evidence, note)
			break
		}
	}
	return warnings
}

func (in *Intel) loadEPSS(ctx context.Context, cves []string) (map[string]epssEntry, error) {
	cache := map[string]epssEntry{}
	readJSON(in.file("epss.json"), &cache)
	var need []string
	now := time.Now()
	for _, c := range cves {
		if e, ok := cache[c]; !ok || now.Sub(time.Unix(e.Fetched, 0)) > intelTTL {
			need = append(need, c)
		}
	}
	if len(need) == 0 || in.Offline {
		if in.Offline && len(need) > 0 {
			return cache, fmt.Errorf("offline mode")
		}
		return cache, nil
	}
	sort.Strings(need)
	var firstErr error
	for i := 0; i < len(need); i += epssBatch {
		chunk := need[i:min(i+epssBatch, len(need))]
		var resp struct {
			Data []struct {
				CVE        string `json:"cve"`
				EPSS       string `json:"epss"`
				Percentile string `json:"percentile"`
				Date       string `json:"date"`
			} `json:"data"`
		}
		if err := in.get(ctx, in.EPSSURL+"?limit="+strconv.Itoa(epssBatch)+"&cve="+strings.Join(chunk, ","), &resp); err != nil {
			firstErr = err
			break
		}
		for _, c := range chunk {
			cache[c] = epssEntry{Missing: true, Fetched: now.Unix()}
		}
		for _, d := range resp.Data {
			s, err := strconv.ParseFloat(d.EPSS, 64)
			if err != nil {
				continue
			}
			p, _ := strconv.ParseFloat(d.Percentile, 64)
			cache[d.CVE] = epssEntry{Score: s, Percentile: p, Date: d.Date, Fetched: now.Unix()}
		}
	}
	writeJSON(in.file("epss.json"), cache)
	return cache, firstErr
}

func (in *Intel) loadKEV(ctx context.Context) (map[string]kevEntry, bool, error) {
	var cat kevCatalog
	have := readJSON(in.file("kev.json"), &cat)
	var ferr error
	if !have || time.Since(time.Unix(cat.Fetched, 0)) > intelTTL {
		if in.Offline {
			ferr = fmt.Errorf("offline mode")
		} else {
			var fresh kevCatalog
			err := in.get(ctx, in.KEVURL, &fresh)
			if err == nil && len(fresh.Vulnerabilities) == 0 {
				err = fmt.Errorf("empty catalog")
			}
			if err != nil {
				ferr = err
			} else {
				fresh.Fetched = time.Now().Unix()
				cat, have = fresh, true
				writeJSON(in.file("kev.json"), cat)
			}
		}
	}
	m := make(map[string]kevEntry, len(cat.Vulnerabilities))
	for _, v := range cat.Vulnerabilities {
		m[v.CVE] = v
	}
	return m, have, ferr
}
