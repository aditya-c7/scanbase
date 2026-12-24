package golang

import "testing"

func TestDeferInLoopAndContextLeak(t *testing.T) {
	src := `package p
import (
  "context"
  "os"
)
func f() {
  for i := 0; i < 2; i++ {
    x, _ := os.Open("a")
    defer x.Close()
  }
  ctx, cancel := context.WithCancel(context.Background())
  _ = ctx
  _ = cancel
}`
	fs := findingsFor(t, src)
	if !hasRule(fs, "go.defer-in-loop") {
		t.Fatal("expected defer-in-loop")
	}
	if !hasRule(fs, "go.context-leak") {
		t.Fatalf("expected context leak, got %#v", rules(fs))
	}
}

func TestContextCancelOK(t *testing.T) {
	src := `package p
import "context"
func f() {
  ctx, cancel := context.WithCancel(context.Background())
  defer cancel()
  _ = ctx
}`
	if hasRule(findingsFor(t, src), "go.context-leak") {
		t.Fatal("defer cancel should be fine")
	}
}

func TestSlowlorisCryptoErrors(t *testing.T) {
	src := `package p
import (
  "crypto/md5"
  "crypto/tls"
  "encoding/json"
  "io"
  "net/http"
  "os"
)
func f() {
  http.ListenAndServe(":80", nil)
  _ = tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}
  _ = md5.New()
  os.WriteFile("x", nil, 0644)
  json.Unmarshal([]byte("{}"), nil)
  io.Copy(io.Discard, nil)
}`
	fs := findingsFor(t, src)
	for _, rule := range []string{"go.slowloris", "go.tls-skip-verify", "go.tls-min-version", "go.weak-crypto", "go.unchecked-writefile", "go.unchecked-unmarshal", "go.unchecked-copy"} {
		if !hasRule(fs, rule) {
			t.Errorf("missing %s in %#v", rule, rules(fs))
		}
	}
}

func TestDeepDetectors(t *testing.T) {
	src := `package p
import (
  "math/rand"
  "net/http"
  "os"
  "sync"
  "time"
)
func makeToken() int { return rand.Intn(10) }
func copyMu(m sync.Mutex) { m.Lock() }
func loop() {
  for {
    select {
    case <-time.After(time.Second):
    }
  }
}
func f() {
  http.Get("https://example.com")
  _ = http.Client{}
  http.SetCookie(nil, &http.Cookie{Name: "a", Value: "b"})
  os.Chmod("x", 0777)
  ParseUnverified("t")
  SignedString([]byte("secret"))
}
func ParseUnverified(string) {}
func SignedString([]byte) {}
`
	fs := findingsFor(t, src)
	for _, rule := range []string{"go.weak-rand", "go.mutex-copy", "go.time-after-loop", "go.http-no-timeout", "go.insecure-cookie", "go.world-writable", "go.jwt-unverified", "go.jwt-hardcoded-secret"} {
		if !hasRule(fs, rule) {
			t.Errorf("missing %s in %#v", rule, rules(fs))
		}
	}
}

func TestJWTAlgNone(t *testing.T) {
	src := "package p\nvar hdr = `" + "{" + `"alg":"none"` + "}" + "`\n"
	if !hasRule(findingsFor(t, src), "go.jwt-alg-none") {
		t.Fatal("expected jwt alg none")
	}
}

func TestHandlerGoroutineLeak(t *testing.T) {
	src := `package p
import (
  "net/http"
  "time"
)
func h(w http.ResponseWriter, r *http.Request) {
  go func() {
    for {
      time.Sleep(time.Second)
    }
  }()
}`
	if !hasRule(findingsFor(t, src), "go.goroutine-leak") {
		t.Fatal("expected goroutine leak")
	}
}

func TestIgnoreComment(t *testing.T) {
	src := `package p
import "net/http"
func f() {
  http.ListenAndServe(":80", nil) // faultline:ignore
}`
	fs := findingsFor(t, src)
	found := false
	for _, f := range fs {
		if f.RuleID == "go.slowloris" {
			found = true
			if f.Tier != "suppressed" {
				t.Fatalf("ignore comment should mark suppressed, got %#v", f)
			}
		}
	}
	if !found {
		t.Fatal("suppressed finding must be retained with evidence")
	}
}
