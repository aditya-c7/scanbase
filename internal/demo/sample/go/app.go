//go:build ignore

package sample

import (
	"context"
	"crypto/md5"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"math/rand"
	"net/http"
	"os"
	"os/exec"
	"sync"
	"time"
)

func extractInput(r *http.Request) string {
	return r.FormValue("q")
}

func execUserQuery(db *sql.DB, q string) {
	db.Query("SELECT * FROM users WHERE name = '" + q + "'")
}

func handler(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	q := "SELECT * FROM users WHERE id = " + id
	db, _ := sql.Open("sqlite", "file:app.db")
	db.Query(q)

	name := r.FormValue("name")
	db.Exec(fmt.Sprintf("DELETE FROM users WHERE name = '%s'", name))

	helper := extractInput(r)
	db.Query("SELECT * FROM t WHERE x = '" + helper + "'")
	execUserQuery(db, r.Header.Get("X-Query"))

	cmd := r.URL.Query().Get("cmd")
	exec.Command("sh", "-c", cmd).Run()

	path := r.URL.Query().Get("file")
	os.ReadFile(path)

	url := r.FormValue("url")
	http.Get(url)

	html := r.FormValue("html")
	w.Write([]byte(html))
	_ = template.HTML(r.URL.Query().Get("bio"))

	next := r.URL.Query().Get("next")
	http.Redirect(w, r, next, http.StatusFound)

	db.Raw(fmt.Sprintf("SELECT * FROM users WHERE id = %s", id))
	db.Where("name = " + name)

	go func() {
		for {
			time.Sleep(time.Second)
		}
	}()
}

func leaks() {
	for i := 0; i < 3; i++ {
		f, _ := os.Open("x")
		defer f.Close()
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	_ = ctx
	_ = cancel
	ctx2, _ := context.WithCancel(context.Background())
	_ = ctx2

	for {
		select {
		case <-time.After(time.Second):
		}
	}
}

func copyLock(mu sync.Mutex) {
	mu.Lock()
}

func makeToken() int {
	return rand.Intn(1_000_000)
}

func writeStuff() {
	os.WriteFile("/tmp/x", []byte("x"), 0o644)
	json.Unmarshal([]byte("{}"), &map[string]any{})
	io.Copy(io.Discard, os.Stdin)
	os.Chmod("/tmp/x", 0777)
}

func server() {
	http.ListenAndServe(":8080", nil)
	_ = &http.Server{Addr: ":8081"}
	_ = &http.Client{}
	_ = tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}
	_ = md5.New()
	http.SetCookie(nil, &http.Cookie{Name: "sid", Value: "abc"})
}

func jwtBad(token string) {
	ParseUnverified(token)
	SignedString([]byte("hardcoded-secret"))
	_ = `{"alg":"none","typ":"JWT"}`
}

func ParseUnverified(string) {}
func SignedString([]byte)    {}

type DB struct{}

func (DB) Raw(string)   {}
func (DB) Where(string) {}
func (DB) Query(string) {}
func (DB) Exec(string)  {}
