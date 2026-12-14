package main

import (
	"crypto/sha256"
	"database/sql"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
)

var db *sql.DB

func run(w http.ResponseWriter, r *http.Request) {
	exec.Command("git", "status").Run()
}

func find(w http.ResponseWriter, r *http.Request) {
	db.Query("SELECT * FROM users WHERE name = $1", r.FormValue("name"))
}

func download(w http.ResponseWriter, r *http.Request) {
	os.ReadFile(filepath.Join("/srv/files", filepath.Base(r.URL.Query().Get("file"))))
}

func back(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/home", http.StatusFound)
}

func digest(data []byte) [32]byte { return sha256.Sum256(data) }
