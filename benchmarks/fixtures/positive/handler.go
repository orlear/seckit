package main

import (
	"crypto/tls"
	"database/sql"
	"net/http"
	"os"
	"os/exec"
)

var db *sql.DB

func run(w http.ResponseWriter, r *http.Request) {
	exec.Command("sh", "-c", r.URL.Query().Get("cmd")).Run()
}

func find(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("name")
	db.Query("SELECT * FROM users WHERE name = '" + name + "'")
}

func fetch(w http.ResponseWriter, r *http.Request) {
	http.Get(r.URL.Query().Get("url"))
}

func download(w http.ResponseWriter, r *http.Request) {
	os.ReadFile("/srv/files/" + r.URL.Query().Get("file"))
}

func back(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, r.URL.Query().Get("next"), http.StatusFound)
}

var client = &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
