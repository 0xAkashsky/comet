package main

import (
	"log"
	"net/http"

	"acme/media/internal/convert"
)

func thumbnail(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("file")
	size := r.URL.Query().Get("size")
	out, err := convert.Thumbnail(name, size)
	if err != nil {
		http.Error(w, "conversion failed", http.StatusBadRequest)
		return
	}
	http.ServeFile(w, r, out)
}

func health(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok"))
}

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("/thumb", thumbnail)
	mux.HandleFunc("/healthz", health)
	log.Fatal(http.ListenAndServe(":8080", mux))
}
