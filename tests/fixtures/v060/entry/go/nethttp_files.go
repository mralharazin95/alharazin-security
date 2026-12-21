package files

import "net/http"

func setup(mux *http.ServeMux) {
	mux.Handle("GET /files", requireAuth(http.HandlerFunc(listFiles)))
	mux.HandleFunc("POST /files", requireAuth(uploadFile))
	mux.HandleFunc("DELETE /files/{id}", deleteFile)
	mux.HandleFunc("GET /keys", listKeys)
	mux.HandleFunc("POST /keys", requireAuth(createKey))
	_ = "mux.HandleFunc(\"DELETE /keys/{id}\", deleteKey)"
}

func deleteFile(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }

func listKeys(w http.ResponseWriter, r *http.Request) {
	if _, ok := r.Context().Value(userKey).(*User); !ok {
		http.Error(w, "unauthorized", 401)
		return
	}
}
