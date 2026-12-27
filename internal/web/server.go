// Package web sirve una interfaz gráfica local (HTML/CSS/JS, sin
// frameworks) para Hefesto, reutilizando exactamente la misma lógica que
// usan la CLI y la TUI (internal/model, internal/recon, internal/deps,
// internal/report). El servidor escucha únicamente en 127.0.0.1: nunca
// queda expuesto a la red.
package web

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"net/http"
	"strings"
	"sync"

	"hefesto/internal/model"
)

// Server mantiene el estado en memoria del Engagement mientras la interfaz
// web está abierta. path es el archivo donde se persiste cada cambio.
type Server struct {
	path string

	mu  sync.Mutex
	eng *model.Engagement

	token string
	index []byte
}

// New arma el servidor y genera un token aleatorio de sesión: todo
// request a /api/ (salvo los estáticos) debe presentarlo, como defensa
// básica contra que otra pestaña del navegador le pegue a este servidor
// local sin que la persona lo haya abierto a propósito.
func New(path string, eng *model.Engagement) (*Server, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	token := hex.EncodeToString(raw)

	index := strings.Replace(string(indexTemplate), "__HEFESTO_TOKEN__", token, 1)

	return &Server{path: path, eng: eng, token: token, index: []byte(index)}, nil
}

// Handler arma el router HTTP completo.
func (s *Server) Handler() (http.Handler, error) {
	mux := http.NewServeMux()

	assets, err := fs.Sub(assetsFS, "static/assets")
	if err != nil {
		return nil, err
	}
	mux.Handle("GET /assets/", http.StripPrefix("/assets/", http.FileServerFS(assets)))

	mux.HandleFunc("GET /{$}", s.handleIndex)
	mux.HandleFunc("GET /api/engagement", s.requireToken(s.handleGetEngagement))
	mux.HandleFunc("POST /api/reload", s.requireToken(s.handleReload))
	mux.HandleFunc("POST /api/items/{id}/resolve", s.requireToken(s.handleResolveItem))
	mux.HandleFunc("POST /api/scan", s.requireToken(s.handleScan))
	mux.HandleFunc("POST /api/items/apply-suggestions", s.requireToken(s.handleApplySuggestions))
	mux.HandleFunc("POST /api/deps", s.requireToken(s.handleDeps))
	mux.HandleFunc("POST /api/edit", s.requireToken(s.handleEdit))
	mux.HandleFunc("GET /api/report", s.requireToken(s.handleReport))

	return mux, nil
}

// Token devuelve el token de sesión, para que quien arranca el servidor
// pueda imprimir la URL completa (con ?token=...) si hace falta abrirla a mano.
func (s *Server) Token() string { return s.token }

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write(s.index)
}

// requireToken exige el token de sesión por header (usado por las
// llamadas fetch del frontend) o por query param (para la navegación
// simple de "ver informe", donde no se puede mandar un header custom).
func (s *Server) requireToken(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := r.Header.Get("X-Hefesto-Token")
		if tok == "" {
			tok = r.URL.Query().Get("token")
		}
		if tok != s.token {
			writeJSONError(w, http.StatusForbidden, "token de sesión inválido o ausente")
			return
		}
		next(w, r)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
