package web

import (
	"encoding/json"
	"net/http"
	"time"

	"hefesto/internal/deps"
	"hefesto/internal/model"
	"hefesto/internal/recon"
	"hefesto/internal/report"
)

func (s *Server) handleGetEngagement(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	writeJSON(w, http.StatusOK, buildView(s.eng))
}

func (s *Server) handleReload(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()

	fresh, err := model.Load(s.path)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "no se pudo recargar: "+err.Error())
		return
	}
	s.eng = fresh
	writeJSON(w, http.StatusOK, buildView(s.eng))
}

type resolveRequest struct {
	Status         string `json:"status"`
	Evidence       string `json:"evidence"`
	Severity       string `json:"severity"`
	Recommendation string `json:"recommendation"`
	Notes          string `json:"notes"`
}

func (s *Server) handleResolveItem(w http.ResponseWriter, r *http.Request) {
	var req resolveRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "cuerpo inválido: "+err.Error())
		return
	}

	status := model.ItemStatus(req.Status)
	switch status {
	case model.StatusOK, model.StatusFinding, model.StatusNotApplicable:
	default:
		writeJSONError(w, http.StatusBadRequest, "estado inválido: usar ok, finding o not_applicable")
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	id := r.PathValue("id")
	item := s.eng.FindItem(id)
	if item == nil {
		writeJSONError(w, http.StatusNotFound, "ítem no encontrado: "+id)
		return
	}
	if isLocked(s.eng, *item) {
		writeJSONError(w, http.StatusForbidden, "este ítem requiere un tipo de prueba que el alcance no autoriza")
		return
	}

	item.Status = status
	item.Evidence = req.Evidence
	item.Recommendation = req.Recommendation
	item.Notes = req.Notes
	if status == model.StatusFinding {
		sev := model.Severity(req.Severity)
		switch sev {
		case model.SeverityInfo, model.SeverityLow, model.SeverityMedium, model.SeverityHigh, model.SeverityCritical:
			item.Severity = sev
		default:
			item.Severity = model.SeverityMedium
		}
	} else {
		item.Severity = ""
	}
	now := time.Now()
	item.UpdatedAt = &now

	if err := model.Save(s.path, s.eng); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "no se pudo guardar: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, buildView(s.eng))
}

type scanRequest struct {
	Target string `json:"target"`
}

func (s *Server) handleScan(w http.ResponseWriter, r *http.Request) {
	var req scanRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "cuerpo inválido: "+err.Error())
		return
	}
	target := model.NormalizeSystem(req.Target)

	s.mu.Lock()
	inScope := s.eng.HasSystem(target)
	s.mu.Unlock()
	if !inScope {
		writeJSONError(w, http.StatusForbidden, "\""+target+"\" no está en el alcance registrado")
		return
	}

	rep := recon.Run(target)
	writeJSON(w, http.StatusOK, map[string]any{
		"text":        recon.Format(rep),
		"suggestions": buildSuggestions(rep),
	})
}

type applySuggestionsRequest struct {
	Suggestions []itemSuggestion `json:"suggestions"`
}

// handleApplySuggestions escribe en el checklist las sugerencias que la
// persona ya revisó y confirmó en el frontend (ver buildSuggestions): el
// escaneo nunca decide un hallazgo por sí solo, solo propone evidencia a
// partir de lo que observó.
func (s *Server) handleApplySuggestions(w http.ResponseWriter, r *http.Request) {
	var req applySuggestionsRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "cuerpo inválido: "+err.Error())
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	applied := 0
	for _, sug := range req.Suggestions {
		item := s.eng.FindItem(sug.ItemID)
		if item == nil || isLocked(s.eng, *item) {
			continue
		}
		item.Status = sug.Status
		item.Evidence = sug.Evidence
		item.Recommendation = sug.Recommendation
		if sug.Status == model.StatusFinding {
			sev := sug.Severity
			if sev == "" {
				sev = model.SeverityMedium
			}
			item.Severity = sev
		} else {
			item.Severity = ""
		}
		item.UpdatedAt = &now
		applied++
	}

	if err := model.Save(s.path, s.eng); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "no se pudo guardar: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"applied": applied, "engagement": buildView(s.eng)})
}

type depsRequest struct {
	Path string `json:"path"`
}

func (s *Server) handleDeps(w http.ResponseWriter, r *http.Request) {
	var req depsRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "cuerpo inválido: "+err.Error())
		return
	}

	s.mu.Lock()
	allowed := s.eng.AllowsSourceReview()
	s.mu.Unlock()
	if !allowed {
		writeJSONError(w, http.StatusForbidden, "este chequeo requiere que el alcance autorice revisión de código (source_review)")
		return
	}

	path := req.Path
	if path == "" {
		path = "."
	}
	found, skipped, err := deps.ParseProject(path)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	rep := deps.Check(found, skipped)
	writeJSON(w, http.StatusOK, map[string]string{"text": deps.Format(rep)})
}

type editRequest struct {
	Action string `json:"action"`
	Value  string `json:"value"`
}

func (s *Server) handleEdit(w http.ResponseWriter, r *http.Request) {
	var req editRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "cuerpo inválido: "+err.Error())
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	msg, err := s.eng.EditScope(req.Action, req.Value)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := model.Save(s.path, s.eng); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "no se pudo guardar: "+err.Error())
		return
	}
	resp := buildView(s.eng)
	writeJSON(w, http.StatusOK, map[string]any{"message": msg, "engagement": resp})
}

func (s *Server) handleReport(w http.ResponseWriter, r *http.Request) {
	format := r.URL.Query().Get("format")
	if format == "" {
		format = "md"
	}

	s.mu.Lock()
	eng := s.eng
	s.mu.Unlock()

	switch format {
	case "md", "markdown":
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.Write([]byte(report.GenerateMarkdown(eng)))
	case "html":
		content, err := report.GenerateHTML(eng)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "no se pudo generar el HTML: "+err.Error())
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write([]byte(content))
	case "pdf":
		content, err := report.GeneratePDF(eng)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "no se pudo generar el PDF: "+err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/pdf")
		w.Header().Set("Content-Disposition", `inline; filename="informe.pdf"`)
		w.Write(content)
	default:
		writeJSONError(w, http.StatusBadRequest, "formato desconocido: usar md, html o pdf")
	}
}
