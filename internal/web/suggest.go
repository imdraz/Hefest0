package web

import (
	"fmt"
	"strings"

	"hefesto/internal/model"
	"hefesto/internal/recon"
)

// itemSuggestion es una propuesta de cómo resolver un ítem del checklist,
// construida a partir de un recon.Report. Nunca se guarda sola: el
// frontend la muestra como vista previa y la persona confirma antes de
// que handleApplySuggestions la escriba (ver server.go).
type itemSuggestion struct {
	ItemID         string          `json:"item_id"`
	Status         model.ItemStatus `json:"status"`
	Evidence       string          `json:"evidence"`
	Severity       model.Severity  `json:"severity,omitempty"`
	Recommendation string          `json:"recommendation,omitempty"`
}

// buildSuggestions mapea el resultado de un escaneo pasivo a los ítems de
// la fase P1 que ese escaneo cubre (P1-1 a P1-5 en el checklist por
// defecto). Es deliberadamente conservador: solo sugiere "hallazgo" lo
// mismo que 'recon.Format' ya señala con ⚠, para no duplicar un criterio
// de severidad en dos lugares distintos de la herramienta.
func buildSuggestions(r *recon.Report) []itemSuggestion {
	var out []itemSuggestion

	// P1-1: tecnologías expuestas — siempre informativo, nunca "hallazgo" por sí solo.
	if r.HTTPErr == nil {
		var parts []string
		if r.HTTP.Server != "" {
			parts = append(parts, "Cabecera Server: "+r.HTTP.Server)
		}
		if r.HTTP.XPoweredBy != "" {
			parts = append(parts, "Cabecera X-Powered-By: "+r.HTTP.XPoweredBy)
		}
		evidence := "No se detectó cabecera Server ni X-Powered-By."
		if len(parts) > 0 {
			evidence = strings.Join(parts, ". ") + "."
		}
		out = append(out, itemSuggestion{ItemID: "P1-1", Status: model.StatusOK, Evidence: evidence})
	}

	// P1-2: cabeceras de seguridad HTTP.
	if r.HTTPErr == nil {
		var missing, present []string
		for _, h := range r.HTTP.SecurityHeaders {
			if h.Present {
				present = append(present, h.Name)
			} else {
				missing = append(missing, h.Name)
			}
		}
		if len(missing) > 0 {
			out = append(out, itemSuggestion{
				ItemID: "P1-2", Status: model.StatusFinding, Severity: model.SeverityMedium,
				Evidence:       fmt.Sprintf("Faltan en la respuesta de %s: %s.", r.HTTP.URL, strings.Join(missing, ", ")),
				Recommendation: "Agregar las cabeceras de seguridad faltantes en la configuración del servidor.",
			})
		} else {
			out = append(out, itemSuggestion{
				ItemID: "P1-2", Status: model.StatusOK,
				Evidence: "Las cabeceras de seguridad revisadas están presentes: " + strings.Join(present, ", ") + ".",
			})
		}
	}

	// P1-3: TLS/SSL.
	if r.TLSErr == nil {
		weak := r.TLS.Version == "TLS 1.0" || r.TLS.Version == "TLS 1.1"
		expiringSoon := r.TLS.DaysUntilExpiry < 30
		evidence := fmt.Sprintf("Versión: %s. Cipher: %s. Certificado %s, vence %s (%d días).",
			r.TLS.Version, r.TLS.CipherSuite, orNABlank(r.TLS.CertSubject), r.TLS.NotAfter.Format("2006-01-02"), r.TLS.DaysUntilExpiry)
		switch {
		case weak:
			out = append(out, itemSuggestion{
				ItemID: "P1-3", Status: model.StatusFinding, Severity: model.SeverityHigh,
				Evidence: evidence, Recommendation: "Deshabilitar TLS 1.0/1.1 y exigir TLS 1.2 o superior.",
			})
		case expiringSoon:
			out = append(out, itemSuggestion{
				ItemID: "P1-3", Status: model.StatusFinding, Severity: model.SeverityMedium,
				Evidence: evidence, Recommendation: "Renovar el certificado antes de que venza.",
			})
		default:
			out = append(out, itemSuggestion{ItemID: "P1-3", Status: model.StatusOK, Evidence: evidence})
		}
	}

	// P1-4: DNS (SPF/DMARC).
	if r.DNS != nil {
		var missing, notes []string
		weakDMARC := false
		if r.DNS.HasSPF {
			notes = append(notes, "SPF presente: "+r.DNS.SPFRecord)
		} else {
			missing = append(missing, "SPF")
		}
		if r.DNS.HasDMARC {
			notes = append(notes, "DMARC presente: "+r.DNS.DMARCRecord)
			if strings.Contains(r.DNS.DMARCRecord, "p=none") {
				weakDMARC = true
			}
		} else {
			missing = append(missing, "DMARC")
		}
		evidence := strings.Join(notes, ". ")
		switch {
		case len(missing) > 0:
			out = append(out, itemSuggestion{
				ItemID: "P1-4", Status: model.StatusFinding, Severity: model.SeverityMedium,
				Evidence:       evidence + ". Falta: " + strings.Join(missing, ", ") + ".",
				Recommendation: "Publicar los registros DNS faltantes para reducir el riesgo de spoofing de correo.",
			})
		case weakDMARC:
			out = append(out, itemSuggestion{
				ItemID: "P1-4", Status: model.StatusFinding, Severity: model.SeverityMedium,
				Evidence:       evidence + ". La política DMARC es p=none (solo monitoreo).",
				Recommendation: "Migrar la política DMARC a p=quarantine y luego p=reject una vez validado que no rompe el correo legítimo.",
			})
		default:
			out = append(out, itemSuggestion{ItemID: "P1-4", Status: model.StatusOK, Evidence: evidence + "."})
		}
	}

	// P1-5: rutas convencionales.
	var exposed, checked []string
	for _, p := range r.Paths {
		if p.Err != "" {
			continue
		}
		checked = append(checked, fmt.Sprintf("%s (%d)", p.Path, p.StatusCode))
		if p.Sensitive && p.StatusCode == 200 {
			exposed = append(exposed, p.Path)
		}
	}
	if len(exposed) > 0 {
		out = append(out, itemSuggestion{
			ItemID: "P1-5", Status: model.StatusFinding, Severity: model.SeverityHigh,
			Evidence:       "Responden 200 (posiblemente expuestas): " + strings.Join(exposed, ", ") + ". Chequeadas: " + strings.Join(checked, ", ") + ".",
			Recommendation: "Restringir el acceso público a esas rutas o eliminarlas del servidor.",
		})
	} else if len(checked) > 0 {
		out = append(out, itemSuggestion{
			ItemID: "P1-5", Status: model.StatusOK,
			Evidence: "Ninguna ruta sensible quedó expuesta. Chequeadas: " + strings.Join(checked, ", ") + ".",
		})
	}

	return out
}

func orNABlank(s string) string {
	if s == "" {
		return "(sin nombre)"
	}
	return s
}
