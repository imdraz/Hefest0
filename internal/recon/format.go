package recon

import (
	"fmt"
	"strings"
)

// Format arma un texto legible en terminal con el resultado del
// reconocimiento. Deliberadamente no dice "vulnerable" / "no vulnerable":
// describe lo observado y marca con ⚠ lo que conviene revisar.
func Format(r *Report) string {
	var b strings.Builder

	b.WriteString("=== HTTP ===\n")
	if r.HTTPErr != nil {
		fmt.Fprintf(&b, "  No se pudo obtener respuesta: %v\n", r.HTTPErr)
	} else {
		fmt.Fprintf(&b, "  URL: %s\n", r.HTTP.URL)
		fmt.Fprintf(&b, "  Código de estado: %d\n", r.HTTP.StatusCode)
		if r.HTTP.Server != "" {
			fmt.Fprintf(&b, "  Cabecera Server: %s\n", r.HTTP.Server)
		}
		if r.HTTP.XPoweredBy != "" {
			fmt.Fprintf(&b, "  Cabecera X-Powered-By: %s\n", r.HTTP.XPoweredBy)
		}
		b.WriteString("  Cabeceras de seguridad:\n")
		for _, h := range r.HTTP.SecurityHeaders {
			if h.Present {
				fmt.Fprintf(&b, "    [presente] %s: %s\n", h.Name, h.Value)
			} else {
				fmt.Fprintf(&b, "    [⚠ falta]  %s\n", h.Name)
			}
		}
	}

	b.WriteString("\n=== TLS ===\n")
	if r.TLSErr != nil {
		fmt.Fprintf(&b, "  No se pudo evaluar: %v\n", r.TLSErr)
	} else {
		fmt.Fprintf(&b, "  Versión negociada: %s\n", r.TLS.Version)
		fmt.Fprintf(&b, "  Cipher suite: %s\n", r.TLS.CipherSuite)
		fmt.Fprintf(&b, "  Certificado: %s (emitido por %s)\n", orNA(r.TLS.CertSubject), orNA(r.TLS.CertIssuer))
		fmt.Fprintf(&b, "  Vence: %s (%d días)\n", r.TLS.NotAfter.Format("2006-01-02"), r.TLS.DaysUntilExpiry)
		if r.TLS.DaysUntilExpiry < 30 {
			b.WriteString("  ⚠ El certificado vence pronto (o ya venció).\n")
		}
		if r.TLS.Version == "TLS 1.0" || r.TLS.Version == "TLS 1.1" {
			b.WriteString("  ⚠ El servidor negoció una versión de protocolo obsoleta.\n")
		}
	}

	b.WriteString("\n=== DNS ===\n")
	if r.DNS == nil {
		fmt.Fprintf(&b, "  No se pudo evaluar: %v\n", r.DNSErr)
	} else {
		if r.DNS.HasSPF {
			fmt.Fprintf(&b, "  SPF: presente — %s\n", r.DNS.SPFRecord)
		} else {
			b.WriteString("  SPF: ⚠ no encontrado\n")
		}
		if r.DNS.HasDMARC {
			fmt.Fprintf(&b, "  DMARC: presente — %s\n", r.DNS.DMARCRecord)
		} else {
			b.WriteString("  DMARC: ⚠ no encontrado\n")
		}
	}

	b.WriteString("\n=== Rutas convencionales ===\n")
	for _, p := range r.Paths {
		if p.Err != "" {
			fmt.Fprintf(&b, "  %-28s sin respuesta (%s)\n", p.Path, p.Err)
			continue
		}
		mark := " "
		if p.Sensitive && p.StatusCode == 200 {
			mark = "⚠"
		}
		fmt.Fprintf(&b, "  %s %-28s %d — %s\n", mark, p.Path, p.StatusCode, p.Note)
	}

	return b.String()
}

func orNA(s string) string {
	if s == "" {
		return "(sin nombre)"
	}
	return s
}
