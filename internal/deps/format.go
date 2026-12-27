package deps

import (
	"fmt"
	"strings"
)

// Format arma un texto legible en terminal con el resultado del chequeo.
func Format(r *Report) string {
	var b strings.Builder

	fmt.Fprintf(&b, "Dependencias consultadas: %d\n", r.Total)
	if len(r.Skipped) > 0 {
		fmt.Fprintf(&b, "Sin versión exacta (no se pudieron consultar): %d\n", len(r.Skipped))
		for _, s := range r.Skipped {
			fmt.Fprintf(&b, "  - %s\n", s)
		}
	}
	if len(r.Errors) > 0 {
		fmt.Fprintf(&b, "\nErrores de red (%d):\n", len(r.Errors))
		for _, e := range r.Errors {
			fmt.Fprintf(&b, "  - %s\n", e)
		}
	}

	b.WriteString("\n")
	if len(r.Findings) == 0 {
		b.WriteString("No se encontraron vulnerabilidades conocidas en OSV para las dependencias consultadas.\n")
		return b.String()
	}

	fmt.Fprintf(&b, "⚠ %d dependencias con vulnerabilidades conocidas:\n\n", len(r.Findings))
	for _, f := range r.Findings {
		fmt.Fprintf(&b, "  %s@%s (%s, declarado en %s)\n", f.Dep.Name, f.Dep.Version, f.Dep.Ecosystem, f.Dep.Source)
		for _, v := range f.Vulns {
			cve := ""
			for _, a := range v.Aliases {
				if strings.HasPrefix(a, "CVE-") {
					cve = " [" + a + "]"
					break
				}
			}
			fmt.Fprintf(&b, "    - %s%s", v.ID, cve)
			if v.Summary != "" {
				fmt.Fprintf(&b, ": %s", v.Summary)
			}
			b.WriteString("\n")
		}
	}
	return b.String()
}
