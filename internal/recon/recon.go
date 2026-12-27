package recon

import "strings"

// Report agrupa el resultado de todas las comprobaciones pasivas sobre un
// target. Ningún campo aquí es un veredicto de "vulnerable" o "no
// vulnerable": es información recolectada para que una persona la evalúe.
type Report struct {
	Target  string
	HTTP    *HTTPResult
	HTTPErr error
	TLS     *TLSResult
	TLSErr  error
	DNS     *DNSResult
	DNSErr  error
	Paths   []PathResult
}

// Run ejecuta, en secuencia (nunca en paralelo agresivo), las
// comprobaciones pasivas sobre target — un host sin esquema, p.ej.
// "tienda-ejemplo.com". Cada comprobación es independiente: si una falla,
// las demás igual se intentan.
func Run(target string) *Report {
	target = normalizeTarget(target)
	r := &Report{Target: target}
	r.HTTP, r.HTTPErr = fetchHTTP(target)
	r.TLS, r.TLSErr = checkTLS(target)
	r.DNS, r.DNSErr = checkDNS(target)
	r.Paths = checkCommonPaths(target)
	return r
}

// normalizeTarget es una defensa adicional, independiente de internal/model:
// si llega con esquema o barra final, igual arma las URLs correctamente en
// vez de romperse (p. ej. "https://https://host/" si no se limpiara acá).
func normalizeTarget(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "https://")
	s = strings.TrimPrefix(s, "http://")
	if idx := strings.IndexAny(s, "/?#"); idx != -1 {
		s = s[:idx]
	}
	return s
}
