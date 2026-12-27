// Package recon implementa comprobaciones de reconocimiento pasivo: observa
// lo que un servidor ya expone públicamente (cabeceras, certificado TLS,
// registros DNS, rutas convencionales). No envía payloads, no intenta
// explotar nada y no hace fuerza bruta: cada comprobación es una única
// petición de lectura, con un User-Agent que se identifica como tal.
//
// Esto corre únicamente contra sistemas que ya están en el alcance
// autorizado del Engagement (ver cmd/hefesto: systemInScope).
package recon

import (
	"net/http"
	"time"
)

const (
	userAgent = "hefesto/0.1 (reconocimiento pasivo autorizado)"
	timeout   = 8 * time.Second
)

// HTTPResult es lo observado en la respuesta HTTP principal del sitio.
type HTTPResult struct {
	URL             string
	StatusCode      int
	Server          string
	XPoweredBy      string
	SecurityHeaders []SecurityHeaderCheck
}

// SecurityHeaderCheck indica si una cabecera de seguridad conocida está
// presente y, si lo está, su valor.
type SecurityHeaderCheck struct {
	Name    string
	Present bool
	Value   string
}

var importantHeaders = []string{
	"Content-Security-Policy",
	"Strict-Transport-Security",
	"X-Frame-Options",
	"X-Content-Type-Options",
	"Referrer-Policy",
	"Permissions-Policy",
}

func newClient() *http.Client {
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
}

// fetchHTTP hace una única petición GET a la raíz del sitio, probando https
// y cayendo a http solo si https no responde.
func fetchHTTP(target string) (*HTTPResult, error) {
	client := newClient()

	var resp *http.Response
	var usedURL string
	var err error

	for _, scheme := range []string{"https", "http"} {
		usedURL = scheme + "://" + target + "/"
		req, rerr := http.NewRequest(http.MethodGet, usedURL, nil)
		if rerr != nil {
			err = rerr
			continue
		}
		req.Header.Set("User-Agent", userAgent)
		resp, err = client.Do(req)
		if err == nil {
			break
		}
	}
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	res := &HTTPResult{
		URL:        usedURL,
		StatusCode: resp.StatusCode,
		Server:     resp.Header.Get("Server"),
		XPoweredBy: resp.Header.Get("X-Powered-By"),
	}
	for _, h := range importantHeaders {
		v := resp.Header.Get(h)
		res.SecurityHeaders = append(res.SecurityHeaders, SecurityHeaderCheck{
			Name: h, Present: v != "", Value: v,
		})
	}
	return res, nil
}
