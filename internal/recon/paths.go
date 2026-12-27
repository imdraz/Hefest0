package recon

import "net/http"

// PathResult es el resultado de comprobar si una ruta convencional existe.
// Para rutas marcadas como Sensitive nunca se lee ni se muestra el cuerpo
// de la respuesta: solo importa si el código de estado indica que existe.
type PathResult struct {
	Path       string
	StatusCode int
	Err        string
	Note       string
	Sensitive  bool
}

var commonPaths = []struct {
	path      string
	sensitive bool
	note      string
}{
	{"/robots.txt", false, "convención estándar, contenido público"},
	{"/.well-known/security.txt", false, "RFC 9116: contacto de seguridad declarado"},
	{"/sitemap.xml", false, "convención estándar"},
	{"/.git/HEAD", true, "si responde 200, el repositorio .git podría estar expuesto públicamente"},
	{"/.env", true, "si responde 200, podría exponer credenciales; no se descarga el contenido"},
}

// checkCommonPaths hace, como mucho, una petición GET por ruta (nunca lee el
// cuerpo de rutas sensibles) para ver si existen. No es fuerza bruta: es la
// misma lista fija y corta en cada corrida.
func checkCommonPaths(target string) []PathResult {
	client := newClient()
	results := make([]PathResult, 0, len(commonPaths))

	for _, cp := range commonPaths {
		code, err := probe(client, target, cp.path)
		res := PathResult{Path: cp.path, StatusCode: code, Note: cp.note, Sensitive: cp.sensitive}
		if err != nil {
			res.Err = err.Error()
		}
		results = append(results, res)
	}
	return results
}

func probe(client *http.Client, target, path string) (int, error) {
	var lastErr error
	for _, scheme := range []string{"https", "http"} {
		req, err := http.NewRequest(http.MethodGet, scheme+"://"+target+path, nil)
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("User-Agent", userAgent)
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		resp.Body.Close() // nunca se lee el cuerpo
		return resp.StatusCode, nil
	}
	return 0, lastErr
}
