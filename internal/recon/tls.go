package recon

import (
	"crypto/tls"
	"fmt"
	"net"
	"time"
)

// TLSResult es lo observado en la conexión TLS negociada por defecto.
// No prueba downgrade de protocolo ni fuerza cifrados: solo reporta qué
// negocia el servidor con un cliente estándar.
type TLSResult struct {
	Version         string
	CipherSuite     string
	CertSubject     string
	CertIssuer      string
	NotAfter        time.Time
	DaysUntilExpiry int
}

func checkTLS(host string) (*TLSResult, error) {
	addr := net.JoinHostPort(host, "443")
	dialer := &net.Dialer{Timeout: timeout}

	conn, err := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{ServerName: host})
	if err != nil {
		return nil, fmt.Errorf("no se pudo conectar por TLS en el puerto 443: %w", err)
	}
	defer conn.Close()

	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return nil, fmt.Errorf("el servidor no presentó certificado")
	}
	cert := state.PeerCertificates[0]

	return &TLSResult{
		Version:         tlsVersionName(state.Version),
		CipherSuite:     tls.CipherSuiteName(state.CipherSuite),
		CertSubject:     cert.Subject.CommonName,
		CertIssuer:      cert.Issuer.CommonName,
		NotAfter:        cert.NotAfter,
		DaysUntilExpiry: int(time.Until(cert.NotAfter).Hours() / 24),
	}, nil
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return fmt.Sprintf("desconocida (0x%x)", v)
	}
}
