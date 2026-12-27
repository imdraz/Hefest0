package recon

import (
	"context"
	"net"
	"strings"
)

// DNSResult resume si el dominio tiene registros SPF y DMARC. La ausencia
// de estos registros no es, por sí sola, una vulnerabilidad explotable,
// pero es un punto habitual de higiene de dominio que conviene documentar.
type DNSResult struct {
	HasSPF      bool
	SPFRecord   string
	HasDMARC    bool
	DMARCRecord string
}

func checkDNS(domain string) (*DNSResult, error) {
	res := &DNSResult{}

	txts, _ := lookupTXT(domain)
	for _, t := range txts {
		if strings.HasPrefix(strings.ToLower(t), "v=spf1") {
			res.HasSPF = true
			res.SPFRecord = t
		}
	}

	dmarcTxts, _ := lookupTXT("_dmarc." + domain)
	for _, t := range dmarcTxts {
		if strings.HasPrefix(strings.ToLower(t), "v=dmarc1") {
			res.HasDMARC = true
			res.DMARCRecord = t
		}
	}

	return res, nil
}

func lookupTXT(name string) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return net.DefaultResolver.LookupTXT(ctx, name)
}
