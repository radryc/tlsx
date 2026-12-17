package pki

import (
	"errors"
	"fmt"
	"strings"
)

// AtlasTrustDomain is the default SPIFFE trust domain used for cross-cloud
// Atlas pool identities (spiffe://strata/cluster/<cluster>/pool/<pool>).
const AtlasTrustDomain = "strata"

// CrossCloudPool describes one cross-cloud capacity pool certificate.
type CrossCloudPool struct {
	Cluster     string   `json:"cluster"`
	Pool        string   `json:"pool"`
	Namespace   string   `json:"namespace,omitempty"`
	ServiceName string   `json:"service_name,omitempty"`
	DNSNames    []string `json:"dns_names,omitempty"`
	IPs         []string `json:"ips,omitempty"`
}

// CrossCloudSPIFFEID builds the canonical Atlas cross-cloud pool SPIFFE ID.
func CrossCloudSPIFFEID(trustDomain, cluster, pool string) string {
	if strings.TrimSpace(trustDomain) == "" {
		trustDomain = AtlasTrustDomain
	}
	return fmt.Sprintf("spiffe://%s/cluster/%s/pool/%s", strings.Trim(strings.TrimSpace(trustDomain), "/"), strings.TrimSpace(cluster), strings.TrimSpace(pool))
}

// CrossCloudService builds a pki.Service with the Atlas cross-cloud SAN.
func CrossCloudService(trustDomain string, p CrossCloudPool) (Service, error) {
	if strings.TrimSpace(p.Cluster) == "" {
		return Service{}, errors.New("pki: cross-cloud pool requires cluster")
	}
	if strings.TrimSpace(p.Pool) == "" {
		return Service{}, errors.New("pki: cross-cloud pool requires pool")
	}
	name := strings.TrimSpace(p.ServiceName)
	if name == "" {
		name = strings.TrimSpace(p.Cluster) + "-" + strings.TrimSpace(p.Pool)
	}
	ns := strings.TrimSpace(p.Namespace)
	if ns == "" {
		ns = "default"
	}
	return Service{
		Name:      name,
		Namespace: ns,
		DNSNames:  append([]string(nil), p.DNSNames...),
		IPs:       append([]string(nil), p.IPs...),
		SPIFFEID:  CrossCloudSPIFFEID(trustDomain, p.Cluster, p.Pool),
	}, nil
}

// GenerateCrossCloud generates a CA + leaf certificates for cross-cloud Atlas
// pools, appended to any services in opts.
func GenerateCrossCloud(opts Options, pools []CrossCloudPool) (*Bundle, error) {
	if len(pools) == 0 {
		return nil, errors.New("pki: at least one cross-cloud pool is required")
	}
	if strings.TrimSpace(opts.TrustDomain) == "" {
		opts.TrustDomain = AtlasTrustDomain
	}
	services := append([]Service(nil), opts.Services...)
	for _, pool := range pools {
		svc, err := CrossCloudService(opts.TrustDomain, pool)
		if err != nil {
			return nil, err
		}
		services = append(services, svc)
	}
	opts.Services = services
	return Generate(opts)
}
