package cert

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/xihale/snirect/internal/logger"
)

// renewBefore is how long before NotAfter a cached leaf is re-minted, to
// cover clock skew when proxying for a device whose clock differs from ours.
const renewBefore = 5 * time.Minute

func normalizeCertHost(serverName string) string {
	if serverName == "" {
		return "snirect.local"
	}
	needsNorm := serverName[len(serverName)-1] == '.'
	if !needsNorm {
		for i := 0; i < len(serverName); i++ {
			if c := serverName[i]; c >= 'A' && c <= 'Z' {
				needsNorm = true
				break
			}
		}
	}
	if !needsNorm {
		return serverName
	}
	norm := strings.ToLower(strings.TrimSuffix(serverName, "."))
	if norm == "" {
		return "snirect.local"
	}
	return norm
}

func isValidCachedCert(cert *tls.Certificate, now time.Time) bool {
	return cert != nil && cert.Leaf != nil && now.Before(cert.Leaf.NotAfter.Add(-renewBefore))
}

func (cm *CertificateManager) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	host := normalizeCertHost(hello.ServerName)
	now := time.Now()

	if cached, ok := cm.certCache.Load(host); ok {
		entry := cached.(*cachedCert)
		// Expiration is enforced lazily on every hit so expired leaves are never served.
		// A nil Leaf cannot happen via storeCert below; treat it as expired.
		if isValidCachedCert(entry.cert, now) {
			if !entry.used.Load() {
				entry.used.Store(true)
			}
			return entry.cert, nil
		}
		cm.deleteCert(host)
	}

	v, err, _ := cm.sf.Do(host, func() (interface{}, error) {
		if cached, ok := cm.certCache.Load(host); ok {
			entry := cached.(*cachedCert)
			if isValidCachedCert(entry.cert, time.Now()) {
				if !entry.used.Load() {
					entry.used.Store(true)
				}
				return entry.cert, nil
			}
		}

		derBytes, priv, err := cm.SignLeafCert([]string{host})
		if err != nil {
			return nil, err
		}

		leafCert, _ := x509.ParseCertificate(derBytes)
		if leafCert != nil && logger.Client().Enabled(context.Background(), slog.LevelDebug) {
			logger.Client().Debug("signed leaf certificate",
				"host", host,
				"serial", leafCert.SerialNumber,
				"issuer", leafCert.Issuer,
				"dns_names", leafCert.DNSNames,
				"not_before", leafCert.NotBefore,
				"not_after", leafCert.NotAfter,
				"ca_fingerprint", fmt.Sprintf("%x", cm.RootCert.SerialNumber),
			)
		}

		cert := &tls.Certificate{
			Certificate: [][]byte{derBytes, cm.RootCert.Raw},
			PrivateKey:  priv,
			Leaf:        leafCert,
		}

		cm.storeCert(host, cert)
		return cert, nil
	})
	if err != nil {
		return nil, err
	}
	return v.(*tls.Certificate), nil
}

func (cm *CertificateManager) GetRootCACertPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cm.RootCert.Raw})
}

// ExportDiagnosticLeafDER mints or returns the cached leaf DER for host along
// with the Root CA DER and lowercase SHA-256 fingerprint of the Root CA DER.
func (cm *CertificateManager) ExportDiagnosticLeafDER(host string) (leafDER, rootDER []byte, rootSHA256Hex string, err error) {
	if cm == nil || cm.RootCert == nil {
		return nil, nil, "", errors.New("root CA not initialized")
	}
	if strings.TrimSpace(host) == "" {
		host = "github.com"
	}
	cert, err := cm.GetCertificate(&tls.ClientHelloInfo{ServerName: host})
	if err != nil {
		return nil, nil, "", err
	}
	if len(cert.Certificate) == 0 {
		return nil, nil, "", errors.New("empty certificate chain")
	}
	leafDER = append([]byte(nil), cert.Certificate[0]...)
	rootDER = append([]byte(nil), cm.RootCert.Raw...)
	sum := sha256.Sum256(rootDER)
	return leafDER, rootDER, hex.EncodeToString(sum[:]), nil
}
