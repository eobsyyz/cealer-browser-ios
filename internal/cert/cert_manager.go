package cert

import (
	"container/list"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sync/singleflight"
)

const maxCertCacheSize = 2048

type cachedCert struct {
	host string
	cert *tls.Certificate
	used atomic.Bool
}

// CertificateManager manages the Root CA and signs leaf certificates for proxying.
type CertificateManager struct {
	RootCert     *x509.Certificate
	RootKey      interface{}
	certCache    sync.Map // map[string]*cachedCert
	sf           singleflight.Group
	cacheMu      sync.Mutex
	cacheOrder   *list.List
	cacheIndex   map[string]*list.Element
	maxCacheSize int // 0 uses maxCertCacheSize
}

// NewCertificateManager creates a new CertificateManager, loading existing CA files or generating new ones.
func NewCertificateManager(caCertPath, caKeyPath string) (*CertificateManager, error) {
	cm := &CertificateManager{}

	// Try loading existing CA
	certPEM, err := os.ReadFile(caCertPath)
	if err == nil {
		keyPEM, err := os.ReadFile(caKeyPath)
		if err == nil {
			if err := cm.LoadCA(certPEM, keyPEM); err == nil {
				return cm, nil
			}
		}
	}

	// Generate new CA if loading failed or not found
	if err := cm.generateCA(); err != nil {
		return nil, err
	}

	// Save to disk
	if err := cm.saveCA(caCertPath, caKeyPath); err != nil {
		return nil, err
	}

	return cm, nil
}

// Close is a safe no-op implementing io.Closer for interface compatibility.
func (cm *CertificateManager) Close() error {
	return nil
}

// LoadCA loads a CA from PEM data.
func (cm *CertificateManager) LoadCA(certPEM, keyPEM []byte) error {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return errors.New("failed to parse certificate PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return err
	}

	block, _ = pem.Decode(keyPEM)
	if block == nil {
		return errors.New("failed to parse key PEM")
	}

	var key interface{}
	switch block.Type {
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(block.Bytes)
	default:
		return fmt.Errorf("unknown key type: %s", block.Type)
	}

	if err != nil {
		return err
	}

	if err := verifyKey(cert, key); err != nil {
		return err
	}

	cm.RootCert = cert
	cm.RootKey = key
	return nil
}

func verifyKey(cert *x509.Certificate, key interface{}) error {
	switch k := key.(type) {
	case *rsa.PrivateKey:
		if cert.PublicKeyAlgorithm != x509.RSA {
			return errors.New("algorithm mismatch: expected RSA")
		}
		pub, ok := cert.PublicKey.(*rsa.PublicKey)
		if !ok || pub.N.Cmp(k.N) != 0 || pub.E != k.E {
			return errors.New("private key does not match certificate")
		}
	case *ecdsa.PrivateKey:
		if cert.PublicKeyAlgorithm != x509.ECDSA {
			return errors.New("algorithm mismatch: expected ECDSA")
		}
		pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
		if !ok || pub.X.Cmp(k.X) != 0 || pub.Y.Cmp(k.Y) != 0 {
			return errors.New("private key does not match certificate")
		}
	default:
		return errors.New("unsupported key type")
	}
	return nil
}

func computeSPKIKeyID(pub interface{}) []byte {
	if pub == nil {
		return nil
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil || len(der) == 0 {
		return nil
	}
	sum := sha256.Sum256(der)
	out := make([]byte, 20)
	copy(out, sum[:20])
	return out
}

func randomPositiveSerial128() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 127)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, err
	}
	return n.Add(n, big.NewInt(1)), nil
}

func (cm *CertificateManager) generateCA() error {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}

	serialNumber, err := randomPositiveSerial128()
	if err != nil {
		return err
	}

	skid := computeSPKIKeyID(&priv.PublicKey)
	template := x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName:   "Snirect Root CA",
			Organization: []string{"Snirect"},
		},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          skid,
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, &template, &template, &priv.PublicKey, priv)
	if err != nil {
		return err
	}

	cert, err := x509.ParseCertificate(derBytes)
	if err != nil {
		return err
	}

	cm.RootCert = cert
	cm.RootKey = priv
	return nil
}

func (cm *CertificateManager) saveCA(certPath, keyPath string) error {
	certOut, err := os.OpenFile(certPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0644)
	if err != nil {
		return err
	}
	defer certOut.Close()
	if err := pem.Encode(certOut, &pem.Block{Type: "CERTIFICATE", Bytes: cm.RootCert.Raw}); err != nil {
		return err
	}

	keyOut, err := os.OpenFile(keyPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	defer keyOut.Close()

	var privBytes []byte
	var privType string
	switch k := cm.RootKey.(type) {
	case *rsa.PrivateKey:
		privBytes = x509.MarshalPKCS1PrivateKey(k)
		privType = "RSA PRIVATE KEY"
	case *ecdsa.PrivateKey:
		privBytes, err = x509.MarshalECPrivateKey(k)
		if err != nil {
			return err
		}
		privType = "EC PRIVATE KEY"
	default:
		return errors.New("unsupported key type for saving")
	}

	if err := pem.Encode(keyOut, &pem.Block{Type: privType, Bytes: privBytes}); err != nil {
		return err
	}
	return nil
}

// SignLeafCert signs a new leaf certificate for the given hosts using the same
// cryptographic algorithm family as the Root CA (RSA-2048 for our Root CA, or
// ECDSA P-256 if an ECDSA CA was loaded) with explicit CommonName, SKID, and AKID.
func (cm *CertificateManager) SignLeafCert(hosts []string) ([]byte, interface{}, error) {
	if cm.RootCert == nil || cm.RootKey == nil {
		return nil, nil, errors.New("root CA not initialized")
	}

	var (
		priv     interface{}
		pub      interface{}
		keyUsage x509.KeyUsage
		err      error
	)
	switch cm.RootKey.(type) {
	case *ecdsa.PrivateKey:
		var ecPriv *ecdsa.PrivateKey
		ecPriv, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		priv = ecPriv
		pub = &ecPriv.PublicKey
		keyUsage = x509.KeyUsageDigitalSignature
	default:
		var rsaPriv *rsa.PrivateKey
		rsaPriv, err = rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return nil, nil, err
		}
		priv = rsaPriv
		pub = &rsaPriv.PublicKey
		keyUsage = x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment
	}

	serialNumber, err := randomPositiveSerial128()
	if err != nil {
		return nil, nil, err
	}

	commonName := "snirect.local"
	if len(hosts) > 0 && hosts[0] != "" {
		commonName = hosts[0]
	}

	akid := cm.RootCert.SubjectKeyId
	if len(akid) == 0 {
		akid = computeSPKIKeyID(cm.RootCert.PublicKey)
	}

	template := x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName:   commonName,
			Organization: []string{"Snirect Proxy"},
		},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(180 * 24 * time.Hour),
		KeyUsage:              keyUsage,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		SubjectKeyId:          computeSPKIKeyID(pub),
		AuthorityKeyId:        akid,
	}

	// An IP entry belongs in IPAddresses, not DNSNames — x509 rejects IP
	// strings as dNSName SANs. Reached when an SNI-less client hits a
	// transparent (address-only) flow.
	var dnsNames []string
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			template.IPAddresses = append(template.IPAddresses, ip)
		} else if h != "" {
			dnsNames = append(dnsNames, h)
		}
	}
	template.DNSNames = dnsNames

	derBytes, err := x509.CreateCertificate(rand.Reader, &template, cm.RootCert, pub, cm.RootKey)
	if err != nil {
		return nil, nil, err
	}

	return derBytes, priv, nil
}

// SetMaxCacheSize configures the maximum number of cached leaf certificates.
// A non-positive value restores the default (2048). If more entries are
// currently cached than the new limit, entries are evicted using CLOCK eviction.
func (cm *CertificateManager) SetMaxCacheSize(n int) {
	cm.cacheMu.Lock()
	defer cm.cacheMu.Unlock()
	if n <= 0 {
		cm.maxCacheSize = 0
	} else {
		cm.maxCacheSize = n
	}
	limit := cm.cacheLimit()
	if cm.cacheOrder != nil {
		for cm.cacheOrder.Len() > limit {
			if !cm.evictOneLocked() {
				break
			}
		}
	}
}

func (cm *CertificateManager) cacheLimit() int {
	if cm.maxCacheSize > 0 {
		return cm.maxCacheSize
	}
	return maxCertCacheSize
}

// evictOneLocked evicts a single entry from cacheOrder using second-chance
// CLOCK eviction. Caller must hold cm.cacheMu.
func (cm *CertificateManager) evictOneLocked() bool {
	if cm.cacheOrder == nil {
		return false
	}
	n := cm.cacheOrder.Len()
	if n == 0 {
		return false
	}
	for i := 0; i < n; i++ {
		front := cm.cacheOrder.Front()
		entry := front.Value.(*cachedCert)
		if entry.used.Swap(false) {
			cm.cacheOrder.MoveToBack(front)
			continue
		}
		cm.cacheOrder.Remove(front)
		delete(cm.cacheIndex, entry.host)
		cm.certCache.Delete(entry.host)
		return true
	}
	front := cm.cacheOrder.Front()
	entry := front.Value.(*cachedCert)
	cm.cacheOrder.Remove(front)
	delete(cm.cacheIndex, entry.host)
	cm.certCache.Delete(entry.host)
	return true
}

func (cm *CertificateManager) storeCert(host string, cert *tls.Certificate) {
	cm.cacheMu.Lock()
	defer cm.cacheMu.Unlock()

	if cm.cacheIndex == nil {
		cm.cacheIndex = make(map[string]*list.Element)
		cm.cacheOrder = list.New()
	}
	entry := &cachedCert{
		host: host,
		cert: cert,
	}
	if elem, ok := cm.cacheIndex[host]; ok {
		elem.Value = entry
		cm.cacheOrder.MoveToBack(elem)
	} else {
		limit := cm.cacheLimit()
		for cm.cacheOrder.Len() >= limit {
			if !cm.evictOneLocked() {
				break
			}
		}
		cm.cacheIndex[host] = cm.cacheOrder.PushBack(entry)
	}
	cm.certCache.Store(host, entry)
}

func (cm *CertificateManager) deleteCert(host string) {
	cm.cacheMu.Lock()
	cm.certCache.Delete(host)
	if elem, ok := cm.cacheIndex[host]; ok {
		cm.cacheOrder.Remove(elem)
		delete(cm.cacheIndex, host)
	}
	cm.cacheMu.Unlock()
}
