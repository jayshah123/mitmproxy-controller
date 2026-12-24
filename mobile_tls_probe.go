package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"strings"
	"time"
)

// loadMitmproxyCAKeyPair loads the mitmproxy CA certificate and private key from
// ~/.mitmproxy/mitmproxy-ca.pem (used strictly in-memory to sign an ephemeral
// local leaf certificate for verifying whether a phone fully trusts the CA).
func loadMitmproxyCAKeyPair(caPEMPath string) (*x509.Certificate, crypto.Signer, error) {
	raw, err := os.ReadFile(caPEMPath)
	if err != nil {
		return nil, nil, fmt.Errorf("read mitmproxy CA bundle %q: %w", caPEMPath, err)
	}
	return parseCAKeyPairPEM(raw)
}

func parseCAKeyPairPEM(pemBytes []byte) (*x509.Certificate, crypto.Signer, error) {
	var certs []*x509.Certificate
	var keys []crypto.Signer

	rest := pemBytes
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		switch {
		case block.Type == "CERTIFICATE":
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, nil, fmt.Errorf("parse CA certificate: %w", err)
			}
			certs = append(certs, cert)
		case strings.Contains(block.Type, "PRIVATE KEY"):
			signer, err := parsePrivateKeyDER(block.Bytes)
			if err != nil {
				return nil, nil, fmt.Errorf("parse CA private key: %w", err)
			}
			keys = append(keys, signer)
		}
	}

	if len(certs) == 0 {
		return nil, nil, fmt.Errorf("CA bundle missing CERTIFICATE block")
	}
	if len(keys) == 0 {
		return nil, nil, fmt.Errorf("CA bundle missing PRIVATE KEY block")
	}

	for _, cert := range certs {
		if !cert.IsCA {
			continue
		}
		for _, key := range keys {
			if publicKeysEqual(cert.PublicKey, key.Public()) {
				return cert, key, nil
			}
		}
	}
	return nil, nil, fmt.Errorf("CA bundle does not contain a matching CA certificate and private key pair")
}

func publicKeysEqual(a, b crypto.PublicKey) bool {
	switch ka := a.(type) {
	case *rsa.PublicKey:
		kb, ok := b.(*rsa.PublicKey)
		return ok && ka.Equal(kb)
	case *ecdsa.PublicKey:
		kb, ok := b.(*ecdsa.PublicKey)
		return ok && ka.Equal(kb)
	case interface{ Equal(crypto.PublicKey) bool }:
		return ka.Equal(b)
	default:
		return false
	}
}

func parsePrivateKeyDER(der []byte) (crypto.Signer, error) {
	if k, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		if s, ok := k.(crypto.Signer); ok {
			return s, nil
		}
	}
	if k, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return k, nil
	}
	if k, err := x509.ParseECPrivateKey(der); err == nil {
		return k, nil
	}
	return nil, fmt.Errorf("unsupported private key format")
}

// buildEphemeralProbeTLSCert signs an Apple HT210176 & Android compliant short-lived
// ECDSA P-256 server leaf certificate for the host's LAN IP(s) using mitmproxy's local CA.
// If a phone's browser successfully completes TLS against this endpoint, it proves
// the mitmproxy CA is both installed and full-trusted on that device.
func buildEphemeralProbeTLSCert(caCert *x509.Certificate, caKey crypto.Signer, extraIPs ...string) (tls.Certificate, error) {
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("generate ephemeral ECDSA key: %w", err)
	}

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("generate cert serial: %w", err)
	}

	seenIP := map[string]bool{}
	var ips []net.IP
	addIP := func(ip net.IP) {
		if ip == nil {
			return
		}
		if v4 := ip.To4(); v4 != nil {
			ip = v4
		}
		k := ip.String()
		if seenIP[k] {
			return
		}
		seenIP[k] = true
		ips = append(ips, ip)
	}

	addIP(net.ParseIP("127.0.0.1"))
	addIP(net.ParseIP("::1"))
	for _, raw := range extraIPs {
		trimmed := strings.Trim(strings.TrimSpace(raw), "[]")
		if parsed := net.ParseIP(trimmed); parsed != nil {
			addIP(parsed)
		}
	}
	// Also include all local non-loopback private IPv4 interface addresses so multi-homed
	// or VPN-active Macs/PCs still match the exact interface IP the phone connected to.
	for _, ip := range listAllUsableLANIPs() {
		addIP(ip)
	}

	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: "mitmproxy-controller-probe",
		},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(7 * 24 * time.Hour), // Well within Apple's 398-day HT210176 limit
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           ips,
		DNSNames:              []string{"localhost"},
	}

	leafDER, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("sign ephemeral leaf cert: %w", err)
	}

	leafParsed, err := x509.ParseCertificate(leafDER)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("parse signed leaf cert: %w", err)
	}

	return tls.Certificate{
		Certificate: [][]byte{leafDER, caCert.Raw},
		PrivateKey:  leafKey,
		Leaf:        leafParsed,
	}, nil
}
