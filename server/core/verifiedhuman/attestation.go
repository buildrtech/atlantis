// Copyright 2025 The Atlantis Authors
// SPDX-License-Identifier: Apache-2.0

package verifiedhuman

import (
	"crypto/x509"
	_ "embed"
	"errors"
	"fmt"

	"github.com/go-webauthn/webauthn/protocol"
)

// yubicoRoots are Yubico's FIDO attestation roots, from
// https://developers.yubico.com/PKI/: "Yubico U2F Root CA Serial 457200631"
// (yubico-fido-ca-1.pem) and "Yubico FIDO Root CA Serial 450203556"
// (yubico-fido-ca-2.pem).
//
//go:embed yubico-fido-roots.pem
var yubicoRoots []byte

// YubicoRoots returns the pool of Yubico FIDO attestation roots.
func YubicoRoots() *x509.CertPool {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(yubicoRoots) {
		panic("parsing embedded Yubico roots")
	}
	return pool
}

// checkHardwareAttestation accepts a new key only when its attestation
// certificate chains to roots, which proves the key was made by a vendor
// whose keys keep their private keys in hardware. The WebAuthn library then
// checks that this certificate signed the registration. Self attestation and
// no attestation, which phone and password-manager passkeys use, fail here.
func checkHardwareAttestation(att protocol.AttestationObject, roots *x509.CertPool) error {
	if att.Format != "packed" && att.Format != "fido-u2f" {
		return fmt.Errorf("this key gave %q attestation; register a hardware security key such as a YubiKey", att.Format)
	}
	raw, _ := att.AttStatement["x5c"].([]any)
	if len(raw) == 0 {
		return errors.New("this key didn't prove its make; register a hardware security key such as a YubiKey")
	}
	var chain []*x509.Certificate
	for _, c := range raw {
		der, ok := c.([]byte)
		if !ok {
			return errors.New("malformed attestation certificate")
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return fmt.Errorf("parsing attestation certificate: %w", err)
		}
		chain = append(chain, cert)
	}
	intermediates := x509.NewCertPool()
	for _, c := range chain[1:] {
		intermediates.AddCert(c)
	}
	// Attestation certificates outlive their validity periods by design, so
	// check the chain at a time inside the leaf's validity.
	_, err := chain[0].Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   chain[0].NotBefore,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil {
		return fmt.Errorf("this key isn't an allowed hardware security key: %w", err)
	}
	return nil
}
