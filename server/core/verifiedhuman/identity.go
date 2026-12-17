// Copyright 2025 The Atlantis Authors
// SPDX-License-Identifier: Apache-2.0

package verifiedhuman

import (
	"crypto/ecdsa"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// albIdentity reads the signed-in user's email from the x-amzn-oidc-data
// header that an AWS Application Load Balancer adds after OIDC sign-in. It
// checks the header's ES256 signature against the ALB's regional public key
// and requires the token's signer to be the configured load balancer, so a
// request that reached Atlantis some other way can't claim an identity.
type albIdentity struct {
	albARN    string
	keyURL    string // public key base URL, ending in "/"
	client    *http.Client
	mu        sync.Mutex
	keysByKID map[string]*ecdsa.PublicKey
}

func newALBIdentity(albARN string) (*albIdentity, error) {
	parts := strings.Split(albARN, ":")
	if len(parts) < 6 || parts[0] != "arn" || parts[2] != "elasticloadbalancing" || parts[3] == "" {
		return nil, fmt.Errorf("%q is not a load balancer ARN", albARN)
	}
	return &albIdentity{
		albARN:    albARN,
		keyURL:    fmt.Sprintf("https://public-keys.auth.elb.%s.amazonaws.com/", parts[3]),
		client:    &http.Client{Timeout: 10 * time.Second},
		keysByKID: map[string]*ecdsa.PublicKey{},
	}, nil
}

var errNoIdentity = errors.New("no signed-in identity on request")

func (a *albIdentity) email(r *http.Request) (string, error) {
	raw := r.Header.Get("x-amzn-oidc-data")
	if raw == "" {
		return "", errNoIdentity
	}
	claims := jwt.MapClaims{}
	_, err := jwt.NewParser(
		jwt.WithValidMethods([]string{"ES256"}),
		jwt.WithExpirationRequired(),
		// ALB pads the token's base64 segments.
		jwt.WithPaddingAllowed(),
	).ParseWithClaims(raw, claims, func(t *jwt.Token) (any, error) {
		if signer, _ := t.Header["signer"].(string); signer != a.albARN {
			return nil, fmt.Errorf("token signed by %q, not the configured load balancer", signer)
		}
		kid, _ := t.Header["kid"].(string)
		return a.publicKey(kid)
	})
	if err != nil {
		return "", fmt.Errorf("verifying load balancer identity: %w", err)
	}
	email, _ := claims["email"].(string)
	if email == "" {
		return "", errors.New("load balancer identity has no email claim")
	}
	return strings.ToLower(email), nil
}

func (a *albIdentity) publicKey(kid string) (*ecdsa.PublicKey, error) {
	if kid == "" || url.PathEscape(kid) != kid {
		return nil, fmt.Errorf("invalid key ID %q", kid)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if k, ok := a.keysByKID[kid]; ok {
		return k, nil
	}
	resp, err := a.client.Get(a.keyURL + kid)
	if err != nil {
		return nil, fmt.Errorf("fetching load balancer public key: %w", err)
	}
	defer resp.Body.Close() // nolint: errcheck
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetching load balancer public key: status %d", resp.StatusCode)
	}
	pem, err := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	if err != nil {
		return nil, fmt.Errorf("reading load balancer public key: %w", err)
	}
	k, err := jwt.ParseECPublicKeyFromPEM(pem)
	if err != nil {
		return nil, fmt.Errorf("parsing load balancer public key: %w", err)
	}
	a.keysByKID[kid] = k
	return k, nil
}
