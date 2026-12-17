// Copyright 2025 The Atlantis Authors
// SPDX-License-Identifier: Apache-2.0

package verifiedhuman

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

// DefaultApprovalTTL is how long an apply waits for its key approval.
const DefaultApprovalTTL = 15 * time.Minute

// Config configures the verified_human service.
type Config struct {
	// DataDir holds the key and approval store.
	DataDir string
	// SiteURL is Atlantis's public URL. Its host is the WebAuthn relying
	// party, so keys registered here only sign for this host.
	SiteURL *url.URL
	// Users maps each signed-in email allowed to approve applies to its
	// GitHub login.
	Users map[string]string
	// Admins are emails that may activate anyone's key.
	Admins []string
	// ALBARN is the load balancer whose signed OIDC header names the user.
	ALBARN string
	// ApprovalTTL defaults to DefaultApprovalTTL.
	ApprovalTTL time.Duration
	// Identity overrides how a request's signed-in email is read. Tests use
	// it in place of ALBARN.
	Identity func(*http.Request) (string, error)
}

// ParseUsers parses "email:github-login" pairs separated by commas.
func ParseUsers(s string) (map[string]string, error) {
	users := map[string]string{}
	for pair := range strings.SplitSeq(s, ",") {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		email, login, ok := strings.Cut(pair, ":")
		email, login = strings.ToLower(strings.TrimSpace(email)), strings.TrimSpace(login)
		if !ok || !strings.Contains(email, "@") || login == "" {
			return nil, fmt.Errorf("%q is not an email:github-login pair", pair)
		}
		users[email] = login
	}
	return users, nil
}

// Service runs key enrollment and holds applies until their key approval.
type Service struct {
	cfg      Config
	wa       *webauthn.WebAuthn
	store    *store
	identity func(*http.Request) (string, error)
	now      func() time.Time

	mu         sync.Mutex
	pending    map[string]*Pending
	ceremonies map[string]webauthn.SessionData
}

// NewService opens the key store and configures WebAuthn for cfg.SiteURL.
func NewService(cfg Config) (*Service, error) {
	if cfg.SiteURL == nil || cfg.SiteURL.Hostname() == "" {
		return nil, errors.New("verified human needs the Atlantis URL")
	}
	if len(cfg.Users) == 0 {
		return nil, errors.New("verified human needs at least one user")
	}
	if cfg.ApprovalTTL == 0 {
		cfg.ApprovalTTL = DefaultApprovalTTL
	}
	for i := range cfg.Admins {
		cfg.Admins[i] = strings.ToLower(strings.TrimSpace(cfg.Admins[i]))
	}
	identity := cfg.Identity
	if identity == nil {
		alb, err := newALBIdentity(cfg.ALBARN)
		if err != nil {
			return nil, fmt.Errorf("verified human identity: %w", err)
		}
		identity = alb.email
	}
	wa, err := webauthn.New(&webauthn.Config{
		RPID:          cfg.SiteURL.Hostname(),
		RPDisplayName: "Atlantis",
		RPOrigins:     []string{cfg.SiteURL.Scheme + "://" + cfg.SiteURL.Host},
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementPreferred,
			UserVerification: protocol.VerificationRequired,
		},
		Timeouts: webauthn.TimeoutsConfig{
			Login:        webauthn.TimeoutConfig{Enforce: true, Timeout: 5 * time.Minute, TimeoutUVD: 5 * time.Minute},
			Registration: webauthn.TimeoutConfig{Enforce: true, Timeout: 5 * time.Minute, TimeoutUVD: 5 * time.Minute},
		},
	})
	if err != nil {
		return nil, fmt.Errorf("configuring webauthn: %w", err)
	}
	st, err := openStore(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	return &Service{
		cfg:        cfg,
		wa:         wa,
		store:      st,
		identity:   identity,
		now:        time.Now,
		pending:    map[string]*Pending{},
		ceremonies: map[string]webauthn.SessionData{},
	}, nil
}

// Close closes the key store.
func (s *Service) Close() error {
	return s.store.close()
}

// Pending is an apply waiting for its key approval.
type Pending struct {
	ID      string
	URL     string
	Expires time.Time

	req     Request
	digest  []byte
	session *webauthn.SessionData
	done    chan ApprovalRecord
	svc     *Service
}

// ErrExpired means no approval arrived before the deadline.
var ErrExpired = errors.New("approval expired")

// Begin registers an apply that needs a key approval. It fails when the
// commenter can't approve anything: no email maps to their GitHub login, or
// none of their keys is active.
func (s *Service) Begin(req Request) (*Pending, error) {
	email := s.emailForLogin(req.User)
	if email == "" {
		return nil, fmt.Errorf("@%s isn't set up to approve applies with a security key. An Atlantis admin needs to add them to --verified-human-users.", req.User)
	}
	keys, err := s.activeKeys(email)
	if err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("@%s has no active security key. Register one at %s and have it activated.", req.User, s.siteURL("/verified-human/keys"))
	}
	id, err := randomID()
	if err != nil {
		return nil, err
	}
	p := &Pending{
		ID:      id,
		URL:     s.siteURL("/verified-human/approve/" + id),
		Expires: s.now().Add(s.cfg.ApprovalTTL).Truncate(time.Second),
		req:     req,
		digest:  req.Digest(),
		done:    make(chan ApprovalRecord, 1),
		svc:     s,
	}
	s.mu.Lock()
	s.pending[id] = p
	s.mu.Unlock()
	return p, nil
}

// Wait blocks until the commenter approves with their key or the approval
// expires.
func (p *Pending) Wait() (ApprovalRecord, error) {
	timer := time.NewTimer(time.Until(p.Expires))
	defer timer.Stop()
	select {
	case rec := <-p.done:
		return rec, nil
	case <-timer.C:
		p.svc.mu.Lock()
		delete(p.svc.pending, p.ID)
		p.svc.mu.Unlock()
		// An approval that finished just before the deadline still counts.
		select {
		case rec := <-p.done:
			return rec, nil
		default:
			return ApprovalRecord{}, ErrExpired
		}
	}
}

// beginApproval starts the key ceremony for a pending apply. The challenge
// commits to the plans, so the signature approves exactly them.
func (s *Service) beginApproval(email, id string) (*protocol.CredentialAssertion, error) {
	s.mu.Lock()
	p := s.pending[id]
	s.mu.Unlock()
	if p == nil {
		return nil, errNotFound
	}
	if !s.mayApprove(email, p.req) {
		return nil, errForbidden
	}
	keys, err := s.activeKeys(email)
	if err != nil {
		return nil, err
	}
	assertion, session, err := s.wa.BeginLogin(waUser{email: email, keys: keys},
		webauthn.WithChallenge(approvalChallenge(p.digest, p.ID, p.Expires)),
		webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return nil, fmt.Errorf("starting key approval: %w", err)
	}
	s.mu.Lock()
	p.session = session
	s.mu.Unlock()
	return assertion, nil
}

// finishApproval verifies the signed assertion and releases the waiting
// apply. Each pending apply can be approved once.
func (s *Service) finishApproval(email, id string, body []byte) (ApprovalRecord, error) {
	s.mu.Lock()
	p := s.pending[id]
	var session *webauthn.SessionData
	if p != nil {
		session = p.session
	}
	s.mu.Unlock()
	if p == nil {
		return ApprovalRecord{}, errNotFound
	}
	if !s.mayApprove(email, p.req) {
		return ApprovalRecord{}, errForbidden
	}
	if session == nil {
		return ApprovalRecord{}, errors.New("approval wasn't started")
	}
	key, err := s.verifyAssertion(email, *session, body)
	if err != nil {
		return ApprovalRecord{}, err
	}
	rec := ApprovalRecord{
		ID:         p.ID,
		Request:    p.req,
		Digest:     p.digest,
		Challenge:  approvalChallenge(p.digest, p.ID, p.Expires),
		KeyID:      key.ID(),
		KeyName:    key.Name,
		ApprovedBy: email,
		ApprovedAt: s.now(),
		Assertion:  body,
	}
	s.mu.Lock()
	if s.pending[id] != p || !s.now().Before(p.Expires) {
		s.mu.Unlock()
		return ApprovalRecord{}, errNotFound
	}
	delete(s.pending, id)
	s.mu.Unlock()
	if err := s.store.putApproval(rec); err != nil {
		return ApprovalRecord{}, err
	}
	p.done <- rec
	return rec, nil
}

// verifyAssertion checks a key assertion against the session, requires user
// verification, and records the key's new signature counter.
func (s *Service) verifyAssertion(email string, session webauthn.SessionData, body []byte) (Key, error) {
	keys, err := s.activeKeys(email)
	if err != nil {
		return Key{}, err
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(body)
	if err != nil {
		return Key{}, fmt.Errorf("parsing key response: %w", err)
	}
	cred, err := s.wa.ValidateLogin(waUser{email: email, keys: keys}, session, parsed)
	if err != nil {
		return Key{}, fmt.Errorf("verifying key response: %w", err)
	}
	if cred.Authenticator.CloneWarning {
		return Key{}, errors.New("the key's signature counter went backwards, which suggests it was cloned")
	}
	for _, k := range keys {
		if k.ID() == base64.RawURLEncoding.EncodeToString(cred.ID) {
			k.Credential.Authenticator = cred.Authenticator
			k.Credential.Flags = cred.Flags
			return k, s.store.putKey(k)
		}
	}
	return Key{}, errors.New("key not found")
}

// mayApprove reports whether the signed-in email belongs to the commenter.
func (s *Service) mayApprove(email string, req Request) bool {
	login, ok := s.cfg.Users[email]
	return ok && strings.EqualFold(login, req.User)
}

func (s *Service) emailForLogin(login string) string {
	for email, l := range s.cfg.Users {
		if strings.EqualFold(l, login) {
			return email
		}
	}
	return ""
}

func (s *Service) isAdmin(email string) bool {
	return slices.Contains(s.cfg.Admins, email)
}

func (s *Service) mayEnroll(email string) bool {
	_, ok := s.cfg.Users[email]
	return ok || s.isAdmin(email)
}

func (s *Service) activeKeys(email string) ([]Key, error) {
	all, err := s.store.keys()
	if err != nil {
		return nil, err
	}
	var keys []Key
	for _, k := range all {
		if k.Owner == email && k.Active {
			keys = append(keys, k)
		}
	}
	return keys, nil
}

func (s *Service) siteURL(path string) string {
	u := *s.cfg.SiteURL
	u.Path = strings.TrimSuffix(u.Path, "/") + path
	return u.String()
}

func randomID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generating ID: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// waUser is a WebAuthn account: one signed-in email and its keys.
type waUser struct {
	email string
	keys  []Key
}

func (u waUser) WebAuthnID() []byte {
	sum := sha256.Sum256([]byte("atlantis-verified-human:" + u.email))
	return sum[:]
}
func (u waUser) WebAuthnName() string        { return u.email }
func (u waUser) WebAuthnDisplayName() string { return u.email }
func (u waUser) WebAuthnCredentials() []webauthn.Credential {
	creds := make([]webauthn.Credential, len(u.keys))
	for i, k := range u.keys {
		creds[i] = k.Credential
	}
	return creds
}
