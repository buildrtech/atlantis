// Copyright 2025 The Atlantis Authors
// SPDX-License-Identifier: Apache-2.0

// Package verifiedhuman makes every apply come from a person who approves it
// with a passkey. Pull requests plan as usual. Each one has an apply page,
// behind the load balancer's Google sign-in, where someone in a team allowed
// to apply clicks Apply and confirms with their passkey. The passkey signs the
// pull request's head commit and each project's plan hash, and Atlantis then
// applies only those plan files and merges the pull request, so its
// infrastructure and code land together.
package verifiedhuman

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

// approvalTTL is how long a started passkey approval stays valid.
const approvalTTL = 5 * time.Minute

// Runner reads pull requests and applies them with Atlantis's own machinery.
type Runner interface {
	// Pull returns a pull request's head and the plans Atlantis recorded.
	Pull(repo string, num int) (Pull, error)
	// PendingPulls lists open pull requests that hold plans.
	PendingPulls() ([]PullRef, error)
	// MayApply reports whether the GitHub login may apply in repo, such as
	// by belonging to a team allowed to run apply.
	MayApply(repo, login string) (bool, error)
	// Apply runs Atlantis's apply for the pull request as login. Atlantis
	// applies only plan files whose hashes the approval lists, at the
	// approval's head commit, and merges the pull request once every project
	// applies.
	Apply(repo string, num int, login string, approval Approval) error
}

// PullRef names a pull request.
type PullRef struct {
	Repo string
	Num  int
}

// Pull is a pull request and its recorded plans.
type Pull struct {
	Repo       string
	Num        int
	Title      string
	URL        string
	Author     string
	HeadCommit string
	Open       bool
	Merged     bool
	Projects   []Project
	// Blocker says why the pull request can't be applied yet, or is empty.
	Blocker string
}

// Project is one project's recorded plan in a pull request.
type Project struct {
	ProjectName string
	RepoRelDir  string
	Workspace   string
	// Status is Atlantis's plan status, such as "planned" or "applied".
	Status   string
	PlanHash string
	Summary  string
	// Pending is true when apply will run this project's plan file.
	Pending bool
}

// Name is how pages show the project.
func (p Project) Name() string {
	if p.ProjectName != "" {
		return p.ProjectName
	}
	return p.RepoRelDir
}

// Approval is what a passkey approved: the head commit and the plan hash of
// each pending project.
type Approval struct {
	HeadCommit string
	Projects   []Project
}

// Config configures the service.
type Config struct {
	// DataDir holds the passkey, link, and approval store.
	DataDir string
	// SiteURL is Atlantis's public URL. Its host is the WebAuthn relying
	// party, so passkeys registered here only sign for this host.
	SiteURL *url.URL
	// ALBARN is the load balancer whose signed OIDC header names the user.
	ALBARN string
	// GitHubClientID and GitHubClientSecret are a GitHub App's or OAuth
	// app's credentials, used to learn each person's GitHub login.
	GitHubClientID     string
	GitHubClientSecret string
	// GitHubURL and GitHubAPIURL default to github.com's.
	GitHubURL    string
	GitHubAPIURL string
	// Runner reads and applies pull requests. Required.
	Runner Runner
	// Identity overrides how a request's signed-in email is read. Tests use
	// it in place of ALBARN.
	Identity func(*http.Request) (string, error)
}

// Service runs passkey enrollment and key-approved applies.
type Service struct {
	cfg      Config
	wa       *webauthn.WebAuthn
	store    *store
	identity func(*http.Request) (string, error)
	now      func() time.Time
	client   *http.Client
	// wg tracks background applies so tests and shutdown can wait.
	wg sync.WaitGroup

	mu         sync.Mutex
	ceremonies map[string]webauthn.SessionData
	approvals  map[string]pendingApproval
	// oauthStates maps a GitHub sign-in's state to the email that began it.
	oauthStates map[string]oauthState
	// applying holds pull requests with an apply running, and lastError the
	// error of each pull request's last apply.
	applying  map[PullRef]string
	lastError map[PullRef]string
}

type pendingApproval struct {
	id       string
	expires  time.Time
	approval Approval
	login    string
	session  webauthn.SessionData
}

// NewService opens the store and configures WebAuthn for cfg.SiteURL.
func NewService(cfg Config) (*Service, error) {
	if cfg.SiteURL == nil || cfg.SiteURL.Hostname() == "" {
		return nil, errors.New("verified human needs the Atlantis URL")
	}
	if cfg.Runner == nil {
		return nil, errors.New("verified human needs a runner")
	}
	if cfg.GitHubClientID == "" || cfg.GitHubClientSecret == "" {
		return nil, errors.New("verified human needs a GitHub client ID and secret")
	}
	if cfg.GitHubURL == "" {
		cfg.GitHubURL = "https://github.com"
	}
	if cfg.GitHubAPIURL == "" {
		cfg.GitHubAPIURL = "https://api.github.com"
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
		// Any passkey counts: a laptop's, a phone's, or a security key. Each
		// must verify the person with a PIN or biometric.
		AttestationPreference: protocol.PreferNoAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementPreferred,
			UserVerification: protocol.VerificationRequired,
		},
		Timeouts: webauthn.TimeoutsConfig{
			Login:        webauthn.TimeoutConfig{Enforce: true, Timeout: approvalTTL, TimeoutUVD: approvalTTL},
			Registration: webauthn.TimeoutConfig{Enforce: true, Timeout: approvalTTL, TimeoutUVD: approvalTTL},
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
		cfg:         cfg,
		wa:          wa,
		store:       st,
		identity:    identity,
		now:         time.Now,
		client:      &http.Client{Timeout: 15 * time.Second},
		ceremonies:  map[string]webauthn.SessionData{},
		approvals:   map[string]pendingApproval{},
		oauthStates: map[string]oauthState{},
		applying:    map[PullRef]string{},
		lastError:   map[PullRef]string{},
	}, nil
}

// Close waits for running applies and closes the store.
func (s *Service) Close() error {
	s.wg.Wait()
	return s.store.close()
}

// ApplyPageURL is a pull request's apply page.
func (s *Service) ApplyPageURL(repo string, num int) string {
	return s.siteURL(applyPath(repo, num))
}

func applyPath(repo string, num int) string {
	return "/verified-human/apply/" + repo + "/" + strconv.Itoa(num)
}

// loginMayApply returns the linked GitHub login of email when it may apply in
// repo.
func (s *Service) loginMayApply(email, repo string) (string, error) {
	link, found, err := s.store.link(email)
	if err != nil {
		return "", err
	}
	if !found {
		return "", fmt.Errorf("%w: sign in with GitHub on the passkeys page first", errForbidden)
	}
	allowed, err := s.cfg.Runner.MayApply(repo, link.Login)
	if err != nil {
		return "", fmt.Errorf("checking whether @%s may apply: %w", link.Login, err)
	}
	if !allowed {
		return "", fmt.Errorf("%w: @%s isn't in a team allowed to apply %s", errForbidden, link.Login, repo)
	}
	return link.Login, nil
}

// approvalOf is what applying p now would approve.
func approvalOf(p Pull) (Approval, error) {
	if p.Blocker != "" {
		return Approval{}, errors.New(p.Blocker)
	}
	a := Approval{HeadCommit: p.HeadCommit}
	for _, proj := range p.Projects {
		if proj.Pending {
			a.Projects = append(a.Projects, proj)
		}
	}
	if len(a.Projects) == 0 {
		return Approval{}, errors.New("this pull request has no plans waiting to be applied")
	}
	return a, nil
}

func (a Approval) equal(b Approval) bool {
	if a.HeadCommit != b.HeadCommit || len(a.Projects) != len(b.Projects) {
		return false
	}
	for i := range a.Projects {
		x, y := a.Projects[i], b.Projects[i]
		if x.RepoRelDir != y.RepoRelDir || x.Workspace != y.Workspace || x.ProjectName != y.ProjectName || x.PlanHash != y.PlanHash {
			return false
		}
	}
	return true
}

// beginApply starts the passkey ceremony for applying a pull request's
// current plans. The challenge commits to them.
func (s *Service) beginApply(email string, ref PullRef) (*protocol.CredentialAssertion, error) {
	login, err := s.loginMayApply(email, ref.Repo)
	if err != nil {
		return nil, err
	}
	keys, err := s.keysOwnedBy(email)
	if err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, errors.New("you have no passkey; add one on the passkeys page")
	}
	p, err := s.cfg.Runner.Pull(ref.Repo, ref.Num)
	if err != nil {
		return nil, err
	}
	approval, err := approvalOf(p)
	if err != nil {
		return nil, err
	}
	approvalID, err := randomID()
	if err != nil {
		return nil, err
	}
	expires := s.now().Add(approvalTTL).Truncate(time.Second)
	assertion, session, err := s.wa.BeginLogin(waUser{email: email, keys: keys},
		webauthn.WithChallenge(approvalChallenge(ref, approval, login, approvalID, expires)),
		webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return nil, fmt.Errorf("starting passkey approval: %w", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.approvals[approvalKey(email, ref)] = pendingApproval{id: approvalID, expires: expires, approval: approval, login: login, session: *session}
	return assertion, nil
}

// finishApply verifies the passkey's signature and starts the apply. It
// refuses when the pull request or its plans changed during the ceremony.
func (s *Service) finishApply(email string, ref PullRef, body []byte) error {
	s.mu.Lock()
	p, ok := s.approvals[approvalKey(email, ref)]
	delete(s.approvals, approvalKey(email, ref))
	s.mu.Unlock()
	if !ok {
		return errors.New("approval wasn't started")
	}
	if !s.now().Before(p.expires) {
		return errors.New("approval expired; click Apply again")
	}
	key, err := s.verifyAssertion(email, p.session, body)
	if err != nil {
		return err
	}
	login, err := s.loginMayApply(email, ref.Repo)
	if err != nil {
		return err
	}
	if login != p.login {
		return errors.New("your GitHub sign-in changed during the approval; click Apply again")
	}
	cur, err := s.cfg.Runner.Pull(ref.Repo, ref.Num)
	if err != nil {
		return err
	}
	if now, err := approvalOf(cur); err != nil || !now.equal(p.approval) {
		return errors.New("the plans changed while you approved them; review them and click Apply again")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if by, busy := s.applying[ref]; busy {
		return fmt.Errorf("@%s is already applying this pull request", by)
	}
	rec := ApprovalRecord{
		ID:         p.id,
		Repo:       ref.Repo,
		PullNum:    ref.Num,
		Approval:   p.approval,
		Login:      p.login,
		Expires:    p.expires,
		Challenge:  approvalChallenge(ref, p.approval, p.login, p.id, p.expires),
		KeyID:      key.ID(),
		KeyName:    key.Name,
		ApprovedBy: email,
		ApprovedAt: s.now(),
		Assertion:  body,
	}
	if err := s.store.putApproval(rec); err != nil {
		return err
	}
	s.applying[ref] = p.login
	delete(s.lastError, ref)
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		err := s.cfg.Runner.Apply(ref.Repo, ref.Num, p.login, p.approval)
		s.mu.Lock()
		defer s.mu.Unlock()
		delete(s.applying, ref)
		if err != nil {
			s.lastError[ref] = err.Error()
		}
	}()
	return nil
}

// approvalChallenge is the WebAuthn challenge for applying a pull request: it
// commits to the pull request, its head commit, every pending project's plan
// hash, the person applying, and this approval's ID and deadline, so a
// signature approves these plans once.
func approvalChallenge(ref PullRef, a Approval, login, id string, expires time.Time) []byte {
	h := sha256.New()
	field := func(s string) {
		fmt.Fprintf(h, "%d:%s\n", len(s), s)
	}
	field("atlantis-verified-human-apply/v2")
	field(ref.Repo)
	field(strconv.Itoa(ref.Num))
	field(a.HeadCommit)
	for _, p := range a.Projects {
		field(p.RepoRelDir)
		field(p.Workspace)
		field(p.ProjectName)
		field(p.PlanHash)
	}
	field(strings.ToLower(login))
	field(id)
	field(expires.UTC().Format(time.RFC3339))
	return h.Sum(nil)
}

func approvalKey(email string, ref PullRef) string {
	return email + "\x00" + ref.Repo + "\x00" + strconv.Itoa(ref.Num)
}

// verifyAssertion checks a passkey assertion against the session, requires
// user verification, and records the passkey's new signature counter.
func (s *Service) verifyAssertion(email string, session webauthn.SessionData, body []byte) (Key, error) {
	keys, err := s.keysOwnedBy(email)
	if err != nil {
		return Key{}, err
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(body)
	if err != nil {
		return Key{}, fmt.Errorf("parsing passkey response: %w", err)
	}
	cred, err := s.wa.ValidateLogin(waUser{email: email, keys: keys}, session, parsed)
	if err != nil {
		return Key{}, fmt.Errorf("verifying passkey response: %w", err)
	}
	if cred.Authenticator.CloneWarning {
		return Key{}, errors.New("the passkey's signature counter went backwards, which suggests it was cloned")
	}
	for _, k := range keys {
		if k.ID() == base64.RawURLEncoding.EncodeToString(cred.ID) {
			k.Credential.Authenticator = cred.Authenticator
			k.Credential.Flags = cred.Flags
			return k, s.store.putKey(k)
		}
	}
	return Key{}, errors.New("passkey not found")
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

// waUser is a WebAuthn account: one signed-in email and its passkeys.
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
