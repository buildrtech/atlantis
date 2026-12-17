// Copyright 2025 The Atlantis Authors
// SPDX-License-Identifier: Apache-2.0

// Package verifiedhuman applies Terraform only after a verified human approves
// it with a hardware security key. Pull requests still plan as previews. Once a
// pull request merges, Atlantis plans the base branch for each project it
// touched and lists the result on its apply page, where someone clicks Apply
// and touches their key. The key signs that exact plan, and Atlantis applies
// only a plan file with the signed hash.
package verifiedhuman

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"hash/fnv"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

// approvalTTL is how long a started key approval stays valid.
const approvalTTL = 5 * time.Minute

// Runner plans and applies deployments with Atlantis's own machinery, and
// reports back to the merged pull requests.
type Runner interface {
	// Plan plans d.Ref for d's project in the working directory for
	// d.PullNum and records the plan file's hash.
	Plan(d Deployment) (PlanResult, error)
	// Apply applies d's recorded plan at d.Commit. It must refuse any plan
	// file whose hash isn't d.PlanHash.
	Apply(d Deployment) (string, error)
	// MayApply reports whether the GitHub login may apply, such as by
	// belonging to a team allowed to run apply.
	MayApply(repo, login string) (bool, error)
	// Comment posts on a pull request.
	Comment(repo string, pullNum int, body string) error
}

// PlanResult is the outcome of planning a deployment.
type PlanResult struct {
	Commit    string
	PlanHash  string
	Summary   string
	Output    string
	NoChanges bool
}

// ProjectRef names a project in a repo.
type ProjectRef struct {
	ProjectName string
	RepoRelDir  string
	Workspace   string
}

// Config configures the service.
type Config struct {
	// DataDir holds the key, approval, and deployment store.
	DataDir string
	// SiteURL is Atlantis's public URL. Its host is the WebAuthn relying
	// party, so keys registered here only sign for this host.
	SiteURL *url.URL
	// Users maps each signed-in email allowed to apply to its GitHub login.
	Users map[string]string
	// Admins are emails that may activate anyone's security key.
	Admins []string
	// ALBARN is the load balancer whose signed OIDC header names the user.
	ALBARN string
	// HardwareRoots are the attestation roots a new key must chain to.
	// When nil, NewService uses Yubico's FIDO roots.
	HardwareRoots *x509.CertPool
	// Runner plans and applies. Required.
	Runner Runner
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

// Service runs key enrollment, plans merged changes, and applies them once a
// key approves.
type Service struct {
	cfg      Config
	wa       *webauthn.WebAuthn
	store    *store
	identity func(*http.Request) (string, error)
	now      func() time.Time
	// wg tracks background plans and applies so tests and shutdown can wait.
	wg sync.WaitGroup

	// mu guards deployment state changes and ceremonies.
	mu         sync.Mutex
	ceremonies map[string]webauthn.SessionData
	approvals  map[string]pendingApproval
	// generation counts state changes per deployment, so a plan that
	// finishes after a newer merge or apply is discarded.
	generation map[string]int
	// mergedDuringApply holds pull requests merged while their project was
	// applying; the project plans again with them once the apply ends.
	mergedDuringApply map[string][]int
}

type pendingApproval struct {
	id       string
	expires  time.Time
	snapshot Deployment
	login    string
	session  webauthn.SessionData
}

// NewService opens the store and configures WebAuthn for cfg.SiteURL.
func NewService(cfg Config) (*Service, error) {
	if cfg.SiteURL == nil || cfg.SiteURL.Hostname() == "" {
		return nil, errors.New("verified human needs the Atlantis URL")
	}
	if len(cfg.Users) == 0 {
		return nil, errors.New("verified human needs at least one user")
	}
	if cfg.Runner == nil {
		return nil, errors.New("verified human needs a runner")
	}
	if cfg.HardwareRoots == nil {
		cfg.HardwareRoots = YubicoRoots()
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
		RPID:                  cfg.SiteURL.Hostname(),
		RPDisplayName:         "Atlantis",
		RPOrigins:             []string{cfg.SiteURL.Scheme + "://" + cfg.SiteURL.Host},
		AttestationPreference: protocol.PreferDirectAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			AuthenticatorAttachment: protocol.CrossPlatform,
			ResidentKey:             protocol.ResidentKeyRequirementDiscouraged,
			UserVerification:        protocol.VerificationRequired,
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
	s := &Service{
		cfg:               cfg,
		wa:                wa,
		store:             st,
		identity:          identity,
		now:               time.Now,
		ceremonies:        map[string]webauthn.SessionData{},
		approvals:         map[string]pendingApproval{},
		generation:        map[string]int{},
		mergedDuringApply: map[string][]int{},
	}
	// A restart interrupts plans and applies. Plans start again; an
	// interrupted apply is marked failed, since only Terraform state shows
	// how far it got.
	deps, err := st.deployments()
	if err != nil {
		st.close() // nolint: errcheck
		return nil, err
	}
	for _, d := range deps {
		switch d.State {
		case StatePlanning:
			s.startPlan(d)
		case StateApplying:
			d.State = StateApplyFailed
			d.Output = "Atlantis restarted during this apply. Check the project's Terraform state, then plan again."
			d.UpdatedAt = s.now()
			if err := st.putDeployment(d); err != nil {
				st.close() // nolint: errcheck
				return nil, err
			}
		}
	}
	return s, nil
}

// Close waits for background work and closes the store.
func (s *Service) Close() error {
	s.wg.Wait()
	return s.store.close()
}

// ApplyPageURL is the page that lists deployments waiting to be applied.
func (s *Service) ApplyPageURL() string {
	return s.siteURL("/verified-human/apply")
}

// Merged records that a pull request merged into ref and changed projects,
// and plans ref for each of them.
func (s *Service) Merged(repo, ref string, pullNum int, projects []ProjectRef) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range projects {
		id := DeploymentID(repo, ref, p.RepoRelDir, p.Workspace, p.ProjectName)
		d, found, err := s.store.deployment(id)
		if err != nil {
			return err
		}
		if !found {
			d = Deployment{Repo: repo, Ref: ref, ProjectName: p.ProjectName, RepoRelDir: p.RepoRelDir, Workspace: p.Workspace, PullNum: workingPullNum(id)}
		}
		if d.State == StateApplying {
			// Plan again once the running apply finishes.
			if !slices.Contains(s.mergedDuringApply[id], pullNum) {
				s.mergedDuringApply[id] = append(s.mergedDuringApply[id], pullNum)
			}
			continue
		}
		if d.State == StateApplied || d.State == StateNoChanges {
			d.MergedPulls = nil
		}
		if !slices.Contains(d.MergedPulls, pullNum) {
			d.MergedPulls = append(d.MergedPulls, pullNum)
		}
		if err := s.queuePlanLocked(d); err != nil {
			return err
		}
	}
	return nil
}

// queuePlanLocked marks d as planning and plans it in the background.
func (s *Service) queuePlanLocked(d Deployment) error {
	d.State, d.Commit, d.PlanHash, d.PlanSummary, d.PlanOutput, d.Output = StatePlanning, "", "", "", "", ""
	d.UpdatedAt = s.now()
	s.generation[d.ID()]++
	if err := s.store.putDeployment(d); err != nil {
		return err
	}
	s.startPlan(d)
	return nil
}

func (s *Service) startPlan(d Deployment) {
	gen := s.generation[d.ID()]
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		res, err := s.cfg.Runner.Plan(d)
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.generation[d.ID()] != gen {
			return
		}
		cur, found, lerr := s.store.deployment(d.ID())
		if lerr != nil || !found || cur.State != StatePlanning {
			return
		}
		cur.UpdatedAt = s.now()
		switch {
		case err != nil:
			cur.State, cur.Output = StatePlanFailed, err.Error()
		case res.NoChanges:
			cur.State, cur.Commit, cur.PlanSummary, cur.PlanOutput = StateNoChanges, res.Commit, res.Summary, res.Output
		case res.PlanHash == "":
			cur.State, cur.Output = StatePlanFailed, "the plan left no plan file to apply"
		default:
			cur.State, cur.Commit, cur.PlanHash, cur.PlanSummary, cur.PlanOutput = StatePlanned, res.Commit, res.PlanHash, res.Summary, res.Output
		}
		s.store.putDeployment(cur) // nolint: errcheck
	}()
}

// planAgain plans a deployment again at the current tip of its branch.
func (s *Service) planAgain(email, id string) error {
	if _, err := s.loginMayApply(email, id); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d, found, err := s.store.deployment(id)
	if err != nil {
		return err
	}
	if !found {
		return errNotFound
	}
	if d.State == StateApplying || d.State == StatePlanning {
		return errors.New("wait for the current plan or apply to finish")
	}
	return s.queuePlanLocked(d)
}

// loginMayApply returns the GitHub login of email when it may apply the
// deployment's repo.
func (s *Service) loginMayApply(email, id string) (string, error) {
	login, ok := s.cfg.Users[email]
	if !ok {
		return "", fmt.Errorf("%w: %s isn't linked to a GitHub login", errForbidden, email)
	}
	d, found, err := s.store.deployment(id)
	if err != nil {
		return "", err
	}
	if !found {
		return "", errNotFound
	}
	allowed, err := s.cfg.Runner.MayApply(d.Repo, login)
	if err != nil {
		return "", fmt.Errorf("checking whether @%s may apply: %w", login, err)
	}
	if !allowed {
		return "", fmt.Errorf("%w: @%s isn't in a team allowed to apply %s", errForbidden, login, d.Repo)
	}
	return login, nil
}

// beginApply starts the key ceremony for applying a deployment's current
// plan. The challenge commits to that plan.
func (s *Service) beginApply(email, id string) (*protocol.CredentialAssertion, error) {
	login, err := s.loginMayApply(email, id)
	if err != nil {
		return nil, err
	}
	keys, err := s.activeKeys(email)
	if err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, errors.New("you have no active security key; register one and have it activated")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d, _, err := s.store.deployment(id)
	if err != nil {
		return nil, err
	}
	if d.State != StatePlanned {
		return nil, errors.New("this project has no plan waiting to be applied")
	}
	approvalID, err := randomID()
	if err != nil {
		return nil, err
	}
	expires := s.now().Add(approvalTTL).Truncate(time.Second)
	assertion, session, err := s.wa.BeginLogin(waUser{email: email, keys: keys},
		webauthn.WithChallenge(approvalChallenge(d, login, approvalID, expires)),
		webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return nil, fmt.Errorf("starting key approval: %w", err)
	}
	s.approvals[email+":"+id] = pendingApproval{id: approvalID, expires: expires, snapshot: d, login: login, session: *session}
	return assertion, nil
}

// finishApply verifies the key's signature over the plan and starts the
// apply. It refuses when the plan changed after the ceremony began.
func (s *Service) finishApply(email, id string, body []byte) error {
	if _, err := s.loginMayApply(email, id); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.approvals[email+":"+id]
	delete(s.approvals, email+":"+id)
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
	d, _, err := s.store.deployment(id)
	if err != nil {
		return err
	}
	if d.State != StatePlanned || d.Commit != p.snapshot.Commit || d.PlanHash != p.snapshot.PlanHash {
		return errors.New("the plan changed while you approved it; review the new plan and click Apply again")
	}
	rec := ApprovalRecord{
		ID:         p.id,
		Deployment: d,
		Login:      p.login,
		Expires:    p.expires,
		Challenge:  approvalChallenge(d, p.login, p.id, p.expires),
		KeyID:      key.ID(),
		KeyName:    key.Name,
		ApprovedBy: email,
		ApprovedAt: s.now(),
		Assertion:  body,
	}
	if err := s.store.putApproval(rec); err != nil {
		return err
	}
	d.State, d.AppliedBy, d.ApprovalID, d.Output, d.UpdatedAt = StateApplying, p.login, p.id, "", s.now()
	s.generation[id]++
	if err := s.store.putDeployment(d); err != nil {
		return err
	}
	s.wg.Add(1)
	go s.runApply(d, key.Name)
	return nil
}

func (s *Service) runApply(d Deployment, keyName string) {
	defer s.wg.Done()
	out, err := s.cfg.Runner.Apply(d)
	s.mu.Lock()
	cur, _, _ := s.store.deployment(d.ID())
	cur.Output, cur.UpdatedAt = out, s.now()
	if err != nil {
		cur.State = StateApplyFailed
		if out == "" {
			cur.Output = err.Error()
		} else {
			cur.Output = err.Error() + "\n" + out
		}
	} else {
		cur.State = StateApplied
	}
	s.generation[cur.ID()]++
	s.store.putDeployment(cur) // nolint: errcheck
	if pulls, ok := s.mergedDuringApply[cur.ID()]; ok {
		delete(s.mergedDuringApply, cur.ID())
		if cur.State == StateApplied {
			cur.MergedPulls = nil
		}
		for _, p := range pulls {
			if !slices.Contains(cur.MergedPulls, p) {
				cur.MergedPulls = append(cur.MergedPulls, p)
			}
		}
		s.queuePlanLocked(cur) // nolint: errcheck
	}
	s.mu.Unlock()

	name := cur.ProjectName
	if name == "" {
		name = cur.RepoRelDir
	}
	var msg string
	if err != nil {
		msg = fmt.Sprintf("**Apply of `%s` failed.** @%s applied commit `%s` with security key *%s*. Details: %s", name, d.AppliedBy, shortSHA(d.Commit), keyName, s.siteURL("/verified-human/apply/"+d.ID()))
	} else {
		msg = fmt.Sprintf("**Applied `%s`.** @%s applied commit `%s` (%s) with security key *%s*.", name, d.AppliedBy, shortSHA(d.Commit), d.PlanSummary, keyName)
	}
	for _, pull := range d.MergedPulls {
		s.cfg.Runner.Comment(d.Repo, pull, msg) // nolint: errcheck
	}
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

// workingPullNum is the negative pull number whose working directory holds
// a deployment's plan. Negative numbers never collide with pull requests.
func workingPullNum(id string) int {
	h := fnv.New32a()
	h.Write([]byte(id)) // nolint: errcheck
	return -int(h.Sum32()&0x3fffffff) - 1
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
