// Copyright 2025 The Atlantis Authors
// SPDX-License-Identifier: Apache-2.0

package verifiedhuman

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/gorilla/mux"
	bolt "go.etcd.io/bbolt"
)

const origin = "https://atlantis.example.com"

// softKey is a software authenticator that answers WebAuthn ceremonies the
// way a browser and security key would.
type softKey struct {
	priv    *ecdsa.PrivateKey
	id      []byte
	counter uint32
	noUV    bool // leave the user-verified flag unset
}

// newSoftKey makes a passkey that gives no attestation, as laptop and
// synced passkeys do.
func newSoftKey(t *testing.T) *softKey {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	id := make([]byte, 16)
	rand.Read(id) // nolint: errcheck
	return &softKey{priv: priv, id: id}
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func (k *softKey) authData(flags byte, attested []byte) []byte {
	rp := sha256.Sum256([]byte("atlantis.example.com"))
	k.counter++
	out := append(rp[:], flags)
	out = binary.BigEndian.AppendUint32(out, k.counter)
	return append(out, attested...)
}

func (k *softKey) flags(base byte) byte {
	if k.noUV {
		return base
	}
	return base | 0x04
}

func clientData(t *testing.T, typ, challenge string) []byte {
	b, err := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": origin, "crossOrigin": false})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func challengeOf(t *testing.T, options []byte) string {
	var opts struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(options, &opts); err != nil {
		t.Fatal(err)
	}
	return opts.PublicKey.Challenge
}

func sign(t *testing.T, key *ecdsa.PrivateKey, parts ...[]byte) []byte {
	digest := sha256.Sum256(bytes.Join(parts, nil))
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

// create answers navigator.credentials.create options.
func (k *softKey) create(t *testing.T, options []byte) []byte {
	pub := k.priv.PublicKey
	cose, _ := webauthncbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: pub.X.FillBytes(make([]byte, 32)), -3: pub.Y.FillBytes(make([]byte, 32))})
	attested := make([]byte, 16) // AAGUID
	attested = binary.BigEndian.AppendUint16(attested, uint16(len(k.id)))
	attested = append(append(attested, k.id...), cose...)
	cd := clientData(t, "webauthn.create", challengeOf(t, options))
	ad := k.authData(k.flags(0x41), attested)
	att, err := webauthncbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": ad})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]any{
		"id": b64(k.id), "rawId": b64(k.id), "type": "public-key",
		"response": map[string]any{"clientDataJSON": b64(cd), "attestationObject": b64(att)},
	})
	return body
}

// get answers navigator.credentials.get options.
func (k *softKey) get(t *testing.T, options []byte) []byte {
	cd := clientData(t, "webauthn.get", challengeOf(t, options))
	ad := k.authData(k.flags(0x01), nil)
	cdHash := sha256.Sum256(cd)
	body, _ := json.Marshal(map[string]any{
		"id": b64(k.id), "rawId": b64(k.id), "type": "public-key",
		"response": map[string]any{"clientDataJSON": b64(cd), "authenticatorData": b64(ad), "signature": b64(sign(t, k.priv, ad, cdHash[:]))},
	})
	return body
}

// fakeRunner serves one pull request whose plans tests can change.
type fakeRunner struct {
	mu      sync.Mutex
	pull    Pull
	teams   map[string]bool // logins allowed to apply
	applied []Approval
	login   string
	// applyGate, when set, holds applies until it is closed.
	applyGate chan struct{}
	applyErr  error
}

func (f *fakeRunner) Pull(repo string, num int) (Pull, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if repo != f.pull.Repo || num != f.pull.Num {
		return Pull{}, errNotFound
	}
	p := f.pull
	p.Projects = slices.Clone(p.Projects)
	return p, nil
}

func (f *fakeRunner) PendingPulls() ([]PullRef, error) {
	return []PullRef{{f.pull.Repo, f.pull.Num}}, nil
}

func (f *fakeRunner) MayApply(_, login string) (bool, error) { return f.teams[login], nil }

func (f *fakeRunner) Apply(_ string, _ int, login string, a Approval) error {
	if f.applyGate != nil {
		<-f.applyGate
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.applied = append(f.applied, a)
	f.login = login
	return f.applyErr
}

func (f *fakeRunner) setPlanHash(i int, hash string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pull.Projects[i].PlanHash = hash
}

func newPull() Pull {
	return Pull{
		Repo: "buildrtech/forge", Num: 42, Title: "Add log bucket", Author: "mikeastock", HeadCommit: "c0ffee", Open: true,
		Projects: []Project{
			{ProjectName: "forge-prod", RepoRelDir: "infra/prod", Workspace: "default", Status: "planned", PlanHash: "hash-prod", Summary: "Plan: 1 to add, 0 to change, 0 to destroy.", Pending: true},
			{ProjectName: "forge-preview", RepoRelDir: "infra/preview", Workspace: "default", Status: "applied"},
			{ProjectName: "forge-dns", RepoRelDir: "infra/dns", Workspace: "default", Status: "planned", PlanHash: "hash-dns", Pending: true},
		},
	}
}

// fakeGitHub answers the OAuth code exchange and /user, signing each code in
// as the login it names.
func fakeGitHub(t *testing.T) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login/oauth/access_token":
			r.ParseForm() // nolint: errcheck
			if r.Form.Get("client_secret") != "secret" {
				http.Error(w, "bad client", http.StatusUnauthorized)
				return
			}
			json.NewEncoder(w).Encode(map[string]string{"access_token": "tok-" + r.Form.Get("code")}) // nolint: errcheck
		case "/user":
			json.NewEncoder(w).Encode(map[string]string{"login": strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer tok-")}) // nolint: errcheck
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

type harness struct {
	t      *testing.T
	svc    *Service
	srv    *httptest.Server
	runner *fakeRunner
	clock  time.Time
}

func newHarness(t *testing.T) *harness {
	site, _ := url.Parse(origin)
	gh := fakeGitHub(t)
	runner := &fakeRunner{pull: newPull(), teams: map[string]bool{"MattC": true}}
	svc, err := NewService(Config{
		DataDir:            t.TempDir(),
		SiteURL:            site,
		GitHubClientID:     "client",
		GitHubClientSecret: "secret",
		GitHubURL:          gh.URL,
		GitHubAPIURL:       gh.URL,
		Runner:             runner,
		Identity: func(r *http.Request) (string, error) {
			if e := r.Header.Get("X-Test-Email"); e != "" {
				return e, nil
			}
			return "", errNoIdentity
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{t: t, svc: svc, runner: runner, clock: time.Now()}
	svc.now = func() time.Time { return h.clock }
	r := mux.NewRouter()
	svc.RegisterRoutes(r)
	h.srv = httptest.NewServer(r)
	t.Cleanup(func() { h.srv.Close(); svc.Close() }) // nolint: errcheck
	return h
}

func (h *harness) do(method, email, path string, body []byte) (int, []byte, *http.Response) {
	req, _ := http.NewRequest(method, h.srv.URL+path, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if email != "" {
		req.Header.Set("X-Test-Email", email)
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close() // nolint: errcheck
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, out, resp
}

func (h *harness) post(email, path string, body []byte) (int, []byte) {
	status, out, _ := h.do("POST", email, path, body)
	return status, out
}

func (h *harness) get(email, path string) (int, string) {
	status, out, _ := h.do("GET", email, path, nil)
	return status, string(out)
}

func (h *harness) mustOK(status int, body []byte) []byte {
	h.t.Helper()
	if status != http.StatusOK {
		h.t.Fatalf("status %d: %s", status, body)
	}
	return body
}

// signInWithGitHub runs the GitHub sign-in as email, which GitHub signs in as
// login.
func (h *harness) signInWithGitHub(email, login string) {
	h.t.Helper()
	_, _, resp := h.do("GET", email, "/verified-human/github/start", nil)
	auth, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || auth.Query().Get("client_id") != "client" {
		h.t.Fatalf("GitHub sign-in redirect %q", resp.Header.Get("Location"))
	}
	state := auth.Query().Get("state")
	_, _, resp = h.do("GET", email, "/verified-human/github/callback?state="+state+"&code="+login, nil)
	if loc := resp.Header.Get("Location"); loc != "/verified-human/keys" {
		h.t.Fatalf("GitHub sign-in failed: %s", loc)
	}
}

func (h *harness) register(email string, key *softKey) (int, []byte) {
	status, opts := h.post(email, "/verified-human/keys/register/options", nil)
	if status != http.StatusOK {
		return status, opts
	}
	return h.post(email, "/verified-human/keys/register?name=Test+passkey", key.create(h.t, opts))
}

const pullPath = "/verified-human/apply/buildrtech/forge/42"

func (h *harness) apply(email string, key *softKey) (int, []byte) {
	status, opts := h.post(email, pullPath+"/options", nil)
	if status != http.StatusOK {
		return status, opts
	}
	return h.post(email, pullPath, key.get(h.t, opts))
}

// setupMatt links Matt's GitHub login and adds his laptop passkey.
func (h *harness) setupMatt() *softKey {
	h.signInWithGitHub("matt@buildr.com", "MattC")
	k := newSoftKey(h.t)
	h.mustOK(h.register("matt@buildr.com", k))
	return k
}

func TestAddingAPasskeyNeedsAFreshGitHubSignIn(t *testing.T) {
	h := newHarness(t)
	if status, _ := h.register("matt@buildr.com", newSoftKey(t)); status != http.StatusForbidden {
		t.Fatalf("a passkey was added without a GitHub sign-in: %d", status)
	}

	// A sign-in started by one person can't link another's account.
	_, _, resp := h.do("GET", "mike@buildr.com", "/verified-human/github/start", nil)
	auth, _ := url.Parse(resp.Header.Get("Location"))
	_, _, resp = h.do("GET", "matt@buildr.com", "/verified-human/github/callback?code=mikeastock&state="+auth.Query().Get("state"), nil)
	if !strings.Contains(resp.Header.Get("Location"), "error=") {
		t.Fatal("matt finished a GitHub sign-in that mike started")
	}

	h.signInWithGitHub("matt@buildr.com", "MattC")
	h.mustOK(h.register("matt@buildr.com", newSoftKey(t)))
	if _, page := h.get("matt@buildr.com", "/verified-human/keys"); !strings.Contains(page, "GitHub @MattC") || !strings.Contains(page, "Test passkey") {
		t.Fatalf("passkeys page:\n%s", page)
	}

	h.clock = h.clock.Add(enrollWindow + time.Second)
	if status, _ := h.register("matt@buildr.com", newSoftKey(t)); status != http.StatusForbidden {
		t.Fatalf("a passkey was added long after the GitHub sign-in: %d", status)
	}
}

func TestPasskeyAppliesExactlyTheShownPlans(t *testing.T) {
	h := newHarness(t)
	key := h.setupMatt()

	status, page := h.get("matt@buildr.com", pullPath)
	if status != http.StatusOK || !strings.Contains(page, "Apply and merge with passkey") || !strings.Contains(page, "these 2 plans") {
		t.Fatalf("apply page %d:\n%s", status, page)
	}
	if _, list := h.get("matt@buildr.com", "/verified-human/apply"); !strings.Contains(list, "Ready to apply") {
		t.Fatalf("apply list:\n%s", list)
	}

	h.mustOK(h.apply("matt@buildr.com", key))
	h.svc.wg.Wait()
	if len(h.runner.applied) != 1 || h.runner.login != "MattC" {
		t.Fatalf("applied %+v as %q", h.runner.applied, h.runner.login)
	}
	got := h.runner.applied[0]
	if got.HeadCommit != "c0ffee" || len(got.Projects) != 2 || got.Projects[0].PlanHash != "hash-prod" || got.Projects[1].PlanHash != "hash-dns" {
		t.Fatalf("approval %+v, want the head and both pending plans", got)
	}

	// The audit record lets anyone re-check what the passkey signed.
	var rec ApprovalRecord
	h.svc.store.db.View(func(tx *bolt.Tx) error { // nolint: errcheck
		return tx.Bucket([]byte(approvalsBucket)).ForEach(func(_, v []byte) error { return json.Unmarshal(v, &rec) })
	})
	var assertion struct {
		Response struct{ ClientDataJSON string }
	}
	json.Unmarshal(rec.Assertion, &assertion) // nolint: errcheck
	cd, _ := base64.RawURLEncoding.DecodeString(assertion.Response.ClientDataJSON)
	var signed struct{ Challenge string }
	json.Unmarshal(cd, &signed) // nolint: errcheck
	want := approvalChallenge(PullRef{rec.Repo, rec.PullNum}, rec.Approval, rec.Login, rec.ID, rec.Expires)
	if signed.Challenge != b64(want) {
		t.Fatalf("audit record doesn't match what the passkey signed")
	}
}

func TestApplyRefusesWrongPeopleAndStalePlans(t *testing.T) {
	h := newHarness(t)
	key := h.setupMatt()
	h.signInWithGitHub("mike@buildr.com", "mikeastock")
	mikeKey := newSoftKey(t)
	h.mustOK(h.register("mike@buildr.com", mikeKey))

	if status, _ := h.apply("mike@buildr.com", mikeKey); status != http.StatusForbidden {
		t.Fatalf("someone outside the apply team started an apply: %d", status)
	}
	if status, _ := h.post("stranger@buildr.com", pullPath+"/options", nil); status != http.StatusForbidden {
		t.Fatalf("someone without a GitHub link started an apply: %d", status)
	}
	key.noUV = true
	if status, _ := h.apply("matt@buildr.com", key); status == http.StatusOK {
		t.Fatal("an apply without user verification was accepted")
	}
	key.noUV = false
	if status, _ := h.apply("matt@buildr.com", newSoftKey(t)); status == http.StatusOK {
		t.Fatal("an unregistered passkey applied")
	}

	// A new plan lands while Matt approves: his signature over the old plan
	// must not apply it.
	_, opts := h.post("matt@buildr.com", pullPath+"/options", nil)
	h.runner.setPlanHash(2, "hash-dns-2")
	if status, body := h.post("matt@buildr.com", pullPath, key.get(t, opts)); status == http.StatusOK {
		t.Fatalf("a signature over an old plan applied the new one: %s", body)
	}
	// An expired approval fails too.
	_, opts = h.post("matt@buildr.com", pullPath+"/options", nil)
	h.clock = h.clock.Add(approvalTTL)
	if status, _ := h.post("matt@buildr.com", pullPath, key.get(t, opts)); status == http.StatusOK {
		t.Fatal("an expired approval applied")
	}
	h.svc.wg.Wait()
	if len(h.runner.applied) != 0 {
		t.Fatalf("applied %+v", h.runner.applied)
	}

	h.runner.pull.Blocker = "the pull request has new commits since its last plan"
	if status, body := h.post("matt@buildr.com", pullPath+"/options", nil); status == http.StatusOK || !strings.Contains(string(body), "new commits") {
		t.Fatalf("a blocked pull request started an apply: %d %s", status, body)
	}
}

func TestOneApplyAtATime(t *testing.T) {
	h := newHarness(t)
	key := h.setupMatt()
	h.runner.applyGate = make(chan struct{})
	h.mustOK(h.apply("matt@buildr.com", key))
	if status, body := h.apply("matt@buildr.com", key); status == http.StatusOK || !strings.Contains(string(body), "already applying") {
		t.Fatalf("a second apply started: %d %s", status, body)
	}
	close(h.runner.applyGate)
	h.svc.wg.Wait()
	if len(h.runner.applied) != 1 {
		t.Fatalf("applied %d times", len(h.runner.applied))
	}
}

func TestPostsNeedJSONAndIdentity(t *testing.T) {
	h := newHarness(t)
	req, _ := http.NewRequest("POST", h.srv.URL+"/verified-human/keys/register/options", strings.NewReader("{}"))
	req.Header.Set("Content-Type", "text/plain")
	req.Header.Set("X-Test-Email", "matt@buildr.com")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close() // nolint: errcheck
	if resp.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("a form-style POST was accepted: %d", resp.StatusCode)
	}
	if status, _ := h.post("", "/verified-human/keys/register/options", nil); status != http.StatusUnauthorized {
		t.Fatalf("a POST without identity was accepted: %d", status)
	}
}

func TestChallengeBindsThePlans(t *testing.T) {
	ref := PullRef{"buildrtech/forge", 42}
	base := Approval{HeadCommit: "abc", Projects: []Project{{ProjectName: "forge-prod", RepoRelDir: "infra/prod", Workspace: "default", PlanHash: "aaaa"}}}
	exp := time.Unix(1000, 0)
	want := approvalChallenge(ref, base, "MattC", "id", exp)
	if !bytes.Equal(want, approvalChallenge(ref, base, "mattc", "id", exp)) {
		t.Fatal("login case changed the challenge")
	}
	shown := base
	shown.Projects = []Project{base.Projects[0]}
	shown.Projects[0].Summary, shown.Projects[0].Status = "changed", "changed"
	if !bytes.Equal(want, approvalChallenge(ref, shown, "MattC", "id", exp)) {
		t.Fatal("display-only fields changed the challenge")
	}
	for name, mutate := range map[string]func(*PullRef, *Approval){
		"plan hash":    func(_ *PullRef, a *Approval) { a.Projects[0].PlanHash = "aaab" },
		"head commit":  func(_ *PullRef, a *Approval) { a.HeadCommit = "abd" },
		"project":      func(_ *PullRef, a *Approval) { a.Projects[0].ProjectName = "forge-preview" },
		"pull request": func(r *PullRef, _ *Approval) { r.Num = 43 },
		"extra project": func(_ *PullRef, a *Approval) {
			a.Projects = append(a.Projects, Project{RepoRelDir: "infra/dns", Workspace: "default", PlanHash: "bbbb"})
		},
	} {
		r, a := ref, base
		a.Projects = slices.Clone(base.Projects)
		mutate(&r, &a)
		if bytes.Equal(want, approvalChallenge(r, a, "MattC", "id", exp)) {
			t.Errorf("changing the %s kept the challenge", name)
		}
	}
}

func TestMergedPullShowsWhetherEverythingApplied(t *testing.T) {
	h := newHarness(t)
	h.runner.pull.Open, h.runner.pull.Merged = false, true
	h.runner.pull.Blocker = "this pull request is already merged"
	h.runner.pull.Projects = h.runner.pull.Projects[:2]

	// forge-prod is still planned: merged on GitHub before Atlantis applied it.
	_, page := h.get("matt@buildr.com", pullPath)
	if !strings.Contains(page, "Merged before every project applied") || strings.Contains(page, "Applied and merged") {
		t.Fatalf("a merge that skipped an apply doesn't say so:\n%s", page)
	}

	h.runner.pull.Projects[0].Status, h.runner.pull.Projects[0].Pending = "applied", false
	_, page = h.get("matt@buildr.com", pullPath)
	if !strings.Contains(page, "Applied and merged.") || strings.Contains(page, "Not ready") {
		t.Fatalf("an applied and merged pull request isn't shown as done:\n%s", page)
	}
}
