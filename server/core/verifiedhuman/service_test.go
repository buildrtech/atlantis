// Copyright 2025 The Atlantis Authors
// SPDX-License-Identifier: Apache-2.0

package verifiedhuman

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/gorilla/mux"
	bolt "go.etcd.io/bbolt"
)

const origin = "https://atlantis.example.com"

// testCA stands in for a security key vendor's attestation root.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newTestCA(t *testing.T) *testCA {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test FIDO Root"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return &testCA{cert: cert, key: key}
}

func (ca *testCA) pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(ca.cert)
	return p
}

// issue makes a packed attestation certificate as a security key carries.
func (ca *testCA) issue(t *testing.T) (*ecdsa.PrivateKey, []byte) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject: pkix.Name{
			Country: []string{"US"}, Organization: []string{"Test Keys"},
			OrganizationalUnit: []string{"Authenticator Attestation"}, CommonName: "Test Key Attestation",
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return key, der
}

// softKey is a software authenticator that answers WebAuthn ceremonies the
// way a browser and security key would.
type softKey struct {
	priv    *ecdsa.PrivateKey
	id      []byte
	counter uint32
	noUV    bool // leave the user-verified flag unset
	// attestation: "packed" with a certificate from ca, "self" for packed
	// self attestation, or "none".
	attestation string
	ca          *testCA
}

func newSoftKey(t *testing.T, ca *testCA) *softKey {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	id := make([]byte, 16)
	rand.Read(id) // nolint: errcheck
	return &softKey{priv: priv, id: id, attestation: "packed", ca: ca}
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
	cdHash := sha256.Sum256(cd)
	ad := k.authData(k.flags(0x41), attested)
	format, stmt := "none", map[string]any{}
	switch k.attestation {
	case "packed":
		attKey, der := k.ca.issue(t)
		format, stmt = "packed", map[string]any{"alg": -7, "sig": sign(t, attKey, ad, cdHash[:]), "x5c": []any{der}}
	case "self":
		format, stmt = "packed", map[string]any{"alg": -7, "sig": sign(t, k.priv, ad, cdHash[:])}
	}
	att, err := webauthncbor.Marshal(map[string]any{"fmt": format, "attStmt": stmt, "authData": ad})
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

// fakeRunner plans each deployment as a new plan with a distinct hash.
type fakeRunner struct {
	mu       sync.Mutex
	plans    int
	applied  []Deployment
	comments []string
	teams    map[string]bool // logins allowed to apply
	// applyGate, when set, holds applies until it is closed.
	applyGate chan struct{}
	applyErr  error
}

func (f *fakeRunner) Plan(d Deployment) (PlanResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.plans++
	return PlanResult{
		Commit:   fmt.Sprintf("c%039d", f.plans),
		PlanHash: fmt.Sprintf("hash-%d", f.plans),
		Summary:  "Plan: 1 to add, 0 to change, 0 to destroy.",
		Output:   "+ aws_s3_bucket.logs",
	}, nil
}

func (f *fakeRunner) Apply(d Deployment) (string, error) {
	if f.applyGate != nil {
		<-f.applyGate
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.applied = append(f.applied, d)
	return "Apply complete!", f.applyErr
}

func (f *fakeRunner) MayApply(_, login string) (bool, error) { return f.teams[login], nil }

func (f *fakeRunner) Comment(_ string, pull int, body string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.comments = append(f.comments, fmt.Sprintf("#%d %s", pull, body))
	return nil
}

type harness struct {
	t      *testing.T
	svc    *Service
	srv    *httptest.Server
	runner *fakeRunner
	ca     *testCA
}

func newHarness(t *testing.T) *harness {
	site, _ := url.Parse(origin)
	ca := newTestCA(t)
	runner := &fakeRunner{teams: map[string]bool{"MattC": true}}
	svc, err := NewService(Config{
		DataDir:       t.TempDir(),
		SiteURL:       site,
		Users:         map[string]string{"matt@example.com": "MattC", "mike@example.com": "mikeastock"},
		Admins:        []string{"Admin@example.com"},
		HardwareRoots: ca.pool(),
		Runner:        runner,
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
	r := mux.NewRouter()
	svc.RegisterRoutes(r)
	srv := httptest.NewServer(r)
	t.Cleanup(func() { srv.Close(); svc.Close() }) // nolint: errcheck
	return &harness{t: t, svc: svc, srv: srv, runner: runner, ca: ca}
}

func (h *harness) post(email, path string, body []byte) (int, []byte) {
	req, _ := http.NewRequest("POST", h.srv.URL+path, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Test-Email", email)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close() // nolint: errcheck
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, out
}

func (h *harness) get(email, path string) (int, string) {
	req, _ := http.NewRequest("GET", h.srv.URL+path, nil)
	req.Header.Set("X-Test-Email", email)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close() // nolint: errcheck
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(out)
}

func (h *harness) mustOK(status int, body []byte) []byte {
	h.t.Helper()
	if status != http.StatusOK {
		h.t.Fatalf("status %d: %s", status, body)
	}
	return body
}

func (h *harness) register(email string, key *softKey) (int, []byte) {
	status, opts := h.post(email, "/verified-human/keys/register/options", nil)
	if status != http.StatusOK {
		return status, opts
	}
	return h.post(email, "/verified-human/keys/register?name=Test+key", key.create(h.t, opts))
}

func (h *harness) activate(email string, approver *softKey, target *softKey) (int, []byte) {
	path := "/verified-human/keys/" + b64(target.id) + "/activate"
	status, opts := h.post(email, path+"/options", nil)
	if status != http.StatusOK {
		return status, opts
	}
	return h.post(email, path, approver.get(h.t, opts))
}

func (h *harness) apply(email, id string, key *softKey) (int, []byte) {
	status, opts := h.post(email, "/verified-human/apply/"+id+"/options", nil)
	if status != http.StatusOK {
		return status, opts
	}
	return h.post(email, "/verified-human/apply/"+id, key.get(h.t, opts))
}

// setupMatt registers and activates a hardware key for Matt.
func (h *harness) setupMatt() *softKey {
	adminKey, mattKey := newSoftKey(h.t, h.ca), newSoftKey(h.t, h.ca)
	h.mustOK(h.register("admin@example.com", adminKey))
	h.mustOK(h.register("matt@example.com", mattKey))
	h.mustOK(h.activate("admin@example.com", adminKey, mattKey))
	return mattKey
}

var prodProject = ProjectRef{ProjectName: "forge-prod", RepoRelDir: "infra/prod", Workspace: "default"}

func prodID() string {
	return DeploymentID("buildrtech/forge", "main", prodProject.RepoRelDir, prodProject.Workspace, prodProject.ProjectName)
}

func (h *harness) waitState(id, state string) Deployment {
	h.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		d, _, err := h.svc.store.deployment(id)
		if err != nil {
			h.t.Fatal(err)
		}
		if d.State == state {
			return d
		}
		if time.Now().After(deadline) {
			h.t.Fatalf("deployment state %q, want %q", d.State, state)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestOnlyHardwareKeysRegister(t *testing.T) {
	h := newHarness(t)
	for name, mutate := range map[string]func(k *softKey){
		"no attestation, like a synced passkey": func(k *softKey) { k.attestation = "none" },
		"self attestation":                      func(k *softKey) { k.attestation = "self" },
		"a vendor that isn't trusted":           func(k *softKey) { k.ca = newTestCA(t) },
	} {
		k := newSoftKey(t, h.ca)
		mutate(k)
		if status, body := h.register("matt@example.com", k); status == http.StatusOK {
			t.Errorf("%s: registered: %s", name, body)
		}
	}
	if status, body := h.register("matt@example.com", newSoftKey(t, h.ca)); status != http.StatusOK {
		t.Fatalf("a trusted hardware key was refused: %s", body)
	}
}

func TestKeyEnrollmentNeedsActivation(t *testing.T) {
	h := newHarness(t)
	adminKey, mattKey, mikeKey := newSoftKey(t, h.ca), newSoftKey(t, h.ca), newSoftKey(t, h.ca)

	var res struct{ Active bool }
	json.Unmarshal(h.mustOK(h.register("admin@example.com", adminKey)), &res) // nolint: errcheck
	if !res.Active {
		t.Fatal("an admin's first key should bootstrap as active")
	}
	json.Unmarshal(h.mustOK(h.register("matt@example.com", mattKey)), &res) // nolint: errcheck
	if res.Active {
		t.Fatal("a user's key should wait for activation")
	}
	if status, _ := h.register("stranger@example.com", newSoftKey(t, h.ca)); status != http.StatusForbidden {
		t.Fatalf("an unmapped email registered a key: status %d", status)
	}
	if status, _ := h.activate("matt@example.com", mattKey, mattKey); status == http.StatusOK {
		t.Fatal("a key activated itself")
	}
	h.mustOK(h.register("mike@example.com", mikeKey))
	if status, _ := h.activate("mike@example.com", mikeKey, mattKey); status == http.StatusOK {
		t.Fatal("another user activated matt's key")
	}
	h.mustOK(h.activate("admin@example.com", adminKey, mattKey))
}

func TestMergeThenKeyApply(t *testing.T) {
	h := newHarness(t)
	mattKey := h.setupMatt()

	if err := h.svc.Merged("buildrtech/forge", "main", 42, []ProjectRef{prodProject}); err != nil {
		t.Fatal(err)
	}
	d := h.waitState(prodID(), StatePlanned)
	if d.PlanHash != "hash-1" || d.Commit == "" || len(d.MergedPulls) != 1 {
		t.Fatalf("planned deployment %+v", d)
	}
	status, page := h.get("matt@example.com", "/verified-human/apply/"+d.ID())
	if status != http.StatusOK || !strings.Contains(page, "Apply with security key") || !strings.Contains(page, "aws_s3_bucket.logs") {
		t.Fatalf("apply page: %d\n%s", status, page)
	}
	if _, list := h.get("matt@example.com", "/verified-human/apply"); !strings.Contains(list, "1 project has merged changes") {
		t.Fatalf("apply list:\n%s", list)
	}

	h.mustOK(h.apply("matt@example.com", d.ID(), mattKey))
	h.waitState(prodID(), StateApplied)
	h.svc.wg.Wait()
	if len(h.runner.applied) != 1 || h.runner.applied[0].PlanHash != "hash-1" || h.runner.applied[0].AppliedBy != "MattC" {
		t.Fatalf("applied %+v", h.runner.applied)
	}
	if len(h.runner.comments) != 1 || !strings.HasPrefix(h.runner.comments[0], "#42 **Applied `forge-prod`.** @MattC") {
		t.Fatalf("comments %q", h.runner.comments)
	}

	// The audit record lets anyone re-check what the key signed.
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
	want := approvalChallenge(rec.Deployment, rec.Login, rec.ID, rec.Expires)
	if signed.Challenge != b64(want) || rec.Deployment.PlanHash != "hash-1" {
		t.Fatalf("audit record doesn't match what the key signed: signed %q, derived %q", signed.Challenge, b64(want))
	}

	// The applied plan can't be applied again.
	if status, _ := h.apply("matt@example.com", d.ID(), mattKey); status == http.StatusOK {
		t.Fatal("an applied plan was applied again")
	}
}

func TestApplyRefusesWrongPeopleAndStalePlans(t *testing.T) {
	h := newHarness(t)
	mattKey := h.setupMatt()
	mikeKey := newSoftKey(t, h.ca)
	h.mustOK(h.register("mike@example.com", mikeKey))
	h.svc.Merged("buildrtech/forge", "main", 42, []ProjectRef{prodProject}) // nolint: errcheck
	d := h.waitState(prodID(), StatePlanned)

	if status, _ := h.post("mike@example.com", "/verified-human/apply/"+d.ID()+"/options", nil); status != http.StatusForbidden {
		t.Fatalf("someone outside the apply team started an apply: %d", status)
	}
	if status, _ := h.post("stranger@example.com", "/verified-human/apply/"+d.ID()+"/options", nil); status != http.StatusForbidden {
		t.Fatalf("an unmapped email started an apply: %d", status)
	}

	// A key response without user verification (no PIN) fails.
	mattKey.noUV = true
	if status, _ := h.apply("matt@example.com", d.ID(), mattKey); status == http.StatusOK {
		t.Fatal("an apply without user verification was accepted")
	}
	mattKey.noUV = false
	// A key that isn't registered fails.
	if status, _ := h.apply("matt@example.com", d.ID(), newSoftKey(t, h.ca)); status == http.StatusOK {
		t.Fatal("an unregistered key applied")
	}

	// A new merge replans while Matt is approving: his signature over the
	// old plan must not apply the new one.
	_, opts := h.post("matt@example.com", "/verified-human/apply/"+d.ID()+"/options", nil)
	h.svc.Merged("buildrtech/forge", "main", 43, []ProjectRef{prodProject}) // nolint: errcheck
	h.waitState(prodID(), StatePlanned)
	if status, body := h.post("matt@example.com", "/verified-human/apply/"+d.ID(), mattKey.get(t, opts)); status == http.StatusOK {
		t.Fatalf("a signature over an old plan applied the new one: %s", body)
	}
	h.svc.wg.Wait()
	if len(h.runner.applied) != 0 {
		t.Fatalf("applied %+v", h.runner.applied)
	}
	if d := h.waitState(prodID(), StatePlanned); len(d.MergedPulls) != 2 {
		t.Fatalf("merged pulls %v, want both", d.MergedPulls)
	}
}

func TestMergeDuringApplyPlansAgainAfter(t *testing.T) {
	h := newHarness(t)
	mattKey := h.setupMatt()
	h.runner.applyGate = make(chan struct{})
	h.svc.Merged("buildrtech/forge", "main", 42, []ProjectRef{prodProject}) // nolint: errcheck
	d := h.waitState(prodID(), StatePlanned)
	h.mustOK(h.apply("matt@example.com", d.ID(), mattKey))
	h.waitState(prodID(), StateApplying)

	h.svc.Merged("buildrtech/forge", "main", 43, []ProjectRef{prodProject}) // nolint: errcheck
	if cur, _, _ := h.svc.store.deployment(prodID()); cur.State != StateApplying {
		t.Fatalf("a merge interrupted a running apply: %s", cur.State)
	}
	close(h.runner.applyGate)
	after := h.waitState(prodID(), StatePlanned)
	if after.PlanHash != "hash-2" || len(after.MergedPulls) != 1 || after.MergedPulls[0] != 43 {
		t.Fatalf("after the apply, deployment %+v", after)
	}
}

func TestFailedApplyKeepsMergedPulls(t *testing.T) {
	h := newHarness(t)
	mattKey := h.setupMatt()
	h.runner.applyErr = errors.New("Error: creating S3 bucket: AccessDenied")
	h.svc.Merged("buildrtech/forge", "main", 42, []ProjectRef{prodProject}) // nolint: errcheck
	d := h.waitState(prodID(), StatePlanned)
	h.mustOK(h.apply("matt@example.com", d.ID(), mattKey))
	failed := h.waitState(prodID(), StateApplyFailed)
	if !strings.Contains(failed.Output, "AccessDenied") {
		t.Fatalf("output %q", failed.Output)
	}
	h.svc.wg.Wait()
	if len(h.runner.comments) != 1 || !strings.Contains(h.runner.comments[0], "Apply of `forge-prod` failed") {
		t.Fatalf("comments %q", h.runner.comments)
	}
	// The fix merges into the same deployment, so its PR list keeps #42.
	h.svc.Merged("buildrtech/forge", "main", 44, []ProjectRef{prodProject}) // nolint: errcheck
	if d := h.waitState(prodID(), StatePlanned); len(d.MergedPulls) != 2 {
		t.Fatalf("merged pulls %v", d.MergedPulls)
	}
}

func TestPostsNeedJSONAndIdentity(t *testing.T) {
	h := newHarness(t)
	req, _ := http.NewRequest("POST", h.srv.URL+"/verified-human/keys/register/options", strings.NewReader("{}"))
	req.Header.Set("Content-Type", "text/plain")
	req.Header.Set("X-Test-Email", "matt@example.com")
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

func TestChallengeBindsThePlan(t *testing.T) {
	base := Deployment{Repo: "buildrtech/forge", ProjectName: "forge-prod", RepoRelDir: "infra/prod", Workspace: "default", Ref: "main", Commit: "abc", PlanHash: "aaaa"}
	exp := time.Unix(1000, 0)
	want := approvalChallenge(base, "MattC", "id", exp)
	if !bytes.Equal(want, approvalChallenge(base, "mattc", "id", exp)) {
		t.Fatal("login case changed the challenge")
	}
	shown := base
	shown.PlanOutput, shown.PlanSummary, shown.MergedPulls = "changed", "changed", []int{1}
	if !bytes.Equal(want, approvalChallenge(shown, "MattC", "id", exp)) {
		t.Fatal("display-only fields changed the challenge")
	}
	for name, mutate := range map[string]func(*Deployment){
		"plan hash": func(d *Deployment) { d.PlanHash = "aaab" },
		"commit":    func(d *Deployment) { d.Commit = "abd" },
		"project":   func(d *Deployment) { d.ProjectName = "forge-preview" },
		"workspace": func(d *Deployment) { d.Workspace = "staging" },
	} {
		c := base
		mutate(&c)
		if bytes.Equal(want, approvalChallenge(c, "MattC", "id", exp)) {
			t.Errorf("changing the %s kept the challenge", name)
		}
	}
}
