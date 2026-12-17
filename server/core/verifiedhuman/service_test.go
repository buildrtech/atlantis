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
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/gorilla/mux"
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

func newSoftKey(t *testing.T) *softKey {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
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

// create answers navigator.credentials.create options.
func (k *softKey) create(t *testing.T, options []byte) []byte {
	var opts struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(options, &opts); err != nil {
		t.Fatal(err)
	}
	pub := k.priv.PublicKey
	cose, err := webauthncbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: pub.X.FillBytes(make([]byte, 32)), -3: pub.Y.FillBytes(make([]byte, 32))})
	if err != nil {
		t.Fatal(err)
	}
	attested := make([]byte, 16) // AAGUID
	attested = binary.BigEndian.AppendUint16(attested, uint16(len(k.id)))
	attested = append(append(attested, k.id...), cose...)
	att, err := webauthncbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": k.authData(k.flags(0x41), attested)})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]any{
		"id": b64(k.id), "rawId": b64(k.id), "type": "public-key",
		"response": map[string]any{"clientDataJSON": b64(clientData(t, "webauthn.create", opts.PublicKey.Challenge)), "attestationObject": b64(att)},
	})
	return body
}

// get answers navigator.credentials.get options.
func (k *softKey) get(t *testing.T, options []byte) []byte {
	var opts struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(options, &opts); err != nil {
		t.Fatal(err)
	}
	return k.sign(t, opts.PublicKey.Challenge)
}

func (k *softKey) sign(t *testing.T, challenge string) []byte {
	cd := clientData(t, "webauthn.get", challenge)
	ad := k.authData(k.flags(0x01), nil)
	cdHash := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, ad...), cdHash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, k.priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]any{
		"id": b64(k.id), "rawId": b64(k.id), "type": "public-key",
		"response": map[string]any{"clientDataJSON": b64(cd), "authenticatorData": b64(ad), "signature": b64(sig)},
	})
	return body
}

type harness struct {
	t   *testing.T
	svc *Service
	srv *httptest.Server
}

func newHarness(t *testing.T, ttl time.Duration) *harness {
	site, _ := url.Parse(origin)
	svc, err := NewService(Config{
		DataDir:     t.TempDir(),
		SiteURL:     site,
		Users:       map[string]string{"matt@example.com": "MattC", "mike@example.com": "mikeastock"},
		Admins:      []string{"Admin@example.com"},
		ApprovalTTL: ttl,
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
	return &harness{t: t, svc: svc, srv: srv}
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

func (h *harness) register(email string, key *softKey) bool {
	h.t.Helper()
	opts := h.mustOK(h.post(email, "/verified-human/keys/register/options", nil))
	out := h.mustOK(h.post(email, "/verified-human/keys/register?name=Test+key", key.create(h.t, opts)))
	var res struct{ Active bool }
	json.Unmarshal(out, &res) // nolint: errcheck
	return res.Active
}

func (h *harness) activate(email string, approver *softKey, target *softKey) (int, []byte) {
	path := "/verified-human/keys/" + b64(target.id) + "/activate"
	status, opts := h.post(email, path+"/options", nil)
	if status != http.StatusOK {
		return status, opts
	}
	return h.post(email, path, approver.get(h.t, opts))
}

func (h *harness) approve(email, id string, key *softKey) (int, []byte) {
	status, opts := h.post(email, "/verified-human/approve/"+id+"/options", nil)
	if status != http.StatusOK {
		return status, opts
	}
	return h.post(email, "/verified-human/approve/"+id, key.get(h.t, opts))
}

func sampleRequest() Request {
	return Request{
		Repo: "buildrtech/forge", PullNum: 42, HeadCommit: "abc123", BaseBranch: "main", User: "mattc",
		Projects: []ProjectPlan{
			{ProjectName: "prod", RepoRelDir: "infra/prod", Workspace: "default", PlanHash: "aaaa", PlanSummary: "Plan: 1 to add, 0 to change, 0 to destroy."},
			{ProjectName: "preview", RepoRelDir: "infra/preview", Workspace: "default", PlanHash: "bbbb"},
		},
	}
}

func TestKeyEnrollmentNeedsActivation(t *testing.T) {
	h := newHarness(t, time.Minute)
	adminKey, mattKey, mattSecond, mikeKey := newSoftKey(t), newSoftKey(t), newSoftKey(t), newSoftKey(t)

	if !h.register("admin@example.com", adminKey) {
		t.Fatal("an admin's first key should bootstrap as active")
	}
	if h.register("matt@example.com", mattKey) {
		t.Fatal("a user's key should wait for activation")
	}
	if status, _ := h.post("stranger@example.com", "/verified-human/keys/register/options", nil); status != http.StatusForbidden {
		t.Fatalf("an unmapped email registered a key: status %d", status)
	}
	if _, err := h.svc.Begin(sampleRequest()); err == nil || !strings.Contains(err.Error(), "no active security key") {
		t.Fatalf("Begin with only an inactive key: %v", err)
	}
	// Matt can't vouch for his own first key, and Mike can't vouch for Matt's.
	if status, _ := h.activate("matt@example.com", mattKey, mattKey); status == http.StatusOK {
		t.Fatal("a key activated itself")
	}
	h.register("mike@example.com", mikeKey)
	if status, _ := h.activate("mike@example.com", mikeKey, mattKey); status == http.StatusOK {
		t.Fatal("another user activated matt's key")
	}
	h.mustOK(h.activate("admin@example.com", adminKey, mattKey))

	// A second key now needs a tap from Matt's active key, which he can give.
	h.register("matt@example.com", mattSecond)
	h.mustOK(h.activate("matt@example.com", mattKey, mattSecond))
	// A later admin key no longer bootstraps itself.
	h.svc.cfg.Admins = append(h.svc.cfg.Admins, "mike@example.com")
	if h.register("mike@example.com", newSoftKey(t)) {
		t.Fatal("a second admin's key bootstrapped although an admin key is already active")
	}
}

func setupActiveMatt(t *testing.T, h *harness) *softKey {
	adminKey, mattKey := newSoftKey(t), newSoftKey(t)
	h.register("admin@example.com", adminKey)
	h.register("matt@example.com", mattKey)
	h.mustOK(h.activate("admin@example.com", adminKey, mattKey))
	return mattKey
}

func TestApprovalReleasesTheWaitingApplyOnce(t *testing.T) {
	h := newHarness(t, time.Minute)
	mattKey := setupActiveMatt(t, h)

	p, err := h.svc.Begin(sampleRequest())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(p.URL, origin+"/verified-human/approve/") {
		t.Fatalf("approval URL %q", p.URL)
	}
	status, page := h.get("matt@example.com", "/verified-human/approve/"+p.ID)
	if status != http.StatusOK || !strings.Contains(page, "Approve with security key") || !strings.Contains(page, "Plan: 1 to add") {
		t.Fatalf("approval page for the commenter: %d\n%s", status, page)
	}
	if _, page := h.get("mike@example.com", "/verified-human/approve/"+p.ID); strings.Contains(page, "Approve with security key") {
		t.Fatal("someone other than the commenter was offered the approve button")
	}
	if status, _ := h.post("mike@example.com", "/verified-human/approve/"+p.ID+"/options", nil); status != http.StatusForbidden {
		t.Fatalf("someone other than the commenter started an approval: %d", status)
	}

	done := make(chan ApprovalRecord)
	go func() {
		rec, err := p.Wait()
		if err != nil {
			t.Error(err)
		}
		done <- rec
	}()
	h.mustOK(h.approve("matt@example.com", p.ID, mattKey))
	rec := <-done
	if rec.Request.Projects[0].PlanHash != "aaaa" || rec.Request.Projects[1].PlanHash != "bbbb" || rec.ApprovedBy != "matt@example.com" {
		t.Fatalf("approval record %+v", rec)
	}
	// The audit record must let anyone re-check what the key signed: the
	// challenge in the signed client data is the stored challenge, and the
	// stored digest is the digest of the request that was applied.
	var assertion struct {
		Response struct{ ClientDataJSON string }
	}
	json.Unmarshal(rec.Assertion, &assertion) // nolint: errcheck
	cd, _ := base64.RawURLEncoding.DecodeString(assertion.Response.ClientDataJSON)
	var signed struct{ Challenge string }
	json.Unmarshal(cd, &signed) // nolint: errcheck
	if signed.Challenge == "" || signed.Challenge != b64(rec.Challenge) || !bytes.Equal(rec.Digest, sampleRequest().Digest()) {
		t.Fatalf("audit record doesn't match what the key signed: signed %q, stored %q", signed.Challenge, b64(rec.Challenge))
	}
	if status, _ := h.approve("matt@example.com", p.ID, mattKey); status != http.StatusNotFound {
		t.Fatalf("an approval was used twice: %d", status)
	}
}

func TestApprovalRejectsSignaturesForOtherPlans(t *testing.T) {
	h := newHarness(t, time.Minute)
	mattKey := setupActiveMatt(t, h)

	first, _ := h.svc.Begin(sampleRequest())
	changed := sampleRequest()
	changed.Projects[0].PlanHash = "cccc"
	second, _ := h.svc.Begin(changed)

	// Sign the first approval's challenge, then submit it to the second.
	h.mustOK(h.post("matt@example.com", "/verified-human/approve/"+second.ID+"/options", nil))
	_, firstOpts := h.post("matt@example.com", "/verified-human/approve/"+first.ID+"/options", nil)
	if status, _ := h.post("matt@example.com", "/verified-human/approve/"+second.ID, mattKey.get(t, firstOpts)); status == http.StatusOK {
		t.Fatal("a signature over one plan approved a different plan")
	}

	// A key response without user verification (no PIN or biometric) fails.
	mattKey.noUV = true
	if status, _ := h.approve("matt@example.com", first.ID, mattKey); status == http.StatusOK {
		t.Fatal("an approval without user verification was accepted")
	}
	mattKey.noUV = false
	// A key that isn't registered fails.
	if status, _ := h.approve("matt@example.com", first.ID, newSoftKey(t)); status == http.StatusOK {
		t.Fatal("an unregistered key approved an apply")
	}
}

func TestApprovalExpires(t *testing.T) {
	h := newHarness(t, 50*time.Millisecond)
	mattKey := setupActiveMatt(t, h)
	p, err := h.svc.Begin(sampleRequest())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Wait(); !errors.Is(err, ErrExpired) {
		t.Fatalf("Wait after the deadline: %v", err)
	}
	if status, _ := h.approve("matt@example.com", p.ID, mattKey); status != http.StatusNotFound {
		t.Fatalf("an expired approval was accepted: %d", status)
	}
}

func TestBeginNeedsAMappedCommenter(t *testing.T) {
	h := newHarness(t, time.Minute)
	setupActiveMatt(t, h)
	req := sampleRequest()
	req.User = "someone-else"
	if _, err := h.svc.Begin(req); err == nil {
		t.Fatal("Begin accepted a commenter with no email mapping")
	}
}

func TestPostsNeedJSONAndIdentity(t *testing.T) {
	h := newHarness(t, time.Minute)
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

func TestDigestBindsPlansNotOrder(t *testing.T) {
	a := sampleRequest()
	b := sampleRequest()
	b.Projects[0], b.Projects[1] = b.Projects[1], b.Projects[0]
	b.User = "MATTC"
	b.PullURL = "https://github.com/buildrtech/forge/pull/42"
	b.Projects[0].PlanSummary = "changed"
	if !bytes.Equal(a.Digest(), b.Digest()) {
		t.Fatal("project order, login case, or display text changed the digest")
	}
	for name, mutate := range map[string]func(*Request){
		"plan hash": func(r *Request) { r.Projects[1].PlanHash = "bbbc" },
		"commit":    func(r *Request) { r.HeadCommit = "abc124" },
		"user":      func(r *Request) { r.User = "mikeastock" },
		"pull":      func(r *Request) { r.PullNum = 43 },
		"workspace": func(r *Request) { r.Projects[0].Workspace = "staging" },
	} {
		c := sampleRequest()
		c.Projects = append([]ProjectPlan{}, c.Projects...)
		mutate(&c)
		if bytes.Equal(a.Digest(), c.Digest()) {
			t.Errorf("changing the %s kept the digest", name)
		}
	}
}
