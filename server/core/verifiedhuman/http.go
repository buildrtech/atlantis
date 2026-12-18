// Copyright 2025 The Atlantis Authors
// SPDX-License-Identifier: Apache-2.0

package verifiedhuman

import (
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/gorilla/mux"
)

// RegisterRoutes adds the apply and passkey pages under /verified-human.
func (s *Service) RegisterRoutes(r *mux.Router) {
	r.HandleFunc("/verified-human/keys", s.keysPage).Methods("GET")
	r.HandleFunc("/verified-human/github/start", s.githubStart).Methods("GET")
	r.HandleFunc("/verified-human/github/callback", s.githubCallback).Methods("GET")
	r.HandleFunc("/verified-human/keys/register/options", s.postJSON(func(email string, r *http.Request, _ []byte) (any, error) {
		return s.beginRegistration(email)
	})).Methods("POST")
	r.HandleFunc("/verified-human/keys/register", s.postJSON(func(email string, r *http.Request, body []byte) (any, error) {
		_, err := s.finishRegistration(email, r.URL.Query().Get("name"), body)
		return map[string]any{}, err
	})).Methods("POST")
	r.HandleFunc("/verified-human/keys/{key}/delete", s.postJSON(func(email string, r *http.Request, _ []byte) (any, error) {
		return map[string]any{}, s.deleteKey(email, mux.Vars(r)["key"])
	})).Methods("POST")
	r.HandleFunc("/verified-human/apply", s.applyListPage).Methods("GET")
	const pull = "/verified-human/apply/{owner}/{repo}/{num:[0-9]+}"
	r.HandleFunc(pull, s.applyPage).Methods("GET")
	r.HandleFunc(pull+"/options", s.postJSON(func(email string, r *http.Request, _ []byte) (any, error) {
		return s.beginApply(email, pullRefOf(r))
	})).Methods("POST")
	r.HandleFunc(pull, s.postJSON(func(email string, r *http.Request, body []byte) (any, error) {
		return map[string]any{}, s.finishApply(email, pullRefOf(r), body)
	})).Methods("POST")
}

func pullRefOf(r *http.Request) PullRef {
	v := mux.Vars(r)
	num, _ := strconv.Atoi(v["num"])
	return PullRef{Repo: v["owner"] + "/" + v["repo"], Num: num}
}

// postJSON wraps a JSON endpoint. It requires a signed-in identity and a JSON
// content type, which a cross-site form can't send without a CORS preflight.
func (s *Service) postJSON(fn func(email string, r *http.Request, body []byte) (any, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		email, err := s.identity(r)
		if err != nil {
			http.Error(w, "sign in first", http.StatusUnauthorized)
			return
		}
		if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt != "application/json" {
			http.Error(w, "expected application/json", http.StatusUnsupportedMediaType)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
		if err != nil {
			http.Error(w, "reading request", http.StatusBadRequest)
			return
		}
		out, err := fn(email, r, body)
		if err != nil {
			status := http.StatusBadRequest
			switch {
			case errors.Is(err, errNotFound):
				status = http.StatusNotFound
			case errors.Is(err, errForbidden):
				status = http.StatusForbidden
			}
			http.Error(w, err.Error(), status)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(out) // nolint: errcheck
	}
}

func (s *Service) keysPage(w http.ResponseWriter, r *http.Request) {
	email, err := s.identity(r)
	if err != nil {
		http.Error(w, "sign in first", http.StatusUnauthorized)
		return
	}
	keys, err := s.keysOwnedBy(email)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	slices.SortFunc(keys, func(a, b Key) int { return a.CreatedAt.Compare(b.CreatedAt) })
	link, linked, err := s.store.link(email)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	render(w, "keys", map[string]any{
		"Email":     email,
		"Login":     link.Login,
		"Linked":    linked,
		"CanEnroll": s.mayEnroll(email) == nil,
		"Keys":      keys,
		"Error":     r.URL.Query().Get("error"),
	})
}

func (s *Service) githubStart(w http.ResponseWriter, r *http.Request) {
	email, err := s.identity(r)
	if err != nil {
		http.Error(w, "sign in first", http.StatusUnauthorized)
		return
	}
	u, err := s.githubSignInURL(email)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, u, http.StatusFound)
}

func (s *Service) githubCallback(w http.ResponseWriter, r *http.Request) {
	email, err := s.identity(r)
	if err != nil {
		http.Error(w, "sign in first", http.StatusUnauthorized)
		return
	}
	q := r.URL.Query()
	if _, err := s.finishGitHubSignIn(email, q.Get("state"), q.Get("code")); err != nil {
		http.Redirect(w, r, "/verified-human/keys?error="+url.QueryEscape(err.Error()), http.StatusFound)
		return
	}
	http.Redirect(w, r, "/verified-human/keys", http.StatusFound)
}

type pullView struct {
	Pull
	Path     string
	Pending  int
	Applying string
	Error    string
	// AllApplied is true when every project applied, as after a passkey
	// apply that merged the pull request.
	AllApplied bool
}

func (s *Service) view(p Pull) pullView {
	v := pullView{Pull: p, Path: applyPath(p.Repo, p.Num), AllApplied: len(p.Projects) > 0}
	for _, proj := range p.Projects {
		if proj.Pending {
			v.Pending++
		}
		if proj.Status != "applied" {
			v.AllApplied = false
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ref := PullRef{p.Repo, p.Num}
	v.Applying, v.Error = s.applying[ref], s.lastError[ref]
	return v
}

func (s *Service) applyListPage(w http.ResponseWriter, r *http.Request) {
	email, err := s.identity(r)
	if err != nil {
		http.Error(w, "sign in first", http.StatusUnauthorized)
		return
	}
	refs, err := s.cfg.Runner.PendingPulls()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	var pulls []pullView
	var failed []string
	busy := false
	for _, ref := range refs {
		p, err := s.cfg.Runner.Pull(ref.Repo, ref.Num)
		if err != nil {
			failed = append(failed, fmt.Sprintf("%s#%d: %s", ref.Repo, ref.Num, err))
			continue
		}
		v := s.view(p)
		busy = busy || v.Applying != ""
		pulls = append(pulls, v)
	}
	render(w, "list", map[string]any{"Email": email, "Pulls": pulls, "Failed": failed, "Busy": busy})
}

func (s *Service) applyPage(w http.ResponseWriter, r *http.Request) {
	email, err := s.identity(r)
	if err != nil {
		http.Error(w, "sign in first", http.StatusUnauthorized)
		return
	}
	ref := pullRefOf(r)
	p, err := s.cfg.Runner.Pull(ref.Repo, ref.Num)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	login, mayErr := s.loginMayApply(email, ref.Repo)
	keys, _ := s.keysOwnedBy(email)
	render(w, "apply", map[string]any{
		"P":        s.view(p),
		"Email":    email,
		"Login":    login,
		"MayApply": mayErr == nil,
		"Why":      strings.TrimPrefix(errText(mayErr), errForbidden.Error()+": "),
		"HasKey":   len(keys) > 0,
	})
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func render(w http.ResponseWriter, name string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Frame-Options", "DENY")
	if err := pages.ExecuteTemplate(w, name, data); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

var pages = template.Must(template.New("").Funcs(template.FuncMap{"short": shortSHA}).Parse(`
{{define "head"}}<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Atlantis · {{.}}</title>

<style>
body{font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;color:#1d2330;background:#f6f7f9;margin:0}
main{max-width:720px;margin:0 auto;padding:32px 20px}
h1{font-size:22px;margin:0 0 4px}
.sub{color:#5b6475;margin:0 0 24px}
.card{background:#fff;border:1px solid #dde1e8;border-radius:8px;padding:16px 20px;margin-bottom:16px}
table{width:100%;border-collapse:collapse;font-size:14px}
th,td{text-align:left;padding:8px 6px;border-bottom:1px solid #eceff3;vertical-align:top}
th{color:#5b6475;font-weight:600}
code{font:13px ui-monospace,SFMono-Regular,Menlo,monospace}
td code{word-break:break-all}
button{font:inherit;font-weight:600;border:0;border-radius:6px;padding:10px 18px;background:#2457c5;color:#fff;cursor:pointer}
button.small{padding:4px 10px;font-size:13px}
button.danger{background:#fff;color:#b42318;border:1px solid #e6b4ae}
button:disabled{opacity:.5;cursor:default}
input{font:inherit;padding:8px 10px;border:1px solid #c9cfd9;border-radius:6px;width:300px;max-width:100%;margin-right:8px}
.ok{color:#18794e;font-weight:600}.warn{color:#9a5b00;font-weight:600}.err{color:#b42318}
#status{margin-top:12px;min-height:1.5em}
pre{font:12px/1.45 ui-monospace,SFMono-Regular,Menlo,monospace;background:#0f1720;color:#e6edf3;padding:14px;border-radius:8px;overflow:auto;max-height:60vh;white-space:pre}
.pill{display:inline-block;padding:2px 8px;border-radius:999px;font-size:12px;font-weight:600;background:#eceff3;color:#3d4656}
.pill.planned{background:#fff4d6;color:#7a4b00}.pill.applied,.pill.no-changes{background:#dcf3e6;color:#18794e}
.pill.plan-failed,.pill.apply-failed{background:#fde4e1;color:#b42318}.pill.planning,.pill.applying{background:#e2ebfd;color:#2457c5}
button.secondary{background:#fff;color:#2457c5;border:1px solid #b9c9ee}
nav{margin-bottom:20px;font-size:14px}nav a{margin-right:14px}
</style></head><body><main>{{end}}

{{define "script"}}<script>
const dec = s => Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/') + '==='.slice((s.length+3)%4)), c => c.charCodeAt(0)).buffer;
const enc = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
const statusEl = () => document.getElementById('status');
function say(msg, cls) { const el = statusEl(); el.className = cls || ''; el.textContent = msg; }
async function post(url, body) {
  const res = await fetch(url, {method: 'POST', credentials: 'same-origin', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body || {})});
  if (!res.ok) throw new Error((await res.text()).trim() || res.statusText);
  return res.json();
}
async function assertWithKey(optionsURL, finishURL) {
  const pk = (await post(optionsURL)).publicKey;
  pk.challenge = dec(pk.challenge);
  (pk.allowCredentials || []).forEach(c => c.id = dec(c.id));
  const cred = await navigator.credentials.get({publicKey: pk});
  const r = cred.response;
  return post(finishURL, {id: cred.id, rawId: enc(cred.rawId), type: cred.type,
    clientExtensionResults: cred.getClientExtensionResults(),
    response: {clientDataJSON: enc(r.clientDataJSON), authenticatorData: enc(r.authenticatorData),
      signature: enc(r.signature), userHandle: r.userHandle ? enc(r.userHandle) : undefined}});
}
async function registerKey(name) {
  const pk = (await post('/verified-human/keys/register/options')).publicKey;
  pk.challenge = dec(pk.challenge);
  pk.user.id = dec(pk.user.id);
  (pk.excludeCredentials || []).forEach(c => c.id = dec(c.id));
  const cred = await navigator.credentials.create({publicKey: pk});
  const r = cred.response;
  return post('/verified-human/keys/register?name=' + encodeURIComponent(name), {id: cred.id, rawId: enc(cred.rawId), type: cred.type,
    clientExtensionResults: cred.getClientExtensionResults(), authenticatorAttachment: cred.authenticatorAttachment || undefined,
    response: {clientDataJSON: enc(r.clientDataJSON), attestationObject: enc(r.attestationObject),
      transports: r.getTransports ? r.getTransports() : []}});
}
async function run(btn, work) {
  btn.disabled = true; say('Confirm with your passkey…');
  try { await work(); } catch (e) { say(e.message || String(e), 'err'); btn.disabled = false; }
}
</script>{{end}}

{{define "nav"}}<nav><a href="/verified-human/apply">Apply</a><a href="/verified-human/keys">Passkeys</a></nav>{{end}}

{{define "list"}}{{template "head" "Apply"}}
{{if .Busy}}<script>setTimeout(() => location.reload(), 4000)</script>{{end}}
{{template "nav"}}
<h1>Apply pull requests</h1>
<p class="sub">Atlantis applies a pull request's plans and then merges it, so its infrastructure and code land together. Each apply needs your passkey.</p>
<div class="card"><table>
<tr><th>Pull request</th><th>Status</th><th>Projects</th></tr>
{{range .Pulls}}<tr>
<td><a href="{{.Path}}">{{.Repo}}#{{.Num}}</a><br><small>{{.Title}} · @{{.Author}}</small></td>
<td>{{if .Applying}}<span class="pill applying">Applying…</span>{{else if .Error}}<span class="pill apply-failed">Apply failed</span>{{else if .Blocker}}<span class="pill">Not ready</span>{{else}}<span class="pill planned">Ready to apply</span>{{end}}</td>
<td>{{range .Projects}}{{.Name}}{{if .Summary}}: {{.Summary}}{{end}}<br>{{end}}</td>
</tr>{{else}}<tr><td colspan="3">No pull request has plans waiting. Open one that changes Terraform and Atlantis plans it.</td></tr>{{end}}
</table></div>
{{range .Failed}}<p class="err">{{.}}</p>{{end}}
</main></body></html>{{end}}

{{define "apply"}}{{template "head" "Apply"}}
{{if .P.Applying}}<script>setTimeout(() => location.reload(), 4000)</script>{{end}}
{{template "nav"}}
<h1>{{.P.Title}}</h1>
<p class="sub"><a href="{{.P.URL}}">{{.P.Repo}}#{{.P.Num}}</a> by @{{.P.Author}} · head <code>{{short .P.HeadCommit}}</code></p>
<div class="card"><table>
<tr><th>Project</th><th>Status</th><th>Changes</th><th>Plan hash</th></tr>
{{range .P.Projects}}<tr><td>{{.Name}}<br><small>{{.RepoRelDir}} · {{.Workspace}}</small></td><td>{{.Status}}</td><td>{{.Summary}}</td><td>{{if .PlanHash}}<code>{{short .PlanHash}}</code>{{end}}</td></tr>{{end}}
</table></div>
{{if .P.Applying}}<p class="ok">@{{.P.Applying}} is applying this pull request. Atlantis merges it once every project applies.</p>
{{else if and .P.Merged .P.AllApplied}}<p class="ok">Applied and merged.</p>
{{else if .P.Merged}}<p class="warn">Merged before every project applied. Atlantis can't apply a merged pull request; apply what's left from a new one.</p>
{{else if .P.Blocker}}<p class="warn">Not ready to apply: {{.P.Blocker}}.</p>
{{else if not .MayApply}}<p class="warn">You're signed in as {{.Email}} and can't apply: {{.Why}}.</p>
{{else if not .HasKey}}<p class="warn">You need a passkey to apply. <a href="/verified-human/keys">Add one</a>.</p>
{{else}}
<p>Your passkey signs these {{.P.Pending}} plan{{if ne .P.Pending 1}}s{{end}} at <code>{{short .P.HeadCommit}}</code>. Atlantis applies exactly them, then merges the pull request. A new push cancels the approval.</p>
<button id="apply">Apply and merge with passkey</button>
{{end}}
{{if and .P.Error (not .P.Merged)}}<p class="err">The last apply failed: {{.P.Error}}</p>{{end}}
<div id="status"></div>
<p><small>Full plans and apply output are in the <a href="{{.P.URL}}">pull request's comments</a>.</small></p>
{{template "script"}}
<script>
const applyBtn = document.getElementById('apply');
if (applyBtn) applyBtn.onclick = () => run(applyBtn, async () => {
  await assertWithKey('{{.P.Path}}/options', '{{.P.Path}}');
  say('Approved. Atlantis is applying.', 'ok');
  setTimeout(() => location.reload(), 1000);
});
</script>
</main></body></html>{{end}}

{{define "keys"}}{{template "head" "Passkeys"}}
{{template "nav"}}
<h1>Passkeys</h1>
<p class="sub">Signed in as {{.Email}}{{if .Linked}}, GitHub @{{.Login}}{{end}}. Any passkey that asks for your fingerprint, face, or PIN works, such as Touch ID, Windows Hello, or a YubiKey.</p>
{{if .Error}}<p class="err">{{.Error}}</p>{{end}}
<div class="card">
{{if .CanEnroll}}
<input id="name" placeholder="Passkey name, such as MacBook Touch ID" maxlength="60">
<button id="register">Add a passkey</button>
{{else}}
<p>{{if .Linked}}To add a passkey, sign in with GitHub again.{{else}}Sign in with GitHub so Atlantis knows which GitHub account is yours. Your GitHub teams decide what you can apply.{{end}}</p>
<a href="/verified-human/github/start"><button>Sign in with GitHub</button></a>
{{end}}
</div>
<div class="card"><table>
<tr><th>Passkey</th><th>Added</th><th></th></tr>
{{range .Keys}}<tr><td>{{.Name}}</td><td>{{.CreatedAt.Format "2006-01-02"}}</td><td><button class="small danger" data-delete="{{.ID}}">Remove</button></td></tr>
{{else}}<tr><td colspan="3">No passkeys yet.</td></tr>{{end}}
</table></div>
<div id="status"></div>
{{template "script"}}
<script>
const reg = document.getElementById('register');
if (reg) reg.onclick = () => run(reg, async () => {
  await registerKey(document.getElementById('name').value);
  say('Passkey added.', 'ok');
  setTimeout(() => location.reload(), 1000);
});
document.querySelectorAll('[data-delete]').forEach(b => b.onclick = async () => {
  if (!confirm('Remove this passkey? It will no longer approve applies.')) return;
  try { await post('/verified-human/keys/' + b.dataset.delete + '/delete'); location.reload(); } catch (e) { say(e.message, 'err'); }
});
</script>
</main></body></html>{{end}}
`))

func shortSHA(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}
