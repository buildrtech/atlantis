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
	"slices"
	"strings"

	"github.com/gorilla/mux"
)

// RegisterRoutes adds the approval and key pages under /verified-human.
func (s *Service) RegisterRoutes(r *mux.Router) {
	r.HandleFunc("/verified-human/keys", s.keysPage).Methods("GET")
	r.HandleFunc("/verified-human/keys/register/options", s.postJSON(func(email string, r *http.Request, _ []byte) (any, error) {
		return s.beginRegistration(email)
	})).Methods("POST")
	r.HandleFunc("/verified-human/keys/register", s.postJSON(func(email string, r *http.Request, body []byte) (any, error) {
		k, err := s.finishRegistration(email, r.URL.Query().Get("name"), body)
		return map[string]any{"active": k.Active}, err
	})).Methods("POST")
	r.HandleFunc("/verified-human/keys/{key}/activate/options", s.postJSON(func(email string, r *http.Request, _ []byte) (any, error) {
		return s.beginActivation(email, mux.Vars(r)["key"])
	})).Methods("POST")
	r.HandleFunc("/verified-human/keys/{key}/activate", s.postJSON(func(email string, r *http.Request, body []byte) (any, error) {
		_, err := s.finishActivation(email, mux.Vars(r)["key"], body)
		return map[string]any{}, err
	})).Methods("POST")
	r.HandleFunc("/verified-human/keys/{key}/delete", s.postJSON(func(email string, r *http.Request, _ []byte) (any, error) {
		return map[string]any{}, s.deleteKey(email, mux.Vars(r)["key"])
	})).Methods("POST")
	r.HandleFunc("/verified-human/apply", s.applyListPage).Methods("GET")
	r.HandleFunc("/verified-human/apply/{id}", s.applyPage).Methods("GET")
	r.HandleFunc("/verified-human/apply/{id}/options", s.postJSON(func(email string, r *http.Request, _ []byte) (any, error) {
		return s.beginApply(email, mux.Vars(r)["id"])
	})).Methods("POST")
	r.HandleFunc("/verified-human/apply/{id}", s.postJSON(func(email string, r *http.Request, body []byte) (any, error) {
		return map[string]any{}, s.finishApply(email, mux.Vars(r)["id"], body)
	})).Methods("POST")
	r.HandleFunc("/verified-human/apply/{id}/plan", s.postJSON(func(email string, r *http.Request, _ []byte) (any, error) {
		return map[string]any{}, s.planAgain(email, mux.Vars(r)["id"])
	})).Methods("POST")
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

type keyView struct {
	Key
	KeyID       string
	CanActivate bool
	CanDelete   bool
}

func (s *Service) keysPage(w http.ResponseWriter, r *http.Request) {
	email, err := s.identity(r)
	if err != nil {
		http.Error(w, "sign in first", http.StatusUnauthorized)
		return
	}
	all, err := s.store.keys()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	admin := s.isAdmin(email)
	ownActive := false
	for _, k := range all {
		ownActive = ownActive || (k.Owner == email && k.Active)
	}
	var views []keyView
	for _, k := range all {
		if k.Owner != email && !admin {
			continue
		}
		mine := k.Owner == email
		views = append(views, keyView{Key: k, KeyID: k.ID(), CanActivate: !k.Active && ownActive, CanDelete: mine || admin})
	}
	slices.SortFunc(views, func(a, b keyView) int {
		return strings.Compare(a.Owner+a.CreatedAt.String(), b.Owner+b.CreatedAt.String())
	})
	render(w, "keys", map[string]any{
		"Email":     email,
		"Login":     s.cfg.Users[email],
		"Admin":     admin,
		"CanEnroll": s.mayEnroll(email),
		"Keys":      views,
	})
}

func (s *Service) applyListPage(w http.ResponseWriter, r *http.Request) {
	email, err := s.identity(r)
	if err != nil {
		http.Error(w, "sign in first", http.StatusUnauthorized)
		return
	}
	deps, err := s.store.deployments()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	// Waiting and busy projects first, then the rest by most recent change.
	rank := map[string]int{StatePlanned: 0, StateApplying: 1, StatePlanning: 1, StateApplyFailed: 2, StatePlanFailed: 2}
	slices.SortFunc(deps, func(a, b Deployment) int {
		ra, oka := rank[a.State]
		rb, okb := rank[b.State]
		if !oka {
			ra = 3
		}
		if !okb {
			rb = 3
		}
		if ra != rb {
			return ra - rb
		}
		return b.UpdatedAt.Compare(a.UpdatedAt)
	})
	waiting := 0
	busy := false
	for _, d := range deps {
		if d.State == StatePlanned {
			waiting++
		}
		busy = busy || d.State == StatePlanning || d.State == StateApplying
	}
	render(w, "list", map[string]any{"Email": email, "Deployments": deps, "Waiting": waiting, "Busy": busy})
}

func (s *Service) applyPage(w http.ResponseWriter, r *http.Request) {
	email, err := s.identity(r)
	if err != nil {
		http.Error(w, "sign in first", http.StatusUnauthorized)
		return
	}
	d, found, err := s.store.deployment(mux.Vars(r)["id"])
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if !found {
		http.NotFound(w, r)
		return
	}
	login, mayErr := s.loginMayApply(email, d.ID())
	keys, _ := s.activeKeys(email)
	render(w, "apply", map[string]any{
		"D":        d,
		"Email":    email,
		"Login":    login,
		"MayApply": mayErr == nil,
		"Why":      strings.TrimPrefix(errText(mayErr), errForbidden.Error()+": "),
		"HasKey":   len(keys) > 0,
		"Busy":     d.State == StatePlanning || d.State == StateApplying,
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

func pullURL(repo string, num int) string {
	return fmt.Sprintf("https://github.com/%s/pull/%d", repo, num)
}

func stateLabel(state string) string {
	switch state {
	case StatePlanning:
		return "Planning…"
	case StatePlanned:
		return "Waiting to apply"
	case StateNoChanges:
		return "No changes"
	case StatePlanFailed:
		return "Plan failed"
	case StateApplying:
		return "Applying…"
	case StateApplied:
		return "Applied"
	case StateApplyFailed:
		return "Apply failed"
	}
	return state
}

func shortSHA(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

var pages = template.Must(template.New("").Funcs(template.FuncMap{"short": shortSHA, "pullURL": pullURL, "label": stateLabel}).Parse(`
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
  btn.disabled = true; say('Touch your security key or confirm with your passkey…');
  try { await work(); } catch (e) { say(e.message || String(e), 'err'); btn.disabled = false; }
}
</script>{{end}}

{{define "nav"}}<nav><a href="/verified-human/apply">Apply</a><a href="/verified-human/keys">Security keys</a></nav>{{end}}

{{define "list"}}{{template "head" "Apply"}}
{{if .Busy}}<script>setTimeout(() => location.reload(), 4000)</script>{{end}}
{{template "nav"}}
<h1>Apply merged changes</h1>
<p class="sub">{{if .Waiting}}{{.Waiting}} project{{if ne .Waiting 1}}s have{{else}} has{{end}} merged changes that aren't applied yet.{{else}}Every merged change is applied.{{end}} Each apply needs a tap on your security key.</p>
<div class="card"><table>
<tr><th>Project</th><th>Status</th><th>Changes</th><th>Merged PRs</th></tr>
{{range .Deployments}}<tr>
<td><a href="/verified-human/apply/{{.ID}}">{{if .ProjectName}}{{.ProjectName}}{{else}}{{.RepoRelDir}}{{end}}</a><br><small>{{.Repo}} · {{.RepoRelDir}} · {{.Workspace}}</small></td>
<td><span class="pill {{.State}}">{{label .State}}</span></td>
<td>{{.PlanSummary}}</td>
<td>{{$repo := .Repo}}{{range .MergedPulls}}<a href="{{pullURL $repo .}}">#{{.}}</a> {{end}}</td>
</tr>{{else}}<tr><td colspan="4">Nothing has merged yet. Merged pull requests that change Terraform show up here.</td></tr>{{end}}
</table></div>
</main></body></html>{{end}}

{{define "apply"}}{{template "head" "Apply"}}
{{if .Busy}}<script>setTimeout(() => location.reload(), 4000)</script>{{end}}
{{template "nav"}}
<h1>{{if .D.ProjectName}}{{.D.ProjectName}}{{else}}{{.D.RepoRelDir}}{{end}} <span class="pill {{.D.State}}">{{label .D.State}}</span></h1>
<p class="sub">{{.D.Repo}} · {{.D.RepoRelDir}} · workspace {{.D.Workspace}}</p>
<div class="card"><table>
<tr><th>Branch</th><td><code>{{.D.Ref}}</code>{{if .D.Commit}} at <code>{{short .D.Commit}}</code>{{end}}</td></tr>
<tr><th>Merged PRs</th><td>{{$repo := .D.Repo}}{{range .D.MergedPulls}}<a href="{{pullURL $repo .}}">#{{.}}</a> {{end}}</td></tr>
{{if .D.PlanSummary}}<tr><th>Changes</th><td>{{.D.PlanSummary}}</td></tr>{{end}}
{{if .D.PlanHash}}<tr><th>Plan hash</th><td><code>{{.D.PlanHash}}</code></td></tr>{{end}}
{{if .D.AppliedBy}}<tr><th>Last applied by</th><td>@{{.D.AppliedBy}}</td></tr>{{end}}
</table></div>
{{if eq .D.State "planned"}}
{{if and .MayApply .HasKey}}
<p>Your key will sign this exact plan of <code>{{short .D.Commit}}</code>. Atlantis applies it only if the plan file still matches.</p>
<button id="apply">Apply with security key</button> <button id="plan" class="secondary">Plan again</button>
{{else if not .MayApply}}<p class="warn">You're signed in as {{.Email}} and can't apply this project: {{.Why}}.</p>
{{else}}<p class="warn">You need an active security key to apply. <a href="/verified-human/keys">Register one</a> and have it activated.</p>{{end}}
{{else if or (eq .D.State "plan-failed") (eq .D.State "apply-failed") (eq .D.State "applied") (eq .D.State "no-changes")}}
{{if .MayApply}}<button id="plan" class="secondary">Plan again</button>{{end}}
{{end}}
<div id="status"></div>
{{if .D.Output}}<h3>{{if eq .D.State "plan-failed"}}Plan error{{else}}Apply output{{end}}</h3><pre>{{.D.Output}}</pre>{{end}}
{{if .D.PlanOutput}}<h3>Plan</h3><pre>{{.D.PlanOutput}}</pre>{{end}}
{{template "script"}}
<script>
const applyBtn = document.getElementById('apply');
if (applyBtn) applyBtn.onclick = () => run(applyBtn, async () => {
  await assertWithKey('/verified-human/apply/{{.D.ID}}/options', '/verified-human/apply/{{.D.ID}}');
  say('Approved. Atlantis is applying.', 'ok');
  setTimeout(() => location.reload(), 1000);
});
const planBtn = document.getElementById('plan');
if (planBtn) planBtn.onclick = async () => {
  planBtn.disabled = true;
  try { await post('/verified-human/apply/{{.D.ID}}/plan'); location.reload(); } catch (e) { say(e.message, 'err'); planBtn.disabled = false; }
};
</script>
</main></body></html>{{end}}

{{define "keys"}}{{template "head" "Security keys"}}
{{template "nav"}}
<h1>Security keys</h1>
<p class="sub">Signed in as {{.Email}}{{if .Login}} (GitHub @{{.Login}}){{end}}{{if .Admin}} · admin{{end}}. Only hardware security keys such as YubiKeys work. A new key can apply once one of your active keys{{if not .Admin}}, or an admin,{{end}} activates it.</p>
{{if .CanEnroll}}
<div class="card">
<input id="name" placeholder="Key name, such as YubiKey 5C" maxlength="60">
<button id="register">Register a key</button>
</div>
{{else}}
<p class="warn">Your account isn't set up to approve applies. Ask an Atlantis admin to add you.</p>
{{end}}
<div class="card"><table>
<tr><th>Key</th>{{if .Admin}}<th>Owner</th>{{end}}<th>Status</th><th></th></tr>
{{range .Keys}}<tr>
<td>{{.Name}}<br><small>added {{.CreatedAt.Format "2006-01-02"}}</small></td>
{{if $.Admin}}<td>{{.Owner}}</td>{{end}}
<td>{{if .Active}}<span class="ok">Active</span><br><small>by {{.ActivatedBy}}</small>{{else}}<span class="warn">Waiting for activation</span>{{end}}</td>
<td>{{if .CanActivate}}<button class="small" data-activate="{{.KeyID}}">Activate</button> {{end}}{{if .CanDelete}}<button class="small danger" data-delete="{{.KeyID}}">Remove</button>{{end}}</td>
</tr>{{else}}<tr><td colspan="4">No keys yet.</td></tr>{{end}}
</table></div>
<div id="status"></div>
{{template "script"}}
<script>
const reg = document.getElementById('register');
if (reg) reg.onclick = () => run(reg, async () => {
  const res = await registerKey(document.getElementById('name').value);
  say(res.active ? 'Key registered and active.' : 'Key registered. It needs activation before it can approve applies.', 'ok');
  setTimeout(() => location.reload(), 1200);
});
document.querySelectorAll('[data-activate]').forEach(b => b.onclick = () => run(b, async () => {
  const id = b.dataset.activate;
  await assertWithKey('/verified-human/keys/' + id + '/activate/options', '/verified-human/keys/' + id + '/activate');
  location.reload();
}));
document.querySelectorAll('[data-delete]').forEach(b => b.onclick = async () => {
  if (!confirm('Remove this key? It will no longer approve applies.')) return;
  try { await post('/verified-human/keys/' + b.dataset.delete + '/delete'); location.reload(); } catch (e) { say(e.message, 'err'); }
});
</script>
</main></body></html>{{end}}
`))
