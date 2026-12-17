// Copyright 2025 The Atlantis Authors
// SPDX-License-Identifier: Apache-2.0

package verifiedhuman

import (
	"encoding/json"
	"errors"
	"html/template"
	"io"
	"mime"
	"net/http"
	"slices"
	"strings"
	"time"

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
	r.HandleFunc("/verified-human/approve/{id}", s.approvePage).Methods("GET")
	r.HandleFunc("/verified-human/approve/{id}/options", s.postJSON(func(email string, r *http.Request, _ []byte) (any, error) {
		return s.beginApproval(email, mux.Vars(r)["id"])
	})).Methods("POST")
	r.HandleFunc("/verified-human/approve/{id}", s.postJSON(func(email string, r *http.Request, body []byte) (any, error) {
		_, err := s.finishApproval(email, mux.Vars(r)["id"], body)
		return map[string]any{}, err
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

func (s *Service) approvePage(w http.ResponseWriter, r *http.Request) {
	email, err := s.identity(r)
	if err != nil {
		http.Error(w, "sign in first", http.StatusUnauthorized)
		return
	}
	s.mu.Lock()
	p := s.pending[mux.Vars(r)["id"]]
	s.mu.Unlock()
	if p == nil {
		w.WriteHeader(http.StatusNotFound)
		render(w, "approve", map[string]any{"Missing": true})
		return
	}
	render(w, "approve", map[string]any{
		"ID":         p.ID,
		"Req":        p.req,
		"Email":      email,
		"CanApprove": s.mayApprove(email, p.req),
		"Expires":    p.Expires.UTC().Format(time.RFC1123),
	})
}

func render(w http.ResponseWriter, name string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Frame-Options", "DENY")
	if err := pages.ExecuteTemplate(w, name, data); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func shortSHA(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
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

{{define "approve"}}{{template "head" "Approve apply"}}
{{if .Missing}}
<h1>This approval is no longer open</h1>
<p class="sub">It expired, was already used, or Atlantis restarted. Comment <code>atlantis apply</code> on the pull request to start a new one.</p>
{{else}}
<h1>Approve apply</h1>
<p class="sub">Your key will sign these exact plans. If anyone plans again or pushes a commit, this approval stops working.</p>
<div class="card"><table>
<tr><th>Pull request</th><td>{{if .Req.PullURL}}<a href="{{.Req.PullURL}}">{{.Req.Repo}}#{{.Req.PullNum}}</a>{{else}}{{.Req.Repo}}#{{.Req.PullNum}}{{end}}</td></tr>
<tr><th>Requested by</th><td>@{{.Req.User}}</td></tr>
<tr><th>Commit</th><td><code>{{short .Req.HeadCommit}}</code> into <code>{{.Req.BaseBranch}}</code></td></tr>
<tr><th>Expires</th><td>{{.Expires}}</td></tr>
</table></div>
<div class="card"><table>
<tr><th>Project</th><th>Changes</th><th>Plan hash</th></tr>
{{range .Req.Projects}}<tr><td>{{if .ProjectName}}{{.ProjectName}}{{else}}{{.RepoRelDir}}{{end}}<br><small>{{.RepoRelDir}} · {{.Workspace}}</small></td><td>{{.PlanSummary}}</td><td><code>{{short .PlanHash}}</code></td></tr>{{end}}
</table></div>
{{if .CanApprove}}
<button id="approve">Approve with security key</button>
<div id="status"></div>
{{template "script"}}
<script>
const btn = document.getElementById('approve');
btn.onclick = () => run(btn, async () => {
  await assertWithKey('/verified-human/approve/{{.ID}}/options', '/verified-human/approve/{{.ID}}');
  say('Approved. Atlantis is applying; results will appear on the pull request.', 'ok');
});
</script>
{{else}}
<p class="warn">You're signed in as {{.Email}}. Only @{{.Req.User}}, who commented <code>atlantis apply</code>, can approve this.</p>
{{end}}
{{end}}
</main></body></html>{{end}}

{{define "keys"}}{{template "head" "Security keys"}}
<h1>Security keys</h1>
<p class="sub">Signed in as {{.Email}}{{if .Login}} (GitHub @{{.Login}}){{end}}{{if .Admin}} · admin{{end}}. A new key can approve applies once one of your active keys{{if not .Admin}}, or an admin,{{end}} activates it.</p>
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
