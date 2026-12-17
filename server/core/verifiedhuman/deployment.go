// Copyright 2025 The Atlantis Authors
// SPDX-License-Identifier: Apache-2.0

package verifiedhuman

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"time"
)

// Deployment states.
const (
	StatePlanning    = "planning"
	StatePlanned     = "planned"
	StateNoChanges   = "no-changes"
	StatePlanFailed  = "plan-failed"
	StateApplying    = "applying"
	StateApplied     = "applied"
	StateApplyFailed = "apply-failed"
)

// Deployment is one project's merged changes on the base branch: the plan
// Atlantis made of that branch after a merge, and what became of it.
type Deployment struct {
	Repo        string `json:"repo"`
	ProjectName string `json:"project_name"`
	RepoRelDir  string `json:"dir"`
	Workspace   string `json:"workspace"`
	// Ref is the branch the pull requests merged into, such as "main".
	Ref string `json:"ref"`
	// Commit is the commit of Ref that was planned.
	Commit string `json:"commit"`
	// PullNum identifies the plan's working directory. It is negative, like
	// the pull numbers Atlantis uses for API plans without a pull request.
	PullNum int `json:"pull_num"`
	// MergedPulls are the pull requests merged since the project's last apply.
	MergedPulls []int  `json:"merged_pulls"`
	PlanHash    string `json:"plan_hash"`
	PlanSummary string `json:"plan_summary"`
	PlanOutput  string `json:"plan_output"`
	State       string `json:"state"`
	// Output is the error of a failed plan or the result of an apply.
	Output     string    `json:"output"`
	AppliedBy  string    `json:"applied_by,omitempty"`
	ApprovalID string    `json:"approval_id,omitempty"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// DeploymentID names the deployment of one project on one branch of a repo.
func DeploymentID(repo, ref, dir, workspace, project string) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{repo, ref, dir, workspace, project}, "\x00")))
	return base64.RawURLEncoding.EncodeToString(sum[:12])
}

// ID names this deployment.
func (d Deployment) ID() string {
	return DeploymentID(d.Repo, d.Ref, d.RepoRelDir, d.Workspace, d.ProjectName)
}

// approvalChallenge is the WebAuthn challenge for applying d: it commits to
// the project, the planned commit, the plan file's hash, the person applying,
// and this approval's ID and deadline, so a signature approves this plan once.
func approvalChallenge(d Deployment, login, id string, expires time.Time) []byte {
	b, _ := json.Marshal(struct {
		Purpose   string `json:"purpose"`
		Repo      string `json:"repo"`
		Project   string `json:"project"`
		Dir       string `json:"dir"`
		Workspace string `json:"workspace"`
		Ref       string `json:"ref"`
		Commit    string `json:"commit"`
		PlanHash  string `json:"plan_hash"`
		User      string `json:"user"`
		ID        string `json:"id"`
		Expires   int64  `json:"expires"`
	}{"atlantis-verified-human-apply-v2", d.Repo, d.ProjectName, d.RepoRelDir, d.Workspace, d.Ref, d.Commit, d.PlanHash, strings.ToLower(login), id, expires.Unix()})
	sum := sha256.Sum256(b)
	return sum[:]
}
