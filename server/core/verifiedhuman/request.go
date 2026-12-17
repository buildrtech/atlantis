// Copyright 2025 The Atlantis Authors
// SPDX-License-Identifier: Apache-2.0

// Package verifiedhuman implements the verified_human apply requirement: an
// apply waits until the person who commented `atlantis apply` approves the
// exact plans with a WebAuthn passkey or security key that verifies them with a
// PIN or biometric.
package verifiedhuman

import (
	"crypto/sha256"
	"encoding/json"
	"slices"
	"strings"
	"time"
)

// ProjectPlan is one project's plan as an approval names it.
type ProjectPlan struct {
	ProjectName string `json:"project_name"`
	RepoRelDir  string `json:"dir"`
	Workspace   string `json:"workspace"`
	// PlanHash is the SHA-256 Atlantis recorded for the plan file when it
	// was planned. Apply refuses any other file.
	PlanHash string `json:"plan_hash"`
	// PlanSummary is display text only and is not part of the digest.
	PlanSummary string `json:"-"`
}

// Request describes one apply that needs a verified human.
type Request struct {
	Repo       string        `json:"repo"`
	PullNum    int           `json:"pull"`
	HeadCommit string        `json:"head_commit"`
	BaseBranch string        `json:"base_branch"`
	User       string        `json:"user"`
	Projects   []ProjectPlan `json:"projects"`
	// PullURL is display text only and is not part of the digest.
	PullURL string `json:"-"`
}

// Digest identifies the plans a request would apply. Two requests with the
// same digest apply the same plan files for the same person at the same
// commit, whatever order their projects are listed in.
func (r Request) Digest() []byte {
	c := r
	c.User = strings.ToLower(c.User)
	c.Projects = slices.Clone(r.Projects)
	slices.SortFunc(c.Projects, func(a, b ProjectPlan) int {
		return strings.Compare(a.ProjectName+"\x00"+a.RepoRelDir+"\x00"+a.Workspace, b.ProjectName+"\x00"+b.RepoRelDir+"\x00"+b.Workspace)
	})
	// Marshaling a struct of strings, ints, and a slice cannot fail.
	b, _ := json.Marshal(c)
	sum := sha256.Sum256(b)
	return sum[:]
}

// approvalChallenge is the WebAuthn challenge for one approval: the request's
// digest plus the approval's ID and deadline, so a signature approves these
// plans through this approval only.
func approvalChallenge(digest []byte, id string, expires time.Time) []byte {
	b, _ := json.Marshal(struct {
		Purpose string `json:"purpose"`
		Digest  []byte `json:"digest"`
		ID      string `json:"id"`
		Expires int64  `json:"expires"`
	}{"atlantis-verified-human-apply-v1", digest, id, expires.Unix()})
	sum := sha256.Sum256(b)
	return sum[:]
}
