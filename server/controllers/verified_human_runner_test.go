// Copyright 2025 The Atlantis Authors
// SPDX-License-Identifier: Apache-2.0

package controllers_test

import (
	"testing"

	github "github.com/google/go-github/v88/github"
	. "github.com/petergtz/pegomock/v4"
	"github.com/runatlantis/atlantis/server/controllers"
	. "github.com/runatlantis/atlantis/server/events/mocks"
	"github.com/runatlantis/atlantis/server/events/models"
	. "github.com/runatlantis/atlantis/server/events/vcs/mocks"
	"github.com/runatlantis/atlantis/server/logging"
	. "github.com/runatlantis/atlantis/testing"
)

type fixedPullStatus struct{ status *models.PullStatus }

func (f fixedPullStatus) GetPullStatus(models.PullRequest) (*models.PullStatus, error) {
	return f.status, nil
}

// Apply runs every planned project, including one whose plan has no changes,
// so the passkey approval has to sign all of them. Otherwise the no-changes
// project fails the verified_human requirement and the PR never merges.
func TestVerifiedHumanRunner_PullSignsNoChangesProjects(t *testing.T) {
	RegisterMockTestingT(t)
	logger := logging.NewNoopLogger(t)
	repo := models.Repo{FullName: "owner/repo", VCSHost: models.VCSHost{Hostname: "github.com", Type: models.Github}}
	pull := models.PullRequest{Num: 7, HeadCommit: "abc", State: models.OpenPullState, BaseRepo: repo}

	vcsClient := NewMockClient()
	When(vcsClient.GetCloneURL(Any[logging.SimpleLogging](), Any[models.VCSHostType](), Eq("owner/repo"))).ThenReturn("https://github.com/owner/repo.git", nil)
	parser := NewMockEventParsing()
	When(parser.ParseAPIPlanRequest(Any[models.VCSHostType](), Eq("owner/repo"), Any[string]())).ThenReturn(repo, nil)
	When(parser.ParseGithubPull(Any[logging.SimpleLogging](), Any[*github.PullRequest]())).ThenReturn(pull, repo, repo, nil)
	pullGetter := NewMockGithubPullGetter()
	When(pullGetter.GetPullRequest(Any[logging.SimpleLogging](), Any[models.Repo](), Eq(7))).ThenReturn(&github.PullRequest{}, nil)

	runner := controllers.VerifiedHumanRunner{
		API:        &controllers.APIController{Logger: logger, Parser: parser, VCSClient: vcsClient},
		PullGetter: pullGetter,
		PullStatuses: fixedPullStatus{&models.PullStatus{
			Pull: pull,
			Projects: []models.ProjectStatus{
				{ProjectName: "forge-preview", RepoRelDir: "infrastructure/preview", Workspace: "default", Status: models.PlannedPlanStatus, PlanHash: "aaa"},
				{ProjectName: "forge-prod", RepoRelDir: "infrastructure/prod", Workspace: "default", Status: models.PlannedNoChangesPlanStatus, PlanHash: "bbb"},
				{ProjectName: "done", RepoRelDir: "infrastructure/done", Workspace: "default", Status: models.AppliedPlanStatus},
			},
		}},
	}

	got, err := runner.Pull("owner/repo", 7)
	Ok(t, err)
	Equals(t, "", got.Blocker)
	pending := map[string]bool{}
	for _, p := range got.Projects {
		pending[p.ProjectName] = p.Pending
	}
	Equals(t, map[string]bool{"forge-preview": true, "forge-prod": true, "done": false}, pending)
}
