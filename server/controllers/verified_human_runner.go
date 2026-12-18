// Copyright 2025 The Atlantis Authors
// SPDX-License-Identifier: Apache-2.0

package controllers

import (
	"cmp"
	"errors"
	"fmt"
	"slices"

	"github.com/runatlantis/atlantis/server/core/verifiedhuman"
	"github.com/runatlantis/atlantis/server/events"
	"github.com/runatlantis/atlantis/server/events/command"
	"github.com/runatlantis/atlantis/server/events/models"
)

// VerifiedHumanRunner reads pull requests' plans for the verifiedhuman
// service and applies them through Atlantis's apply command, the same path an
// `atlantis apply` comment takes, carrying the passkey approval. That path
// applies only the approved plan files and then merges the pull request when
// automerge is on.
type VerifiedHumanRunner struct {
	API                  *APIController
	PullGetter           events.GithubPullGetter
	PullStatuses         events.PullStatusFetcher
	CommandRunner        events.CommandRunner
	TeamAllowlistChecker command.TeamAllowlistChecker
}

func (v *VerifiedHumanRunner) repo(fullName string) (models.Repo, error) {
	a := v.API
	cloneURL, err := a.VCSClient.GetCloneURL(a.Logger, models.Github, fullName)
	if err != nil {
		return models.Repo{}, err
	}
	return a.Parser.ParseAPIPlanRequest(models.Github, fullName, cloneURL)
}

// Pull returns the pull request's live head and the plans Atlantis recorded.
func (v *VerifiedHumanRunner) Pull(repo string, num int) (verifiedhuman.Pull, error) {
	baseRepo, err := v.repo(repo)
	if err != nil {
		return verifiedhuman.Pull{}, err
	}
	gh, err := v.PullGetter.GetPullRequest(v.API.Logger, baseRepo, num)
	if err != nil {
		return verifiedhuman.Pull{}, fmt.Errorf("fetching pull request: %w", err)
	}
	pull, _, _, err := v.API.Parser.ParseGithubPull(v.API.Logger, gh)
	if err != nil {
		return verifiedhuman.Pull{}, err
	}
	out := verifiedhuman.Pull{
		Repo: repo, Num: num, Title: gh.GetTitle(), URL: pull.URL, Author: pull.Author,
		HeadCommit: pull.HeadCommit, Open: pull.State == models.OpenPullState, Merged: gh.GetMerged(),
	}
	status, err := v.PullStatuses.GetPullStatus(pull)
	if err != nil {
		return out, fmt.Errorf("reading recorded plans: %w", err)
	}
	if status != nil {
		for _, p := range status.Projects {
			// Apply runs a no-changes plan too, so the approval must sign it
			// like any other, or that project fails the verified_human
			// requirement and the pull request never merges.
			applies := p.Status == models.PlannedPlanStatus || p.Status == models.PlannedNoChangesPlanStatus ||
				p.Status == models.PassedPolicyCheckStatus || p.Status == models.ErroredApplyStatus
			pending := p.PlanHash != "" && applies
			out.Projects = append(out.Projects, verifiedhuman.Project{
				ProjectName: p.ProjectName, RepoRelDir: p.RepoRelDir, Workspace: p.Workspace,
				Status: p.Status.String(), PlanHash: p.PlanHash, Summary: p.PlanSummary, Pending: pending,
			})
			if out.Blocker == "" && p.Status == models.ErroredPlanStatus {
				out.Blocker = fmt.Sprintf("the plan of %s failed; fix it and push", p.RepoRelDir)
			}
			if out.Blocker == "" && (p.Status == models.PlannedPlanStatus || p.Status == models.PlannedNoChangesPlanStatus) && p.PlanHash == "" {
				out.Blocker = fmt.Sprintf("the plan of %s has no recorded hash; comment \"atlantis plan\"", p.RepoRelDir)
			}
		}
	}
	switch {
	case out.Merged:
		out.Blocker = "this pull request is already merged"
	case !out.Open:
		out.Blocker = "this pull request is closed"
	case status == nil || len(status.Projects) == 0:
		out.Blocker = "Atlantis has no plans for this pull request"
	case status.Pull.HeadCommit != pull.HeadCommit:
		out.Blocker = "the pull request has new commits since its last plan; wait for the plan or comment \"atlantis plan\""
	}
	return out, nil
}

// PendingPulls lists pull requests holding project locks, which every
// planned and unapplied pull request does.
func (v *VerifiedHumanRunner) PendingPulls() ([]verifiedhuman.PullRef, error) {
	locks, err := v.API.Locker.List()
	if err != nil {
		return nil, err
	}
	var refs []verifiedhuman.PullRef
	for _, l := range locks {
		ref := verifiedhuman.PullRef{Repo: l.Pull.BaseRepo.FullName, Num: l.Pull.Num}
		if ref.Num > 0 && !slices.Contains(refs, ref) {
			refs = append(refs, ref)
		}
	}
	slices.SortFunc(refs, func(a, b verifiedhuman.PullRef) int {
		return cmp.Or(cmp.Compare(a.Repo, b.Repo), cmp.Compare(b.Num, a.Num))
	})
	return refs, nil
}

// MayApply reports whether login's teams may run apply under the team
// allowlist. Without an allowlist, everyone may apply.
func (v *VerifiedHumanRunner) MayApply(repo, login string) (bool, error) {
	if v.TeamAllowlistChecker == nil || !v.TeamAllowlistChecker.HasRules() {
		return true, nil
	}
	baseRepo, err := v.repo(repo)
	if err != nil {
		return false, err
	}
	teams, err := v.API.VCSClient.GetTeamNamesForUser(v.API.Logger, baseRepo, models.User{Username: login})
	if err != nil {
		return false, err
	}
	return v.TeamAllowlistChecker.IsCommandAllowedForAnyTeam(models.TeamAllowlistCheckerContext{
		BaseRepo:    baseRepo,
		CommandName: command.Apply.String(),
		Log:         v.API.Logger,
		User:        models.User{Username: login, Teams: teams},
	}, teams, command.Apply.String()), nil
}

// Apply runs `atlantis apply` for the pull request as login, carrying the
// approval, and reports whether every approved project applied. The apply
// command comments its results on the pull request as usual.
func (v *VerifiedHumanRunner) Apply(repo string, num int, login string, approval verifiedhuman.Approval) error {
	baseRepo, err := v.repo(repo)
	if err != nil {
		return err
	}
	hashes := map[string]string{}
	for _, p := range approval.Projects {
		hashes[events.VerifiedHumanProjectKey(p.RepoRelDir, p.Workspace, p.ProjectName)] = p.PlanHash
	}
	v.CommandRunner.RunCommentCommand(baseRepo, nil, nil, models.User{Username: login}, num, &events.CommentCommand{
		Name:          command.Apply,
		VerifiedHuman: &events.VerifiedHumanApproval{HeadCommit: approval.HeadCommit, PlanHashes: hashes},
	})
	after, err := v.Pull(repo, num)
	if err != nil {
		return err
	}
	if after.Merged {
		return nil
	}
	for _, p := range after.Projects {
		if hashes[events.VerifiedHumanProjectKey(p.RepoRelDir, p.Workspace, p.ProjectName)] != "" && p.Status != models.AppliedPlanStatus.String() {
			return fmt.Errorf("%s didn't apply (%s); see the pull request's comments", p.Name(), p.Status)
		}
	}
	return errors.New("every project applied, but Atlantis didn't merge the pull request; see its comments")
}
