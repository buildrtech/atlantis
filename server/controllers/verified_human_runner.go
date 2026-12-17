// Copyright 2025 The Atlantis Authors
// SPDX-License-Identifier: Apache-2.0

package controllers

import (
	"errors"
	"fmt"
	"os/exec"
	"strings"

	"github.com/runatlantis/atlantis/server/core/verifiedhuman"
	"github.com/runatlantis/atlantis/server/events"
	"github.com/runatlantis/atlantis/server/events/command"
	"github.com/runatlantis/atlantis/server/events/models"
)

// VerifiedHumanRunner plans and applies merged branches for the
// verifiedhuman service. It reuses the API controller's path for plans
// without a pull request, keeping each project's working directory between
// the plan and the key-approved apply.
type VerifiedHumanRunner struct {
	API                  *APIController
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

func (v *VerifiedHumanRunner) context(d verifiedhuman.Deployment, baseRepo models.Repo, headRef string) *command.Context {
	a := v.API
	return &command.Context{
		HeadRepo: baseRepo,
		Pull: models.PullRequest{
			Num:                      d.PullNum,
			BaseBranch:               d.Ref,
			HeadBranch:               headRef,
			HeadCommit:               headRef,
			BaseRepo:                 baseRepo,
			HardenedNonPRRefCheckout: true,
		},
		Scope:                     a.Scope,
		Log:                       a.Logger.With("repo", d.Repo, "verified-human", d.ID()),
		API:                       true,
		SkipPRModifiedFiles:       true,
		SkipPRRequirements:        true,
		SuppressVCSStatus:         true,
		FailOnTeamAllowlistDenied: true,
		SortByExecutionOrder:      true,
		ExactProjectNameMatching:  true,
	}
}

func (v *VerifiedHumanRunner) request(d verifiedhuman.Deployment) *APIRequest {
	return &APIRequest{
		Repository: d.Repo,
		Ref:        d.Ref,
		Type:       models.Github.String(),
		Paths:      []APIRequestPath{{ProjectName: d.ProjectName, Directory: d.RepoRelDir, Workspace: d.Workspace}},
	}
}

// Plan checks out the tip of d.Ref and plans d's project there.
func (v *VerifiedHumanRunner) Plan(d verifiedhuman.Deployment) (verifiedhuman.PlanResult, error) {
	a := v.API
	baseRepo, err := v.repo(d.Repo)
	if err != nil {
		return verifiedhuman.PlanResult{}, err
	}
	ctx := v.context(d, baseRepo, d.Ref)
	if err := a.apiSetup(ctx, command.Plan); err != nil {
		return verifiedhuman.PlanResult{}, err
	}
	result, err := a.apiPlan(v.request(d), ctx)
	if err != nil {
		return verifiedhuman.PlanResult{}, err
	}
	// Plans take project locks; the apply takes them again.
	a.Locker.UnlockByPull(ctx.HeadRepo.FullName, ctx.Pull.Num) // nolint: errcheck
	if ctx.CommandSkipped || len(result.ProjectResults) == 0 {
		return verifiedhuman.PlanResult{}, errors.New("Atlantis found no project to plan at this path; check atlantis.yaml")
	}
	if len(result.ProjectResults) != 1 {
		return verifiedhuman.PlanResult{}, fmt.Errorf("expected one project, found %d", len(result.ProjectResults))
	}
	res := result.ProjectResults[0]
	switch {
	case res.Error != nil:
		return verifiedhuman.PlanResult{}, res.Error
	case res.Failure != "":
		return verifiedhuman.PlanResult{}, errors.New(res.Failure)
	case res.PlanSuccess == nil:
		return verifiedhuman.PlanResult{}, errors.New("plan produced no result")
	}
	ps := res.PlanSuccess
	return verifiedhuman.PlanResult{
		Commit:    ctx.Pull.HeadCommit,
		PlanHash:  ps.PlanHash,
		Summary:   ps.DiffSummary(),
		Output:    ps.TerraformOutput,
		NoChanges: ps.NoChanges(),
	}, nil
}

// Apply applies the plan recorded for d. The project runner refuses unless
// the plan file's hash equals d.PlanHash, the hash the key signed.
func (v *VerifiedHumanRunner) Apply(d verifiedhuman.Deployment) (string, error) {
	a := v.API
	baseRepo, err := v.repo(d.Repo)
	if err != nil {
		return "", err
	}
	// A commit SHA as the head ref pins the apply to the planned commit, so
	// later merges to the branch can't change what runs.
	ctx := v.context(d, baseRepo, d.Commit)
	teams, err := a.VCSClient.GetTeamNamesForUser(ctx.Log, baseRepo, models.User{Username: d.AppliedBy})
	if err != nil {
		return "", fmt.Errorf("fetching teams of @%s: %w", d.AppliedBy, err)
	}
	ctx.User = models.User{Username: d.AppliedBy, Teams: teams}
	ctx.TeamAllowlistChecker = v.TeamAllowlistChecker

	repoDir, err := a.WorkingDir.GetWorkingDir(baseRepo, ctx.Pull, events.DefaultWorkspace)
	if err != nil {
		return "", fmt.Errorf("finding the planned checkout: %w", err)
	}
	out, err := exec.Command("git", "-C", repoDir, "rev-parse", "HEAD").Output()
	if err != nil {
		return "", fmt.Errorf("reading the planned checkout: %w", err)
	}
	if head := strings.TrimSpace(string(out)); head != d.Commit {
		return "", fmt.Errorf("the checkout is at %s, not the planned commit %s; plan again", head, d.Commit)
	}

	ctx.PullStatus = &models.PullStatus{
		Pull: ctx.Pull,
		Projects: []models.ProjectStatus{{
			Workspace:   d.Workspace,
			RepoRelDir:  d.RepoRelDir,
			ProjectName: d.ProjectName,
			Status:      models.PlannedPlanStatus,
			PlanHash:    d.PlanHash,
		}},
	}
	req := v.request(d)
	req.Ref = d.Commit
	cmds, ccs, err := req.getCommands(ctx, command.Apply, a.ProjectCommandBuilder.BuildApplyCommands)
	if err != nil {
		return "", err
	}
	if len(cmds) != 1 {
		return "", fmt.Errorf("expected one project to apply, found %d", len(cmds))
	}
	cmds[0].VerifiedHumanPlanHash = d.PlanHash
	if err := a.runPreHooks(ctx, ccs[0]); err != nil {
		return "", err
	}
	res := events.RunOneProjectCmd(a.ProjectApplyCommandRunner.Apply, cmds[0])
	a.PostWorkflowHooksCommandRunner.RunPostHooks(ctx, ccs[0]) // nolint: errcheck
	a.Locker.UnlockByPull(ctx.HeadRepo.FullName, ctx.Pull.Num) // nolint: errcheck
	switch {
	case res.Error != nil:
		return "", res.Error
	case res.Failure != "":
		return "", errors.New(res.Failure)
	}
	return res.ApplySuccess, nil
}

// MayApply reports whether login's teams may run apply under the team
// allowlist. Without an allowlist, every mapped user may apply.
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
		API:         true,
	}, teams, command.Apply.String()), nil
}

// Comment posts on a pull request.
func (v *VerifiedHumanRunner) Comment(repo string, pullNum int, body string) error {
	baseRepo, err := v.repo(repo)
	if err != nil {
		return err
	}
	return v.API.VCSClient.CreateComment(v.API.Logger, baseRepo, pullNum, body, command.Apply.String())
}
