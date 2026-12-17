// Copyright 2025 The Atlantis Authors
// SPDX-License-Identifier: Apache-2.0

package controllers_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	. "github.com/petergtz/pegomock/v4"
	"github.com/runatlantis/atlantis/server/controllers"
	"github.com/runatlantis/atlantis/server/core/boltdb"
	"github.com/runatlantis/atlantis/server/core/config"
	"github.com/runatlantis/atlantis/server/core/config/raw"
	"github.com/runatlantis/atlantis/server/core/config/valid"
	"github.com/runatlantis/atlantis/server/core/locking"
	"github.com/runatlantis/atlantis/server/core/runtime"
	runtimemocks "github.com/runatlantis/atlantis/server/core/runtime/mocks"
	"github.com/runatlantis/atlantis/server/core/terraform"
	terraform_mocks "github.com/runatlantis/atlantis/server/core/terraform/mocks"
	"github.com/runatlantis/atlantis/server/core/terraform/tfclient"
	"github.com/runatlantis/atlantis/server/core/verifiedhuman"
	"github.com/runatlantis/atlantis/server/events"
	"github.com/runatlantis/atlantis/server/events/command"
	emocks "github.com/runatlantis/atlantis/server/events/mocks"
	"github.com/runatlantis/atlantis/server/events/models"
	vcsmocks "github.com/runatlantis/atlantis/server/events/vcs/mocks"
	"github.com/runatlantis/atlantis/server/events/webhooks"
	jobmocks "github.com/runatlantis/atlantis/server/jobs/mocks"
	"github.com/runatlantis/atlantis/server/logging"
	"github.com/runatlantis/atlantis/server/metrics/metricstest"
	. "github.com/runatlantis/atlantis/testing"
)

type noopWebhooks struct{}

func (noopWebhooks) Send(_ logging.SimpleLogging, _ webhooks.ApplyResult) error { return nil }

type staticLockURL struct{}

func (staticLockURL) GenerateLockURL(_ string) string { return "lock-url" }

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	Assert(t, err == nil, "git %s: %s", strings.Join(args, " "), out)
	return strings.TrimSpace(string(out))
}

// newVerifiedHumanRunner wires a VerifiedHumanRunner to real git, Terraform,
// and BoltDB, with a GitHub repo whose clone URL points at originDir.
func newVerifiedHumanRunner(t *testing.T, originDir string) *controllers.VerifiedHumanRunner {
	if _, err := exec.LookPath("terraform"); err != nil {
		t.Skip("terraform must be installed to run this test")
	}
	RegisterMockTestingT(t)
	logger := logging.NewNoopLogger(t)
	dataDir := t.TempDir()
	for _, d := range []string{"bin", "cache"} {
		Ok(t, os.MkdirAll(filepath.Join(dataDir, d), 0700))
	}
	outputHandler := jobmocks.NewMockProjectCommandOutputHandler()
	tf, err := tfclient.NewClient(logger, terraform.NewDistributionTerraformWithDownloader(terraform_mocks.NewMockDownloader()),
		filepath.Join(dataDir, "bin"), filepath.Join(dataDir, "cache"), "", "", "", "default-tf-version", "https://releases.hashicorp.com", true, false, outputHandler)
	Ok(t, err)
	db, err := boltdb.New(dataDir)
	Ok(t, err)
	t.Cleanup(func() { db.Close() }) // nolint: errcheck

	vcsClient := vcsmocks.NewMockClient()
	When(vcsClient.GetCloneURL(Any[logging.SimpleLogging](), Any[models.VCSHostType](), Any[string]())).ThenReturn("https://github.com/owner/repo.git", nil)
	globalCfg := valid.NewGlobalCfgFromArgs(valid.GlobalCfgArgs{AllowAllRepoSettings: true})
	globalCfg.Repos[0].ApplyRequirements = []string{raw.VerifiedHumanRequirement}
	workingDir := &events.FileWorkspace{DataDir: dataDir, TestingOverrideHeadCloneURL: "file://" + originDir}
	dirLocker := events.NewDefaultWorkingDirLocker()
	scope := metricstest.NewLoggingScope(t, logger, "atlantis")
	planStore := &runtime.LocalPlanStore{}
	distribution, version := tf.DefaultDistribution(), tf.DefaultVersion()
	builder := events.NewProjectCommandBuilder(false, &config.ParserValidator{}, &events.DefaultProjectFinder{}, vcsClient, workingDir, dirLocker,
		globalCfg, &events.DefaultPendingPlanFinder{}, &events.CommentParser{GithubUser: "github-user", ExecutableName: "atlantis", AllowCommands: command.AllCommentCommands},
		false, false, false, false, false, "", "**/*.tf", false, "", false, false, "auto", scope, tf, planStore)
	showStep, err := runtime.NewShowStepRunner(tf, distribution, version)
	Ok(t, err)
	projectRunner := &events.DefaultProjectCommandRunner{
		VcsClient:                 vcsClient,
		Locker:                    &events.DefaultProjectLocker{Locker: locking.NewClient(db), NoOpLocker: locking.NewNoOpLocker(), VCSClient: vcsClient, ExecutableName: "atlantis"},
		LockURLGenerator:          staticLockURL{},
		InitStepRunner:            &runtime.InitStepRunner{TerraformExecutor: tf, DefaultTFDistribution: distribution, DefaultTFVersion: version},
		PlanStepRunner:            runtime.NewPlanStepRunner(tf, distribution, version, runtimemocks.NewMockStatusUpdater(), runtimemocks.NewMockAsyncTFExec(), planStore),
		ShowStepRunner:            showStep,
		ApplyStepRunner:           &runtime.ApplyStepRunner{TerraformExecutor: tf, PlanStore: planStore},
		RunStepRunner:             &runtime.RunStepRunner{TerraformExecutor: tf, DefaultTFDistribution: distribution, DefaultTFVersion: version, ProjectCmdOutputHandler: outputHandler},
		WorkingDir:                workingDir,
		Webhooks:                  noopWebhooks{},
		WorkingDirLocker:          dirLocker,
		CommandRequirementHandler: &events.DefaultCommandRequirementHandler{WorkingDir: workingDir},
		CancellationTracker:       events.NewCancellationTracker(),
		ApplyPlanValidator:        &events.DefaultApplyPlanValidator{PullStatusFetcher: db},
		PlanStore:                 planStore,
	}
	statusUpdater := emocks.NewMockCommitStatusUpdater()
	allowlist, err := events.NewRepoAllowlistChecker("*")
	Ok(t, err)
	api := &controllers.APIController{
		Locker:                    locking.NewClient(db),
		Logger:                    logger,
		Parser:                    &events.EventParser{GithubUser: "github-user", GithubToken: "github-token"},
		ProjectCommandBuilder:     builder,
		ProjectPlanCommandRunner:  projectRunner,
		ProjectApplyCommandRunner: projectRunner,
		PreWorkflowHooksCommandRunner: &events.DefaultPreWorkflowHooksCommandRunner{
			VCSClient: vcsClient, GlobalCfg: globalCfg, WorkingDirLocker: dirLocker, WorkingDir: workingDir,
			PreWorkflowHookRunner: runtimemocks.NewMockPreWorkflowHookRunner(), CommitStatusUpdater: statusUpdater,
			Router: emocks.NewMockPreWorkflowHookURLGenerator(),
		},
		PostWorkflowHooksCommandRunner: &events.DefaultPostWorkflowHooksCommandRunner{
			VCSClient: vcsClient, GlobalCfg: globalCfg, WorkingDirLocker: dirLocker, WorkingDir: workingDir,
			PostWorkflowHookRunner: runtimemocks.NewMockPostWorkflowHookRunner(), CommitStatusUpdater: statusUpdater,
			Router: emocks.NewMockPostWorkflowHookURLGenerator(),
		},
		RepoAllowlistChecker: allowlist,
		Scope:                scope,
		VCSClient:            vcsClient,
		WorkingDir:           workingDir,
		WorkingDirLocker:     dirLocker,
		CommitStatusUpdater:  statusUpdater,
	}
	return &controllers.VerifiedHumanRunner{API: api}
}

// The runner plans the tip of main and applies only a plan whose hash is the
// one the key signed, at the commit that was planned.
func TestVerifiedHumanRunner_PlanAndApplyMergedBranch(t *testing.T) {
	origin := t.TempDir()
	Ok(t, os.WriteFile(filepath.Join(origin, "main.tf"), []byte("resource \"terraform_data\" \"a\" {}\nresource \"terraform_data\" \"b\" {}\n"), 0600))
	git(t, origin, "init", "-q", "-b", "main")
	git(t, origin, "config", "user.email", "test@example.com")
	git(t, origin, "config", "user.name", "test")
	git(t, origin, "add", ".")
	git(t, origin, "commit", "-q", "-m", "merged change")
	mergedCommit := git(t, origin, "rev-parse", "HEAD")

	runner := newVerifiedHumanRunner(t, origin)
	d := verifiedhuman.Deployment{Repo: "owner/repo", Ref: "main", RepoRelDir: ".", Workspace: "default", PullNum: -4242, AppliedBy: "mattc"}

	plan, err := runner.Plan(d)
	Ok(t, err)
	Equals(t, mergedCommit, plan.Commit)
	Equals(t, "Plan: 2 to add, 0 to change, 0 to destroy.", plan.Summary)
	Assert(t, len(plan.PlanHash) == 64 && !plan.NoChanges, "plan %+v", plan)
	d.Commit, d.PlanHash = plan.Commit, plan.PlanHash

	// A key approval for any other plan file is refused before Terraform runs.
	wrong := d
	wrong.PlanHash = strings.Repeat("0", 64)
	_, err = runner.Apply(wrong)
	Assert(t, err != nil && strings.Contains(err.Error(), "does not match the plan that was recorded"), "an apply with the wrong plan hash ran: %v", err)

	// The refused apply discarded its plan, so plan again.
	plan, err = runner.Plan(d)
	Ok(t, err)
	Equals(t, mergedCommit, plan.Commit)
	d.PlanHash = plan.PlanHash

	// A merge after the plan doesn't change what the approved apply runs.
	Ok(t, os.WriteFile(filepath.Join(origin, "extra.tf"), []byte("resource \"terraform_data\" \"c\" {}\n"), 0600))
	git(t, origin, "add", ".")
	git(t, origin, "commit", "-q", "-m", "later merge")

	out, err := runner.Apply(d)
	Ok(t, err)
	Assert(t, strings.Contains(out, "Apply complete! Resources: 2 added"), "apply output: %s", out)

	// The applied plan file is gone, so the same approval can't apply twice.
	_, err = runner.Apply(d)
	Assert(t, err != nil, "an applied plan was applied again")
}
