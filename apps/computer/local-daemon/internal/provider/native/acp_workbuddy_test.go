package native

import (
	"context"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestWorkBuddyLoginURLValidation(t *testing.T) {
	frame := func(raw string) acpFrame {
		params, err := json.Marshal(map[string]string{"authUrl": raw})
		if err != nil {
			t.Fatal(err)
		}
		return acpFrame{Method: "_codebuddy.ai/authUrl", Params: params}
	}
	valid := "https://www.workbuddy.cn/login?platform=workbuddy&state=test-state&version=2.176.0"
	if got, ok := workBuddyLoginURL(frame(valid)); !ok || got != valid {
		t.Fatalf("official WorkBuddy URL rejected: got=%q ok=%v", got, ok)
	}
	for _, raw := range []string{
		"https://evil.example/login?platform=workbuddy&state=test-state",
		"https://www.workbuddy.cn.evil.example/login?platform=workbuddy&state=test-state",
		"https://www.workbuddy.cn:444/login?platform=workbuddy&state=test-state",
		"https://user@www.workbuddy.cn/login?platform=workbuddy&state=test-state",
		"http://www.workbuddy.cn/login?platform=workbuddy&state=test-state",
		"https://www.workbuddy.cn/other?platform=workbuddy&state=test-state",
		"https://www.workbuddy.cn/login?platform=workbuddy",
		"https://www.workbuddy.cn/login?platform=other&state=test-state",
		"https://www.workbuddy.cn/login?platform=workbuddy&state=one&state=two",
		valid + "#fragment",
	} {
		if got, ok := workBuddyLoginURL(frame(raw)); ok {
			t.Fatalf("unsafe WorkBuddy URL accepted: %q", got)
		}
	}
	other := frame(valid)
	other.Method = "session/update"
	if _, ok := workBuddyLoginURL(other); ok {
		t.Fatal("unrelated ACP notification must not open a browser")
	}
}

func TestWorkBuddyAuthenticationHookIsCuratedOnly(t *testing.T) {
	workbuddy := newExternalACPRuntime(Profile{HarnessID: "workbuddy"}).(*acpRuntime)
	if workbuddy.dialect.OpenCall == nil {
		t.Fatal("curated WorkBuddy runtime is missing authentication")
	}
	generic := newExternalACPRuntime(Profile{HarnessID: "other-acp"}).(*acpRuntime)
	if generic.dialect.OpenCall != nil {
		t.Fatal("generic local ACP harness must not inherit WorkBuddy browser authentication")
	}
}

func TestWorkBuddyProbeRequiresExplicitAuthentication(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	recordFile := filepath.Join(t.TempDir(), "probe.jsonl")
	inv := profileInvocation(exe, nil, map[string]string{
		stdACPFakeEnv:       "workbuddy",
		stdACPFakeRecordEnv: recordFile,
	})
	background, err := ProbeACPCatalog(t.Context(), inv, ACPProbeOptions{
		ProviderID: "workbuddy", DisplayName: "WorkBuddy", TempBase: t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !background.AuthenticationRequired || len(background.Models.Models) != 0 {
		t.Fatalf("background WorkBuddy probe = %+v, want authentication required", background)
	}

	originalOpen := workBuddyBrowserOpen
	browserOpens := 0
	var browserMu sync.Mutex
	workBuddyBrowserOpen = func(_ context.Context, _ string) error {
		browserMu.Lock()
		browserOpens++
		browserMu.Unlock()
		return nil
	}
	t.Cleanup(func() { workBuddyBrowserOpen = originalOpen })
	interactive, err := ProbeACPCatalog(t.Context(), inv, ACPProbeOptions{
		ProviderID: "workbuddy", DisplayName: "WorkBuddy", TempBase: t.TempDir(),
		InteractiveWorkBuddyAuth: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	browserMu.Lock()
	opens := browserOpens
	browserMu.Unlock()
	if interactive.AuthenticationRequired || len(interactive.Models.Models) != 2 || opens != 1 {
		t.Fatalf("interactive WorkBuddy probe = %+v, browser opens = %d", interactive, opens)
	}
	recorded, err := os.ReadFile(recordFile)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(recorded), `"method":"authenticate"`) != 1 {
		t.Fatalf("background probe must not authenticate; record:\n%s", recorded)
	}
}

func TestWorkBuddyExternalRuntimeLifecycle(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	withResidentCap(t, acpExternalResidents, DefaultResidentCap)
	t.Cleanup(func() { _, _ = acpExternalResidents.invalidateAll("test_cleanup", nil) })

	var browserMu sync.Mutex
	var browserURLs []string
	originalOpen := workBuddyBrowserOpen
	workBuddyBrowserOpen = func(_ context.Context, target string) error {
		u, parseErr := url.Parse(target)
		if parseErr != nil || u.Query().Get("state") != "test-state" {
			t.Errorf("unexpected WorkBuddy login URL")
		}
		browserMu.Lock()
		browserURLs = append(browserURLs, target)
		browserMu.Unlock()
		return nil
	}
	t.Cleanup(func() { workBuddyBrowserOpen = originalOpen })
	browserCount := func() int {
		browserMu.Lock()
		defer browserMu.Unlock()
		return len(browserURLs)
	}

	workDir := t.TempDir()
	recordFile := filepath.Join(t.TempDir(), "workbuddy.jsonl")
	pidFile := filepath.Join(t.TempDir(), "pid.txt")
	profile := Profile{
		Program:     exe,
		HarnessID:   "workbuddy",
		HarnessName: "WorkBuddy",
		HarnessArgs: []string{"--serve", "--acp", "--acp-transport", "stdio"},
		ContextKey:  "workbuddy-context",
		AgentID:     "agent-workbuddy",
		Env: map[string]string{
			stdACPFakeEnv:       "workbuddy",
			stdACPFakeRecordEnv: recordFile,
			stdACPFakePIDEnv:    pidFile,
		},
	}
	rt := newExternalACPRuntime(profile)
	run1, err := rt.Start(t.Context(), "Hello WorkBuddy", RunSpec{Dir: workDir})
	if err != nil {
		t.Fatal(err)
	}
	_, out1 := drainAgy(t, run1)
	if out1.Status != statusCompleted || out1.SessionID != "std-sess-1" || out1.ExitConfirmed || out1.ExitUnconfirmed {
		t.Fatalf("first WorkBuddy outcome = %+v", out1)
	}
	if browserCount() != 1 {
		t.Fatalf("browser opens after first authentication = %d, want 1", browserCount())
	}
	pid1, _ := os.ReadFile(pidFile)

	run2, err := rt.Start(t.Context(), "Follow up", RunSpec{Dir: workDir, ResumeID: out1.SessionID})
	if err != nil {
		t.Fatal(err)
	}
	_, out2 := drainAgy(t, run2)
	if out2.Status != statusCompleted || out2.ExitConfirmed || out2.ExitUnconfirmed {
		t.Fatalf("warm WorkBuddy outcome = %+v", out2)
	}
	pid2, _ := os.ReadFile(pidFile)
	if string(pid1) == "" || string(pid1) != string(pid2) {
		t.Fatalf("WorkBuddy resident was not reused: pid1=%q pid2=%q", pid1, pid2)
	}
	if browserCount() != 1 {
		t.Fatal("warm WorkBuddy resident must not authenticate again")
	}

	if err := StopParkedExternalACPResidents("workbuddy", "test_cold_resume"); err != nil {
		t.Fatal(err)
	}
	run3, err := rt.Start(t.Context(), "After restart", RunSpec{Dir: workDir, ResumeID: out1.SessionID})
	if err != nil {
		t.Fatal(err)
	}
	_, out3 := drainAgy(t, run3)
	if out3.Status != statusCompleted || out3.SessionID != out1.SessionID || out3.ResumeRefused {
		t.Fatalf("cold WorkBuddy resume outcome = %+v", out3)
	}
	if browserCount() != 2 {
		t.Fatalf("cold WorkBuddy process authentication count = %d, want 2", browserCount())
	}

	cancelProfile := profile
	cancelProfile.ContextKey = "workbuddy-cancel"
	cancelRT := newExternalACPRuntime(cancelProfile)
	cancelCtx, cancelRun := context.WithCancel(t.Context())
	canceling, err := cancelRT.Start(cancelCtx, "cancel-me", RunSpec{Dir: workDir})
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		recorded, _ := os.ReadFile(recordFile)
		if strings.Contains(string(recorded), "cancel-me") {
			break
		}
		select {
		case _, ok := <-canceling.Events:
			if !ok {
				outcome := <-canceling.Outcome
				t.Fatalf("cancellable WorkBuddy run ended before prompt: %+v", outcome)
			}
		default:
		}
		if time.Now().After(deadline) {
			recorded, _ := os.ReadFile(recordFile)
			t.Fatalf("fake WorkBuddy did not receive cancellable prompt; record:\n%s", recorded)
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancelRun()
	_, cancelOutcome := drainAgy(t, canceling)
	if cancelOutcome.Status != statusAborted || !cancelOutcome.ExitConfirmed {
		t.Fatalf("cancelled WorkBuddy outcome = %+v", cancelOutcome)
	}

	recorded, err := os.ReadFile(recordFile)
	if err != nil {
		t.Fatal(err)
	}
	text := string(recorded)
	if strings.Count(text, `"method":"authenticate"`) != 3 {
		t.Fatalf("authenticate calls = %d, want 3\n%s", strings.Count(text, `"method":"authenticate"`), text)
	}
	if strings.Count(text, `"method":"session/load"`) != 1 {
		t.Fatalf("session/load calls = %d, want 1\n%s", strings.Count(text, `"method":"session/load"`), text)
	}
	if strings.Count(text, `"method":"session/cancel"`) != 1 {
		t.Fatalf("session/cancel calls = %d, want 1\n%s", strings.Count(text, `"method":"session/cancel"`), text)
	}
	if strings.Contains(text, `"method":"session/close"`) {
		t.Fatal("WorkBuddy runtime called unsupported session/close")
	}
}

func TestWorkBuddyExternalRuntimeAuthenticationFailure(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	profile := Profile{
		Program:     exe,
		HarnessID:   "workbuddy",
		HarnessName: "WorkBuddy",
		ContextKey:  "workbuddy-auth-error",
		Env:         map[string]string{stdACPFakeEnv: "workbuddy-auth-error"},
	}
	run, err := newExternalACPRuntime(profile).Start(t.Context(), "Hello", RunSpec{Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	_, outcome := drainAgy(t, run)
	if outcome.Status != statusFailed || outcome.FailureCode != "authentication_required" || !outcome.ExitConfirmed {
		t.Fatalf("authentication failure outcome = %+v", outcome)
	}
}
