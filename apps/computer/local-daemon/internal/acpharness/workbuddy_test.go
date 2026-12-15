package acpharness

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
)

func TestWorkBuddyBuiltinSpecAndRuntimeEnvironment(t *testing.T) {
	var spec Spec
	for _, candidate := range BuiltinSpecs() {
		if candidate.ID == "workbuddy" {
			spec = candidate
			break
		}
	}
	if spec.Source != "builtin" || spec.Command != "codebuddy" || !spec.DefaultEnabled || !spec.RequireLabeled {
		t.Fatalf("unexpected WorkBuddy spec: %+v", spec)
	}
	wantArgs := []string{"--serve", "--acp", "--acp-transport", "stdio", "--setting-sources", "", "--strict-mcp-config"}
	if !slices.Equal(spec.Args, wantArgs) {
		t.Fatalf("WorkBuddy args = %q, want %q", spec.Args, wantArgs)
	}
	if SanitizeIconSVG(spec.IconSVG) == "" {
		t.Fatal("WorkBuddy icon must pass the existing SVG sanitizer")
	}
	base := map[string]string{"HOME": t.TempDir(), "CODEBUDDY_FORCE_LITE_WB_BUNDLE": "0"}
	got := curatedHarnessRuntimeEnv(spec, base)
	if got["CODEBUDDY_FORCE_LITE_WB_BUNDLE"] != "1" || base["CODEBUDDY_FORCE_LITE_WB_BUNDLE"] != "0" {
		t.Fatalf("curated WorkBuddy environment was not isolated: got=%q base=%q", got["CODEBUDDY_FORCE_LITE_WB_BUNDLE"], base["CODEBUDDY_FORCE_LITE_WB_BUNDLE"])
	}
	local := spec
	local.Source = "local"
	if got := curatedHarnessRuntimeEnv(local, base); got["CODEBUDDY_FORCE_LITE_WB_BUNDLE"] != "0" {
		t.Fatal("local manifests must not receive curated WorkBuddy environment")
	}
}

func TestFindWorkBuddyExecutableOverrideAndAppBundle(t *testing.T) {
	writeExecutable := func(path string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	spec := Spec{ID: "workbuddy", Source: "builtin", Command: "codebuddy"}
	override := filepath.Join(t.TempDir(), "bin", "codebuddy")
	writeExecutable(override)
	entry, resolved, mod := findHarnessExecutable(spec, t.TempDir(), map[string]string{
		"LINGER_WORKBUDDY_PATH": override,
		"PATH":                  filepath.Join(t.TempDir(), "empty-path"),
	})
	if entry != override || resolved == "" || mod == 0 {
		t.Fatalf("explicit WorkBuddy override did not resolve: entry=%q resolved=%q mod=%d", entry, resolved, mod)
	}
	if entry, resolved, _ := findHarnessExecutable(spec, t.TempDir(), map[string]string{
		"LINGER_WORKBUDDY_PATH": "codebuddy",
		"PATH":                  filepath.Dir(override),
	}); entry != "" || resolved != "" {
		t.Fatal("relative WorkBuddy override must fail closed instead of falling back to PATH")
	}

	if runtime.GOOS != "darwin" {
		return
	}
	home := t.TempDir()
	bundled := filepath.Join(home, "Applications", "WorkBuddy.app", "Contents", "Resources", "app.asar.unpacked", "cli", "bin", "codebuddy")
	writeExecutable(bundled)
	entry, resolved, _ = findHarnessExecutable(spec, t.TempDir(), map[string]string{
		"HOME": home,
		"PATH": filepath.Join(home, "empty-path"),
	})
	want := bundled
	systemBundle := "/Applications/WorkBuddy.app/Contents/Resources/app.asar.unpacked/cli/bin/codebuddy"
	if _, err := os.Stat(systemBundle); err == nil {
		want = systemBundle
	}
	if entry != want || resolved == "" {
		t.Fatalf("WorkBuddy Applications bundle did not resolve: entry=%q resolved=%q want=%q", entry, resolved, want)
	}
}
