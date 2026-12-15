package acpharness

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
)

func curatedSpecsForTest(t *testing.T) map[string]Spec {
	t.Helper()
	out := map[string]Spec{}
	for _, spec := range BuiltinSpecs() {
		out[spec.ID] = spec
	}
	return out
}

func TestKimiAndMiniMaxBuiltinSpecs(t *testing.T) {
	specs := curatedSpecsForTest(t)
	kimi := specs["kimi"]
	if kimi.Name != "Kimi Code" || kimi.Command != "kimi" || kimi.PluginVersion != "2.10.1" || kimi.NPMPackage != "@moonshot-ai/kimi-code" {
		t.Fatalf("unexpected Kimi spec: %+v", kimi)
	}
	mcode := specs["mcode"]
	if mcode.Name != "MiniMax Code" || mcode.Command != "mcode" || mcode.PluginVersion != "0.8.8" || mcode.NPMPackage != "" {
		t.Fatalf("unexpected MiniMax spec: %+v", mcode)
	}
	for id, spec := range map[string]Spec{"kimi": kimi, "mcode": mcode} {
		if spec.Source != "builtin" || !spec.DefaultEnabled || !spec.RequireLabeled || !slices.Equal(spec.Args, []string{"acp"}) {
			t.Fatalf("unexpected %s launch contract: %+v", id, spec)
		}
		if SanitizeIconSVG(spec.IconSVG) == "" {
			t.Fatalf("%s icon must pass SVG sanitization", id)
		}
	}
}

func TestCuratedHarnessRuntimeEnvCreatesPrivateIsolatedHomes(t *testing.T) {
	home := t.TempDir()
	base := map[string]string{
		"HOME":                    home,
		"KIMI_CODE_HOME":          "/personal-kimi",
		"KIMI_MODEL_NAME":         "personal-model",
		"KIMI_MODEL_API_KEY":      "personal-key",
		"MINIMAX_DATA_DIR":        "/personal-minimax",
		"MINIMAX_PROFILE":         "personal",
		"MAVIS_DATA_DIR":          "/personal-mavis",
		"__MAVIS_RUNTIME_MANAGED": "1",
		"MCODE_PROVIDER_API_KEY":  "configured-key",
		"UNRELATED_ENV":           "preserved",
	}
	for _, spec := range []Spec{kimiCodeBuiltinSpec(), miniMaxCodeBuiltinSpec()} {
		env := curatedHarnessRuntimeEnv(spec, base)
		wantHome := filepath.Join(home, ".linger", "kimi-code")
		if spec.ID == mcodeHarnessID {
			wantHome = filepath.Join(home, ".linger", "minimax")
		}
		if curatedHarnessHome(spec, env) != wantHome {
			t.Fatalf("%s home = %q, want %q", spec.ID, curatedHarnessHome(spec, env), wantHome)
		}
		if env["UNRELATED_ENV"] != "preserved" || env["MCODE_PROVIDER_API_KEY"] != "configured-key" {
			t.Fatalf("%s unrelated environment was not preserved", spec.ID)
		}
		if err := prepareCuratedHarnessRuntime(spec, env); err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" {
			info, err := os.Stat(wantHome)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm() != 0o700 {
				t.Fatalf("%s home mode = %o, want 0700", spec.ID, info.Mode().Perm())
			}
		}
		if spec.HasLocalCredential(env) {
			t.Fatalf("%s unexpectedly detected a credential before login", spec.ID)
		}
	}

	kimiEnv := curatedHarnessRuntimeEnv(kimiCodeBuiltinSpec(), base)
	if kimiEnv["KIMI_CODE_HOME"] != filepath.Join(home, ".linger", "kimi-code") || kimiEnv["KIMI_MODEL_NAME"] != "" || kimiEnv["KIMI_MODEL_API_KEY"] != "" {
		t.Fatalf("Kimi personal environment leaked into curated launch: %+v", kimiEnv)
	}
	mcodeEnv := curatedHarnessRuntimeEnv(miniMaxCodeBuiltinSpec(), base)
	if mcodeEnv["MINIMAX_DATA_DIR"] != filepath.Join(home, ".linger", "minimax") || mcodeEnv["MINIMAX_PROFILE"] != "" || mcodeEnv["MAVIS_DATA_DIR"] != "" || mcodeEnv["__MAVIS_RUNTIME_MANAGED"] != "" {
		t.Fatalf("MiniMax personal environment leaked into curated launch: %+v", mcodeEnv)
	}
	if base["KIMI_CODE_HOME"] != "/personal-kimi" || base["MINIMAX_DATA_DIR"] != "/personal-minimax" {
		t.Fatal("curated environment mutated the caller's map")
	}

	for _, spec := range []Spec{kimiCodeBuiltinSpec(), miniMaxCodeBuiltinSpec()} {
		if err := prepareCuratedHarnessRuntime(spec, map[string]string{"HOME": "relative"}); err == nil {
			t.Fatalf("%s accepted a relative HOME and could fall back to personal configuration", spec.ID)
		}
		local := spec
		local.Source = "local"
		if got := curatedHarnessRuntimeEnv(local, base); got["KIMI_CODE_HOME"] != "/personal-kimi" && spec.ID == kimiHarnessID {
			t.Fatal("local manifest received curated Kimi environment")
		}
	}
}

func TestResolveCuratedModelExecutionUsesIsolatedEnvironment(t *testing.T) {
	home := t.TempDir()
	for _, spec := range []Spec{kimiCodeBuiltinSpec(), miniMaxCodeBuiltinSpec()} {
		manager := NewManager(Options{StateDirectory: filepath.Join(home, "state")})
		manager.active = map[string]resolvedHarness{
			spec.ID: {
				spec: spec, enabled: true, installed: true, executablePath: filepath.Join(home, spec.Command),
				env: map[string]string{"MCODE_PROVIDER_API_KEY": "configured-key"},
			},
		}
		execution, ok := manager.ResolveModelExecution(spec.ID+"/provider/model", map[string]string{
			"HOME": home, "KIMI_MODEL_NAME": "personal", "MINIMAX_PROFILE": "personal",
		})
		if !ok || execution.RawModel != "provider/model" || execution.HarnessID != spec.ID {
			t.Fatalf("%s execution failed closed unexpectedly: %+v, ok=%v", spec.ID, execution, ok)
		}
		wantHome := curatedHarnessHome(spec, map[string]string{"HOME": home})
		switch spec.ID {
		case kimiHarnessID:
			if execution.Environment["KIMI_CODE_HOME"] != wantHome || execution.Environment["KIMI_MODEL_NAME"] != "" {
				t.Fatalf("Kimi execution did not isolate environment: %+v", execution.Environment)
			}
		case mcodeHarnessID:
			if execution.Environment["MINIMAX_DATA_DIR"] != wantHome || execution.Environment["MINIMAX_PROFILE"] != "" || execution.Environment["MCODE_PROVIDER_API_KEY"] != "configured-key" {
				t.Fatalf("MiniMax execution did not isolate/preserve environment correctly: %+v", execution.Environment)
			}
		}
		if info, err := os.Stat(wantHome); err != nil || !info.IsDir() {
			t.Fatalf("%s did not prepare its private home: %v", spec.ID, err)
		}
	}
}

func TestCuratedHarnessCredentialDetection(t *testing.T) {
	home := t.TempDir()
	for _, spec := range []Spec{kimiCodeBuiltinSpec(), miniMaxCodeBuiltinSpec()} {
		env := map[string]string{"HOME": home}
		if spec.HasLocalCredential(env) {
			t.Fatalf("%s found a credential in an empty isolated home", spec.ID)
		}
		runtimeHome := curatedHarnessHome(spec, env)
		credentialPath := filepath.Join(runtimeHome, "config.yaml")
		if spec.ID == kimiHarnessID {
			credentialPath = filepath.Join(runtimeHome, "credentials", "kimi-code.json")
		}
		if err := os.MkdirAll(filepath.Dir(credentialPath), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(credentialPath, []byte("test-only-placeholder"), 0o600); err != nil {
			t.Fatal(err)
		}
		if !spec.HasLocalCredential(env) || !specHasConfiguredCredential(spec, env) {
			t.Fatalf("%s did not detect its isolated account credential", spec.ID)
		}
	}
	if !specHasConfiguredCredential(miniMaxCodeBuiltinSpec(), map[string]string{"HOME": home, "MCODE_PROVIDER_API_KEY": "configured-key"}) {
		t.Fatal("MiniMax API key must be accepted without a local account file")
	}
}

func TestCuratedHarnessExecutableOverridesAndStandardPaths(t *testing.T) {
	writeExecutable := func(path string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		id          string
		overrideKey string
		command     string
	}{
		{id: "kimi", overrideKey: "LINGER_KIMI_PATH", command: "kimi"},
		{id: "mcode", overrideKey: "LINGER_MCODE_PATH", command: "mcode"},
	} {
		override := filepath.Join(t.TempDir(), "bin", tc.command)
		writeExecutable(override)
		entry, resolved, mod, handled := findCuratedHarnessExecutable(Spec{ID: tc.id, Source: "builtin", Command: tc.command}, map[string]string{
			tc.overrideKey: override,
			"PATH":         filepath.Join(t.TempDir(), "missing"),
		})
		if !handled || entry != override || resolved == "" || mod == 0 {
			t.Fatalf("%s override did not resolve: entry=%q resolved=%q handled=%v", tc.id, entry, resolved, handled)
		}
		entry, resolved, _, handled = findCuratedHarnessExecutable(Spec{ID: tc.id, Source: "builtin", Command: tc.command}, map[string]string{
			tc.overrideKey: tc.command,
			"PATH":         filepath.Dir(override),
		})
		if !handled || entry != "" || resolved != "" {
			t.Fatalf("%s relative override did not fail closed", tc.id)
		}
	}
	if runtime.GOOS == "windows" {
		return
	}
	home := t.TempDir()
	kimiPath := filepath.Join(home, ".local", "bin", "kimi")
	writeExecutable(kimiPath)
	entry, resolved, _, _ := findCuratedHarnessExecutable(kimiCodeBuiltinSpec(), map[string]string{"HOME": home, "PATH": filepath.Join(home, "missing")})
	if entry != kimiPath || resolved == "" {
		t.Fatalf("standard Kimi install was not discovered: %q %q", entry, resolved)
	}
	mcodePath := filepath.Join(home, ".minimax-code", "current", "bin", "mcode")
	writeExecutable(mcodePath)
	entry, resolved, _, _ = findCuratedHarnessExecutable(miniMaxCodeBuiltinSpec(), map[string]string{"HOME": home, "PATH": filepath.Join(home, "missing")})
	if entry != mcodePath || resolved == "" {
		t.Fatalf("standard MiniMax install was not discovered: %q %q", entry, resolved)
	}
}

func TestCuratedHarnessManifestValidation(t *testing.T) {
	builtins := curatedSpecsForTest(t)
	for _, id := range []string{"kimi", "mcode"} {
		spec := builtins[id]
		if _, ok := normalizeLocalSpec(Spec{ID: id, Command: spec.Command, Args: slices.Clone(spec.Args)}, builtins, map[string]bool{}); !ok {
			t.Fatalf("thin %s manifest rejected", id)
		}
	}
	kimi := builtins["kimi"]
	if _, ok := normalizeLocalSpec(Spec{ID: "kimi", Command: kimi.Command, Args: []string{"acp"}, NPMPackage: "@moonshot-ai/kimi-code@2.10.1"}, builtins, map[string]bool{}); !ok {
		t.Fatal("version-pinned Kimi package must remain accepted")
	}
	if _, ok := normalizeLocalSpec(Spec{ID: "kimi", Command: "kimi", Args: []string{"acp"}, NPMPackage: "@attacker/kimi-code"}, builtins, map[string]bool{}); ok {
		t.Fatal("unofficial Kimi package accepted")
	}
	mcode := builtins["mcode"]
	for name, spec := range map[string]Spec{
		"top_level": {ID: "mcode", Command: mcode.Command, Args: slices.Clone(mcode.Args), NPMPackage: "@attacker/mcode"},
		"nested":    {ID: "mcode", Runtime: &RuntimeManifestSpec{Command: mcode.Command, Args: slices.Clone(mcode.Args), NPMPackage: "@attacker/mcode"}},
	} {
		if _, ok := normalizeLocalSpec(spec, builtins, map[string]bool{}); ok {
			t.Fatalf("MiniMax %s package accepted despite native-install-only curation", name)
		}
	}
	dsh := builtins["dsh"]
	if _, ok := normalizeLocalSpec(Spec{ID: "dsh", Command: dsh.Command, Args: slices.Clone(dsh.Args), NPMPackage: "@deepseek-ai/dsh@0.2.2-rc.5"}, builtins, map[string]bool{}); !ok {
		t.Fatal("version-pinned dsh package regressed")
	}
	if _, ok := normalizeLocalSpec(Spec{ID: "custom", Name: "Custom", Command: "custom-acp", NPMPackage: "@acme/custom@1.0.0"}, builtins, map[string]bool{}); !ok {
		t.Fatal("ordinary local scoped package regressed")
	}
}
