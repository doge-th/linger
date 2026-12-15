package native

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"runtime"
	"strings"
	"sync"

	"github.com/simplexai-labs/linger/apps/computer/local-daemon/internal/process"
)

const workBuddyHarnessID = "workbuddy"

var workBuddyBrowserOpen = openWorkBuddyLoginPage

// workBuddyOpenSession authenticates each new WorkBuddy ACP process before
// opening its session. Account credentials do not remove this process-level
// authentication requirement, including for discovery and cold session recovery.
func workBuddyOpenSession(ctx context.Context, conn *acpConn, _ map[string]string, open func() (json.RawMessage, error)) (json.RawMessage, error) {
	authCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	browserErr := make(chan error, 1)
	var openOnce sync.Once
	_, err := conn.callObserved(authCtx, "authenticate", map[string]any{"methodId": "external"}, func(frame acpFrame) {
		target, ok := workBuddyLoginURL(frame)
		if !ok {
			return
		}
		openOnce.Do(func() {
			openBrowser := workBuddyBrowserOpen
			go func() {
				if openErr := openBrowser(authCtx, target); openErr != nil {
					browserErr <- openErr
					cancel()
				}
			}()
		})
	})
	if err != nil {
		select {
		case openErr := <-browserErr:
			return nil, fmt.Errorf("WorkBuddy could not open its official sign-in page: %w", openErr)
		default:
		}
		return nil, err
	}
	return open()
}

// workBuddyLoginURL accepts only the official WorkBuddy browser-login
// notification. In particular, an arbitrary local ACP manifest cannot turn this
// curated authentication hook into an open-URL primitive.
func workBuddyLoginURL(frame acpFrame) (string, bool) {
	if frame.Method != "_codebuddy.ai/authUrl" {
		return "", false
	}
	var params struct {
		AuthURL string `json:"authUrl"`
	}
	if json.Unmarshal(frame.Params, &params) != nil {
		return "", false
	}
	raw := strings.TrimSpace(params.AuthURL)
	if raw == "" || len(raw) > 4096 || strings.ContainsAny(raw, "\r\n\x00") {
		return "", false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host != "www.workbuddy.cn" || u.Path != "/login" || u.User != nil || u.Fragment != "" {
		return "", false
	}
	query := u.Query()
	if query.Get("platform") != "workbuddy" || len(query["state"]) != 1 || strings.TrimSpace(query.Get("state")) == "" {
		return "", false
	}
	return raw, true
}

func openWorkBuddyLoginPage(ctx context.Context, target string) error {
	program := ""
	var args []string
	switch runtime.GOOS {
	case "darwin":
		program, args = "/usr/bin/open", []string{target}
	case "linux":
		program, args = "xdg-open", []string{target}
	case "windows":
		program, args = "rundll32.exe", []string{"url.dll,FileProtocolHandler", target}
	default:
		return errors.New("automatic WorkBuddy sign-in is unsupported on this platform")
	}
	cmd := ownedCommand(ctx, NewInvocation(program, nil), args...)
	if err := process.Start(cmd); err != nil {
		return err
	}
	go func() {
		_ = cmd.Wait()
		process.Release(cmd)
	}()
	return nil
}
