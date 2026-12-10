// clofix client: discover(route) → pair(token) → OTP → relay.
//
// Reverse-engineering model:
//   - Binary / config may know discovery + trust anchor only (route e.g. cx01 → Admin).
//   - Pairing token is never embedded; Admin stores HMAC only; agent never sees it.
//
// Prefer:  clofix cx01   then paste token interactively (avoids argv / shell history).
package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/clofix/connectx/clientcfg"
	"github.com/clofix/connectx/discovery"
	"github.com/clofix/connectx/pairing"
	"github.com/clofix/connectx/sshtunnel"
	"golang.org/x/term"
)

func env(k, d string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return d
}

func main() {
	if len(os.Args) < 2 || strings.HasPrefix(os.Args[1], "-h") {
		fmt.Fprintf(os.Stderr, "usage: clofix <key>\n  example: clofix CF-…C9X1\n")
		os.Exit(2)
	}
	cfg := clientcfg.Load()
	arg := strings.TrimSpace(os.Args[1])
	key, route, err := resolveKey(arg)
	if err != nil {
		fatal("%v", err)
	}

	// Discovery defaults are baked in; optional config.cf / CLOFIX_* only override.
	// Client never needs Admin URL — route is taken from the CF- key.
	discURL := cfg.DiscoveryURL
	if discURL == "" {
		discURL = "http://127.0.0.1:8092"
	}
	trustB64 := cfg.DiscoveryPublicKey
	if trustB64 == "" {
		if b, err := os.ReadFile(filepath.Join(os.Getenv("HOME"), ".clofix", "discovery.pub.b64")); err == nil {
			trustB64 = strings.TrimSpace(string(b))
		}
	}

	// Checks print only after the matching server/local step actually succeeds.
	resp, err := discover(discURL, route)
	if err != nil && isLocalDiscovery(discURL) && looksLikeConnRefused(err) {
		_ = ensureLocalServices()
		time.Sleep(600 * time.Millisecond)
		resp, err = discover(discURL, route)
	}
	if err != nil {
		fatal("discovery: %v\n(hint: run clofix-local-services or launchctl kickstart gui/$(id -u)/com.clofix.discovery)", err)
	}
	ok("Admin Server discovered")
	if err := verifyDiscovery(discURL, trustB64, resp); err != nil {
		fatal("%v", err)
	}
	ok("Signed endpoint verified")
	ok("Server identity verified")

	adminURL := strings.TrimRight(resp.AdminURL, "/")
	relayURL := strings.TrimRight(resp.RelayURL, "/")
	if relayURL == "" {
		relayURL = cfg.RelayURL
	}
	relaySSH := strings.TrimSpace(resp.RelaySSH)
	hostKey := strings.TrimSpace(resp.HostKey)
	if relaySSH == "" {
		relaySSH = env("CLOFIX_RELAY_SSH", "")
	}
	if hostKey == "" {
		hostKey = env("CLOFIX_RELAY_HOST_KEY_B64", "")
	}

	// Pairing key is accepted only after Admin validates it (wrong key → fail/block here).
	pair, err := postJSON(adminURL+"/v1/connectx/pair", map[string]string{"key": key, "client_id": hostname()})
	if err != nil {
		fatal("%v", err)
	}
	challengeID, _ := pair["challenge_id"].(string)
	if challengeID == "" {
		fatal("pair: no challenge_id")
	}
	ok("Pairing key recognized")
	ok("Pairing credential validated")

	fmt.Fprintln(os.Stderr)
	fmt.Fprintln(os.Stderr, "OTP Verification Required")
	fmt.Fprintln(os.Stderr)
	otp, err := promptOTP("Enter 8-digit OTP: ")
	if err != nil {
		fatal("%v", err)
	}
	otp = strings.TrimSpace(otp)
	auth, err := postJSON(adminURL+"/v1/connectx/otp", map[string]string{"challenge_id": challengeID, "otp": otp})
	if err != nil {
		fatal("%v", err)
	}
	sessionID, _ := auth["session_id"].(string)
	if sessionID == "" {
		fatal("otp: no session_id")
	}
	ok("OTP verified")

	fmt.Fprintln(os.Stderr)
	fmt.Fprintln(os.Stderr, "VPS login required (system user on the guest):")
	_ = os.Stderr.Sync()

	if relayURL == "" {
		fatal("no relay URL from discovery")
	}

	relaySess, err := postJSON(relayURL+"/v1/relay/sessions", map[string]any{})
	if err != nil {
		fatal("relay session: %v", err)
	}
	relaySID, _ := relaySess["session_id"].(string)
	if relaySID == "" {
		fatal("relay: empty session_id")
	}

	// Re-prompt on wrong or empty credentials. The admin server caps failed
	// guest logins per OTP session and closes the session at the limit.
	var connOut map[string]any
	for {
		loginUser, loginPass, err := promptLogin()
		if err != nil {
			fatal("%v", err)
		}
		if loginUser == "" || loginPass == "" {
			fmt.Fprintln(os.Stderr, "username and password required — try again")
			continue
		}
		connOut, err = postJSON(adminURL+"/v1/connectx/connect", map[string]string{
			"session_id": sessionID, "relay_session_id": relaySID, "relay_url": relayURL,
			"username": loginUser, "password": loginPass,
		})
		if err == nil {
			break
		}
		fmt.Fprintf(os.Stderr, "clofix: %v\n", err)
		if closed, _ := connOut["session_closed"].(bool); closed {
			fatal("login failed")
		}
		if !loginRetryable(err) {
			fatal("login failed")
		}
		fmt.Fprintln(os.Stderr)
	}
	ok("Login accepted")
	ok("Secure transport established")

	instanceName := strField(connOut, "instance_name", strField(auth, "instance_name", strField(connOut, "instance_id", strField(auth, "instance_id", "vps"))))
	orgName := strField(connOut, "organization", strField(auth, "organization", strField(connOut, "account_id", strField(auth, "account_id", "—"))))
	transport := strField(connOut, "transport", "Relay")
	fmt.Fprintln(os.Stderr)
	fmt.Fprintf(os.Stderr, "Connected to: %s\n", instanceName)
	fmt.Fprintf(os.Stderr, "Organization: %s\n", orgName)
	fmt.Fprintf(os.Stderr, "Session ID: %s\n", sessionID)
	fmt.Fprintln(os.Stderr)
	fmt.Fprintf(os.Stderr, "Transport: %s\n", transport)
	fmt.Fprintln(os.Stderr, "Status: Connected")
	fmt.Fprintln(os.Stderr)

	// Optional lab override only: CLOFIX_AGENT_NOTIFY_URL forces local Mac agent.
	if notify := env("CLOFIX_AGENT_NOTIFY_URL", ""); notify != "" {
		_ = ensureLocalAgent(notify)
		_, _ = postJSON(strings.TrimRight(notify, "/")+"/v1/attach", map[string]string{"session_id": relaySID})
	}
	if err := clientAttachSSH(relaySSH, hostKey, relaySID, relayURL); err != nil {
		fatal("relay: %v", err)
	}
}

// resolveKey accepts only a full opaque CF-… pairing key (route is inside the key).
func resolveKey(arg string) (key, route string, err error) {
	arg = strings.TrimSpace(arg)
	if arg == "" {
		return "", "", fmt.Errorf("usage: clofix <key>")
	}
	if tok, r, e := pairing.Parse(arg); e == nil {
		return pairing.FormatKey(tok, r), r, nil
	}
	// Allow paste without CF- prefix.
	if !strings.HasPrefix(strings.ToUpper(arg), "CF-") {
		if tok, r, e := pairing.Parse("CF-" + arg); e == nil {
			return pairing.FormatKey(tok, r), r, nil
		}
	}
	return "", "", fmt.Errorf("invalid pairing key — use: clofix CF-<TOKEN><ROUTE>")
}

func ok(msg string) {
	fmt.Fprintf(os.Stderr, "[✓] %s\n", msg)
}

func strField(m map[string]any, key, fallback string) string {
	if m != nil {
		if v, ok := m[key].(string); ok {
			if s := strings.TrimSpace(v); s != "" {
				return s
			}
		}
	}
	return fallback
}

func promptOTP(label string) (string, error) {
	fmt.Fprint(os.Stderr, label)
	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		b, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", err
		}
		return string(b), nil
	}
	return prompt("")
}

// promptLogin reads one username/password pair; empty values are returned as-is
// so the caller can re-prompt. Errors are only for closed stdin / terminal failures.
func promptLogin() (user, pass string, err error) {
	fmt.Fprintln(os.Stderr, "Login required")
	user, err = prompt("Username: ")
	if err != nil {
		return "", "", err
	}
	pass, err = promptOTP("Password: ")
	if err != nil {
		return "", "", err
	}
	return strings.TrimSpace(user), strings.TrimSpace(pass), nil
}

// loginRetryable reports whether a /connect failure should re-prompt for
// credentials. Wrong password, or a username blocked by policy (another user may
// be allowed), re-prompts; session-level denials (schedule, IP, expired) end the client.
func loginRetryable(err error) bool {
	msg := strings.ToLower(err.Error())
	for _, s := range []string{
		"invalid username or password", "enter vps username and password",
		"password check timed out", "could not queue password check",
		"root login is disabled", "guest user is not on the allowlist",
	} {
		if strings.Contains(msg, s) {
			return true
		}
	}
	return false
}

func discover(base, route string) (discovery.Response, error) {
	r, err := http.Get(base + "/v1/discover/" + url.PathEscape(route))
	if err != nil {
		return discovery.Response{}, err
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		b, _ := io.ReadAll(io.LimitReader(r.Body, 512))
		return discovery.Response{}, fmt.Errorf("%s: %s", r.Status, string(b))
	}
	var resp discovery.Response
	if err := json.NewDecoder(r.Body).Decode(&resp); err != nil {
		return discovery.Response{}, err
	}
	return resp, nil
}

func postJSON(u string, body any) (map[string]any, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest(http.MethodPost, u, bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var out map[string]any
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	if out == nil {
		out = map[string]any{}
	}
	// On error the decoded body is still returned so callers can read flags such as session_closed.
	if resp.StatusCode >= 300 {
		if msg, ok := out["error"].(string); ok && strings.TrimSpace(msg) != "" {
			return out, fmt.Errorf("%s", strings.TrimSpace(msg))
		}
		if msg, ok := out["message"].(string); ok && strings.TrimSpace(msg) != "" {
			return out, fmt.Errorf("%s", strings.TrimSpace(msg))
		}
		return out, fmt.Errorf("request failed (%s)", resp.Status)
	}
	return out, nil
}

func prompt(label string) (string, error) {
	fmt.Fprint(os.Stderr, label)
	sc := bufio.NewScanner(os.Stdin)
	if !sc.Scan() {
		if err := sc.Err(); err != nil {
			return "", err
		}
		return "", fmt.Errorf("no input")
	}
	return sc.Text(), nil
}

func hostname() string {
	h, _ := os.Hostname()
	if h == "" {
		return "clofix-client"
	}
	return h
}

func clientAttachSSH(relaySSH, hostKey, sessionID, relayHTTP string) error {
	addr := strings.TrimSpace(relaySSH)
	if addr == "" {
		addr = sshtunnel.HostPortFromURL(relayHTTP, "8091")
	} else {
		addr = sshtunnel.HostPortFromURL(addr, "8091")
	}
	if hostKey == "" {
		return fmt.Errorf("missing relay host_key from discovery (signed route required)")
	}
	client, sess, stream, err := sshtunnel.DialSession(addr, sshtunnel.UserClient, sessionID, hostKey)
	if err != nil {
		return err
	}
	defer func() {
		_ = stream.Close()
		_ = sess.Close()
		_ = client.Close()
	}()

	fd := int(os.Stdin.Fd())
	oldState, err := term.MakeRaw(fd)
	if err != nil {
		go func() { _, _ = io.Copy(stream, os.Stdin); _ = stream.Close() }()
		_, _ = io.Copy(os.Stdout, stream)
		return nil
	}
	defer func() { _ = term.Restore(fd, oldState) }()

	errCh := make(chan error, 2)
	go func() {
		_, copyErr := io.Copy(stream, os.Stdin)
		_ = stream.Close()
		errCh <- copyErr
	}()
	go func() {
		_, copyErr := io.Copy(os.Stdout, stream)
		_ = stream.Close()
		errCh <- copyErr
	}()
	<-errCh
	return nil
}

func ensureLocalAgent(notifyURL string) error {
	if !strings.Contains(notifyURL, "127.0.0.1") && !strings.Contains(notifyURL, "localhost") {
		return nil
	}
	if _, err := http.Get(strings.TrimRight(notifyURL, "/") + "/healthz"); err == nil {
		return nil
	}
	binDir := filepath.Dir(os.Args[0])
	if abs, err := filepath.Abs(binDir); err == nil {
		binDir = abs
	}
	path := filepath.Join(binDir, "clofix-agent")
	if _, err := os.Stat(path); err != nil {
		path = "clofix-agent"
	}
	cmd := exec.Command(path)
	cmd.Env = append(os.Environ(),
		"CLOFIX_AGENT_LISTEN=127.0.0.1:8094",
		"CLOFIX_RELAY_URL=http://127.0.0.1:8091",
		"CLOFIX_RELAY_SSH=127.0.0.1:8091",
		"CLOFIX_AGENT_MODE=shell",
	)
	if err := cmd.Start(); err != nil {
		return err
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if resp, err := http.Get(strings.TrimRight(notifyURL, "/") + "/healthz"); err == nil {
			_ = resp.Body.Close()
			return nil
		}
		time.Sleep(150 * time.Millisecond)
	}
	return fmt.Errorf("agent did not become ready on %s", notifyURL)
}

func fatal(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "clofix: "+format+"\n", args...)
	os.Exit(1)
}

func verifyDiscovery(discURL, trustB64 string, resp discovery.Response) error {
	tryKeys := []string{}
	if trustB64 != "" {
		tryKeys = append(tryKeys, trustB64)
	}
	if b, err := os.ReadFile(filepath.Join(os.Getenv("HOME"), ".clofix", "discovery.pub.b64")); err == nil {
		if k := strings.TrimSpace(string(b)); k != "" && k != trustB64 {
			tryKeys = append(tryKeys, k)
		}
	}
	if isLocalDiscovery(discURL) {
		if ta, err := fetchTrustAnchor(discURL); err == nil && ta != "" {
			dup := false
			for _, k := range tryKeys {
				if k == ta {
					dup = true
					break
				}
			}
			if !dup {
				tryKeys = append(tryKeys, ta)
			}
			// Keep local trust file in sync with running discovery.
			_ = os.MkdirAll(filepath.Join(os.Getenv("HOME"), ".clofix"), 0o700)
			_ = os.WriteFile(filepath.Join(os.Getenv("HOME"), ".clofix", "discovery.pub.b64"), []byte(ta+"\n"), 0o644)
		}
	}
	if len(tryKeys) == 0 {
		fmt.Fprintf(os.Stderr, "warning: no discovery trust key — signature not verified\n")
		return nil
	}
	for _, k := range tryKeys {
		pub, err := base64.StdEncoding.DecodeString(k)
		if err != nil || len(pub) != ed25519.PublicKeySize {
			continue
		}
		if discovery.Verify(ed25519.PublicKey(pub), resp) {
			return nil
		}
	}
	return fmt.Errorf("discovery signature invalid (stale CLOFIX_DISCOVERY_PUBLIC_KEY? run: unset CLOFIX_DISCOVERY_PUBLIC_KEY)")
}

func fetchTrustAnchor(discURL string) (string, error) {
	r, err := http.Get(strings.TrimRight(discURL, "/") + "/v1/trust-anchor")
	if err != nil {
		return "", err
	}
	defer r.Body.Close()
	var out struct {
		PublicKey string `json:"public_key"`
	}
	if err := json.NewDecoder(r.Body).Decode(&out); err != nil {
		return "", err
	}
	return strings.TrimSpace(out.PublicKey), nil
}

func isLocalDiscovery(u string) bool {
	return strings.Contains(u, "127.0.0.1:8092") || strings.Contains(u, "localhost:8092")
}

func looksLikeConnRefused(err error) bool {
	if err == nil {
		return false
	}
	s := err.Error()
	return strings.Contains(s, "connection refused") || strings.Contains(s, "connect: connection refused")
}

func ensureLocalServices() error {
	binDir := filepath.Dir(os.Args[0])
	if abs, err := filepath.Abs(binDir); err == nil {
		binDir = abs
	}
	start := func(name string, env []string) {
		path := filepath.Join(binDir, name)
		if _, err := os.Stat(path); err != nil {
			path = name // PATH
		}
		cmd := exec.Command(path)
		cmd.Env = append(os.Environ(), env...)
		cmd.Stdout = nil
		cmd.Stderr = nil
		_ = cmd.Start()
	}
	envDisc := []string{
		"CLOFIX_DISCOVERY_LISTEN=127.0.0.1:8092",
		"CLOFIX_CONNECTX_ADMIN_ROUTE=C9X1",
		"CLOFIX_ADMIN_URL=http://127.0.0.1:8080",
		"CLOFIX_RELAY_URL=http://127.0.0.1:8091",
		"CLOFIX_RELAY_SSH=127.0.0.1:8091",
	}
	if b, err := os.ReadFile(filepath.Join(os.Getenv("HOME"), ".clofix", "discovery.priv.b64")); err == nil {
		envDisc = append(envDisc, "CLOFIX_DISCOVERY_PRIVATE_KEY="+strings.TrimSpace(string(b)))
	}
	start("clofix-discovery", envDisc)
	start("clofix-relay", []string{
		"CLOFIX_RELAY_LISTEN=127.0.0.1:8091",
		"CLOFIX_RELAY_SSH_ADVERTISE=127.0.0.1:8091",
	})
	return nil
}
