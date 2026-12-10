package lifecycle

import (
	"encoding/base64"
	"log"
	"strings"
	"time"
)

// userDataScript stores the user data in the guest and runs it once. The done
// marker is written before the run so a reboot mid-script does not repeat it.
func userDataScript(data string) string {
	encoded := base64.StdEncoding.EncodeToString([]byte(data))
	return strings.Join([]string{
		"d=/var/lib/clofix; l=/var/log/clofix-user-data.log",
		"[ -e \"$d/user-data.done\" ] && exit 0",
		"umask 077; mkdir -p \"$d\" || exit 1",
		"printf '%s' '" + encoded + "' | base64 -d > \"$d/user-data\" || exit 1",
		"chmod 700 \"$d/user-data\"",
		"echo \"started $(date -u +%Y-%m-%dT%H:%M:%SZ)\" > \"$d/user-data.done\"",
		"if [ \"$(head -c2 \"$d/user-data\")\" = '#!' ]; then \"$d/user-data\" > \"$l\" 2>&1; else /bin/sh \"$d/user-data\" > \"$l\" 2>&1; fi",
		"rc=$?",
		"echo \"exit $rc $(date -u +%Y-%m-%dT%H:%M:%SZ)\" > \"$d/user-data.done\"",
	}, "\n")
}

// runUserData executes first-boot user data inside the guest namespaces. It
// never runs on the worker host and is skipped while Protection Mode keeps
// the root read-only; it runs on the first boot after Protection Mode is off.
func (e *Engine) runUserData(id string) {
	m, err := e.get(id)
	if err != nil || strings.TrimSpace(m.Spec.UserData) == "" || protectionEnabled(m.Spec) {
		return
	}
	time.Sleep(3 * time.Second)
	m, err = e.get(id)
	if err != nil || !e.CG.Alive(id) || m.Pid <= 0 {
		return
	}
	if err := e.guestShell(id, m.Pid, userDataScript(m.Spec.UserData)); err != nil {
		log.Printf("instance %s: user data: %v", id, err)
		return
	}
	log.Printf("instance %s: user data checked (see /var/log/clofix-user-data.log in the guest)", id)
}
