package stateguard

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode"
)

// ObjectKey builds a recoverable S3 object key for one commit.
// Example: stateguard/acc-…/vps-…/sgc-abc123__install-nginx.json
func ObjectKey(accountID, instanceID, commitID, message string) string {
	acct := strings.TrimSpace(accountID)
	if acct == "" {
		acct = "default"
	}
	return fmt.Sprintf("stateguard/%s/%s/%s", acct, instanceID, ObjectFileName(commitID, message))
}

// ObjectFileName is the basename: {commitID}__{slug(message)}.json
func ObjectFileName(commitID, message string) string {
	id := strings.TrimSpace(commitID)
	if id == "" {
		id = "sgc-unknown"
	}
	slug := slugMessage(message)
	if slug == "" {
		slug = "state"
	}
	return id + "__" + slug + ".json"
}

func slugMessage(msg string) string {
	msg = strings.TrimSpace(strings.ToLower(msg))
	var b strings.Builder
	lastDash := false
	for _, r := range msg {
		switch {
		case unicode.IsLetter(r) || unicode.IsDigit(r):
			b.WriteRune(r)
			lastDash = false
		case r == ' ' || r == '-' || r == '_' || r == '.' || r == '/':
			if !lastDash && b.Len() > 0 {
				b.WriteByte('-')
				lastDash = true
			}
		}
		if b.Len() >= 48 {
			break
		}
	}
	out := strings.Trim(b.String(), "-")
	return out
}

// SnapshotPayload is the recoverable state blob stored in objectstore per commit.
type SnapshotPayload struct {
	CommitID     string       `json:"commit_id"`
	InstanceID   string       `json:"instance_id"`
	AccountID    string       `json:"account_id,omitempty"`
	Message      string       `json:"message"`
	Author       string       `json:"author,omitempty"`
	ManifestHash string       `json:"manifest_hash,omitempty"`
	Generation   int64        `json:"generation"`
	ParentID     string       `json:"parent_id,omitempty"`
	CreatedAt    time.Time    `json:"created_at"`
	Changes      []FileChange `json:"changes"`
	FileCount    int          `json:"file_count"`
}

// BuildSnapshotJSON encodes the recoverable commit snapshot and its content hash.
func BuildSnapshotJSON(c Commit) (payload []byte, contentHash string, err error) {
	changes := c.Changes
	if changes == nil {
		changes = []FileChange{}
	}
	body := SnapshotPayload{
		CommitID: c.ID, InstanceID: c.InstanceID, AccountID: c.AccountID,
		Message: c.Message, Author: c.Author, ManifestHash: c.ManifestHash,
		Generation: c.Generation, ParentID: c.ParentID, CreatedAt: c.CreatedAt,
		Changes: changes, FileCount: len(changes),
	}
	payload, err = json.MarshalIndent(body, "", "  ")
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(payload)
	return payload, hex.EncodeToString(sum[:]), nil
}
