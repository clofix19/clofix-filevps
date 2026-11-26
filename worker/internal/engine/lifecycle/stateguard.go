package lifecycle

import (
	"errors"

	"github.com/clofix/filevps/worker/internal/engine/stateguard"
	"github.com/clofix/filevps/worker/pkg/proto"
)

// StateDirPath exposes the worker state directory for the Host API.
func (e *Engine) StateDirPath() string { return e.StateDir }

func (e *Engine) StateGuardInit(instanceID string) (proto.StateGuardResult, error) {
	out := proto.StateGuardResult{InstanceID: instanceID, Action: proto.ActionStateGuardInit}
	if !validID.MatchString(instanceID) {
		return out, errors.New("invalid VPS ID")
	}
	if _, err := e.get(instanceID); err != nil {
		return out, err
	}
	path, err := stateguard.InitRepo(e.StateDir, instanceID)
	if err != nil {
		return out, err
	}
	out.LocalPath = path
	return out, nil
}

func (e *Engine) StateGuardCapture(instanceID string) (proto.StateGuardResult, error) {
	out := proto.StateGuardResult{InstanceID: instanceID, Action: proto.ActionStateGuardCapture}
	if !validID.MatchString(instanceID) {
		return out, errors.New("invalid VPS ID")
	}
	if _, err := e.get(instanceID); err != nil {
		return out, err
	}
	upper := e.upperDir(instanceID)
	res, err := stateguard.CaptureUpper(e.StateDir, instanceID, upper)
	out.FileCount = res.FileCount
	out.CapturedAt = res.CapturedAt
	out.Changes = make([]proto.StateGuardChange, 0, len(res.Changes))
	for _, c := range res.Changes {
		out.Changes = append(out.Changes, proto.StateGuardChange{
			Path: c.Path, Status: c.Status, OldHash: c.OldHash, NewHash: c.NewHash,
		})
	}
	if err != nil {
		return out, err
	}
	return out, nil
}

func (e *Engine) StateGuardActivate(instanceID, commitID string) (proto.StateGuardResult, error) {
	return e.StateGuardActivateRestore(instanceID, commitID, "")
}

func (e *Engine) sgLiveRoot(instanceID string) string {
	if isMounted(e.merged(instanceID)) {
		return e.merged(instanceID)
	}
	return e.upperDir(instanceID)
}

func (e *Engine) StateGuardActivateRestore(instanceID, commitID, restoreFrom string) (proto.StateGuardResult, error) {
	out := proto.StateGuardResult{InstanceID: instanceID, Action: proto.ActionStateGuardActivate, CommitID: commitID}
	if !validID.MatchString(instanceID) {
		return out, errors.New("invalid VPS ID")
	}
	if _, err := e.get(instanceID); err != nil {
		return out, err
	}
	if err := stateguard.ActivateCommit(e.StateDir, instanceID, commitID, restoreFrom, e.upperDir(instanceID), e.sgLiveRoot(instanceID)); err != nil {
		return out, err
	}
	out.LocalPath = "instances/" + instanceID + "/stateguard"
	return out, nil
}

// StateGuardFreezeCommit saves the current capture under commitID without restoring files.
func (e *Engine) StateGuardFreezeCommit(instanceID, commitID string) (proto.StateGuardResult, error) {
	out := proto.StateGuardResult{InstanceID: instanceID, Action: proto.ActionStateGuardActivate, CommitID: commitID}
	if !validID.MatchString(instanceID) {
		return out, errors.New("invalid VPS ID")
	}
	if _, err := e.get(instanceID); err != nil {
		return out, err
	}
	if err := stateguard.FreezeCommitInventory(e.StateDir, instanceID, commitID); err != nil {
		return out, err
	}
	out.LocalPath = "instances/" + instanceID + "/stateguard"
	return out, nil
}

func (e *Engine) StateGuardVerify(instanceID string) (proto.StateGuardResult, error) {
	out := proto.StateGuardResult{InstanceID: instanceID, Action: proto.ActionStateGuardVerify}
	if !validID.MatchString(instanceID) {
		return out, errors.New("invalid VPS ID")
	}
	if _, err := e.get(instanceID); err != nil {
		return out, err
	}
	res, err := stateguard.VerifyAgainstTrusted(e.StateDir, instanceID, e.upperDir(instanceID))
	out.FileCount = res.FileCount
	out.DriftCount = len(res.Changes)
	out.CapturedAt = res.CapturedAt
	out.Changes = make([]proto.StateGuardChange, 0, len(res.Changes))
	for _, c := range res.Changes {
		out.Changes = append(out.Changes, proto.StateGuardChange{
			Path: c.Path, Status: c.Status, OldHash: c.OldHash, NewHash: c.NewHash,
		})
	}
	return out, err
}

func (e *Engine) StateGuardHeal(instanceID string) (proto.StateGuardResult, error) {
	out := proto.StateGuardResult{InstanceID: instanceID, Action: proto.ActionStateGuardHeal}
	if !validID.MatchString(instanceID) {
		return out, errors.New("invalid VPS ID")
	}
	if _, err := e.get(instanceID); err != nil {
		return out, err
	}
	res, err := stateguard.HealQuarantine(e.StateDir, instanceID, e.upperDir(instanceID), e.sgLiveRoot(instanceID))
	out.FileCount = res.FileCount
	out.DriftCount = len(res.Changes)
	out.CapturedAt = res.CapturedAt
	out.Changes = make([]proto.StateGuardChange, 0, len(res.Changes))
	for _, c := range res.Changes {
		out.Changes = append(out.Changes, proto.StateGuardChange{
			Path: c.Path, Status: c.Status, OldHash: c.OldHash, NewHash: c.NewHash,
		})
	}
	return out, err
}
