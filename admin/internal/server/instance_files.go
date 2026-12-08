package server

import (
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"path"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/clofix/filevps/worker/pkg/proto"
)

func (s *Server) requestInstanceFile(r *http.Request, instanceID string, request proto.InstanceFileRequest) (proto.VolumeFileResult, int, string) {
	if !apiInstanceID.MatchString(instanceID) || !validVolumeRelativePath(request.Path, request.Action == "list" || request.Action == "archive") {
		return proto.VolumeFileResult{}, http.StatusBadRequest, "invalid instance file path"
	}
	if request.Action == "move" && !validVolumeRelativePath(request.Dest, false) {
		return proto.VolumeFileResult{}, http.StatusBadRequest, "invalid destination path"
	}
	inst, err := s.Store.GetInstance(instanceID)
	if err != nil {
		return proto.VolumeFileResult{}, http.StatusNotFound, "instance not found"
	}
	if inst.State != "RUNNING" {
		return proto.VolumeFileResult{}, http.StatusConflict, "start the VPS before browsing its filesystem"
	}
	worker, err := s.Store.GetWorker(inst.WorkerID)
	if err != nil || worker.Status != "active" {
		return proto.VolumeFileResult{}, http.StatusConflict, "instance worker is not active"
	}
	request.InstanceID = instanceID
	opID := "ifileop/" + randHex(12)
	resultCh := make(chan proto.OpResult, 1)
	s.volumeFileMu.Lock()
	s.volumeFileWait[opID] = volumeFileWaiter{workerID: inst.WorkerID, result: resultCh}
	s.volumeFileMu.Unlock()
	op := proto.Operation{ID: opID, Action: "instance-file", InstanceID: instanceID, InstanceFile: &request}
	if err := s.Store.QueueOp(inst.WorkerID, op); err != nil {
		s.volumeFileMu.Lock()
		delete(s.volumeFileWait, opID)
		s.volumeFileMu.Unlock()
		return proto.VolumeFileResult{}, http.StatusInternalServerError, "could not queue worker file operation"
	}
	select {
	case result := <-resultCh:
		if !result.OK {
			return proto.VolumeFileResult{}, http.StatusBadRequest, result.Error
		}
		if result.VolumeFile == nil {
			return proto.VolumeFileResult{}, http.StatusBadGateway, "worker returned no file result"
		}
		return *result.VolumeFile, http.StatusOK, ""
	case <-time.After(30 * time.Second):
		s.volumeFileMu.Lock()
		delete(s.volumeFileWait, opID)
		s.volumeFileMu.Unlock()
		return proto.VolumeFileResult{}, http.StatusGatewayTimeout, "worker file operation timed out; refresh and try again"
	case <-r.Context().Done():
		s.volumeFileMu.Lock()
		delete(s.volumeFileWait, opID)
		s.volumeFileMu.Unlock()
		return proto.VolumeFileResult{}, http.StatusRequestTimeout, "request cancelled"
	}
}

func (s *Server) instanceFileSpec(id string) (proto.InstanceSpec, error) {
	inst, err := s.Store.GetInstance(id)
	if err != nil {
		return proto.InstanceSpec{}, err
	}
	return inst.Spec, nil
}

func (s *Server) listInstanceFiles(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id := r.PathValue("id")
	rel := strings.Trim(r.URL.Query().Get("path"), "/")
	if spec, err := s.instanceFileSpec(id); err == nil {
		if err := connectXFileAllowed(spec, cxFileList, rel, 0); err != nil {
			fail(w, http.StatusForbidden, err.Error())
			return
		}
	}
	result, code, message := s.requestInstanceFile(r, id, proto.InstanceFileRequest{Action: "list", Path: rel})
	if code != http.StatusOK {
		fail(w, code, message)
		return
	}
	if result.Entries == nil {
		result.Entries = []proto.VolumeFileEntry{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"path": rel, "entries": result.Entries})
}

func (s *Server) readInstanceFile(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	name := strings.Trim(r.URL.Query().Get("path"), "/")
	spec, _ := s.instanceFileSpec(id)
	if err := connectXFileAllowed(spec, cxFileRead, name, 0); err != nil {
		fail(w, http.StatusForbidden, err.Error())
		return
	}
	result, code, message := s.requestInstanceFile(r, id, proto.InstanceFileRequest{Action: "read", Path: name})
	if code != http.StatusOK {
		fail(w, code, message)
		return
	}
	max := connectXMaxFileBytes(spec)
	if int64(len(result.Content)) > max {
		fail(w, http.StatusRequestEntityTooLarge, "file exceeds maximum size allowed by Zero Trust policy")
		return
	}
	if connectXZT(spec).Files.AuditOps || connectXZT(spec).Audit.FileAudit {
		s.audit(r, "instance.file.read", id, name, map[string]any{"size": len(result.Content)})
	}
	if r.URL.Query().Get("text") == "1" {
		editLimit := max
		if editLimit > 2<<20 {
			editLimit = 2 << 20
		}
		if int64(len(result.Content)) > editLimit {
			fail(w, http.StatusRequestEntityTooLarge, "file is larger than the text edit limit; download it instead")
			return
		}
		if !utf8.Valid(result.Content) {
			fail(w, http.StatusUnsupportedMediaType, "binary files cannot be edited as text")
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"content": string(result.Content)})
		return
	}
	contentType := mime.TypeByExtension(filepath.Ext(name))
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", `attachment; filename="`+strings.ReplaceAll(path.Base(name), `"`, "")+`"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(result.Content)
}

func (s *Server) writeInstanceFile(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	name := strings.Trim(r.URL.Query().Get("path"), "/")
	if !validVolumeRelativePath(name, false) {
		fail(w, http.StatusBadRequest, "invalid file path")
		return
	}
	spec, _ := s.instanceFileSpec(id)
	max := connectXMaxFileBytes(spec)
	content, err := io.ReadAll(http.MaxBytesReader(w, r.Body, max))
	if err != nil {
		fail(w, http.StatusRequestEntityTooLarge, "file exceeds maximum size allowed by Zero Trust policy")
		return
	}
	if err := connectXFileAllowed(spec, cxFileWrite, name, len(content)); err != nil {
		fail(w, http.StatusForbidden, err.Error())
		return
	}
	_, code, message := s.requestInstanceFile(r, id, proto.InstanceFileRequest{Action: "write", Path: name, Content: content})
	if code != http.StatusOK {
		fail(w, code, message)
		return
	}
	s.audit(r, "instance.file.write", id, name, map[string]any{"size": len(content)})
	writeJSON(w, http.StatusOK, map[string]any{"saved": true, "path": name, "size": len(content), "max_file_mb": connectXZT(spec).Files.MaxFileMB})
}

func (s *Server) createInstanceFolder(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var input struct {
		Path string `json:"path"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&input); err != nil {
		fail(w, http.StatusBadRequest, "invalid folder path")
		return
	}
	name := strings.Trim(input.Path, "/")
	if !validVolumeRelativePath(name, false) {
		fail(w, http.StatusBadRequest, "invalid folder path")
		return
	}
	if spec, err := s.instanceFileSpec(id); err == nil {
		if err := connectXFileAllowed(spec, cxFileMkdir, name, 0); err != nil {
			fail(w, http.StatusForbidden, err.Error())
			return
		}
	}
	_, code, message := s.requestInstanceFile(r, id, proto.InstanceFileRequest{Action: "mkdir", Path: name})
	if code != http.StatusOK {
		fail(w, code, message)
		return
	}
	s.audit(r, "instance.folder.create", id, name, nil)
	writeJSON(w, http.StatusCreated, map[string]any{"created": true, "path": name})
}

func (s *Server) deleteInstanceFile(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	name := strings.Trim(r.URL.Query().Get("path"), "/")
	if !validVolumeRelativePath(name, false) {
		fail(w, http.StatusBadRequest, "invalid path")
		return
	}
	if spec, err := s.instanceFileSpec(id); err == nil {
		if err := connectXFileAllowed(spec, cxFileDelete, name, 0); err != nil {
			fail(w, http.StatusForbidden, err.Error())
			return
		}
	}
	_, code, message := s.requestInstanceFile(r, id, proto.InstanceFileRequest{Action: "delete", Path: name, Recursive: r.URL.Query().Get("recursive") == "1"})
	if code != http.StatusOK {
		fail(w, code, message)
		return
	}
	s.audit(r, "instance.file.delete", id, name, nil)
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "path": name})
}

func (s *Server) archiveInstanceFolder(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	name := strings.Trim(r.URL.Query().Get("path"), "/")
	spec, _ := s.instanceFileSpec(id)
	if err := connectXFileAllowed(spec, cxFileRead, name, 0); err != nil {
		fail(w, http.StatusForbidden, err.Error())
		return
	}
	result, code, message := s.requestInstanceFile(r, id, proto.InstanceFileRequest{Action: "archive", Path: name})
	if code != http.StatusOK {
		fail(w, code, message)
		return
	}
	if int64(len(result.Content)) > connectXMaxFileBytes(spec) {
		fail(w, http.StatusRequestEntityTooLarge, "archive exceeds maximum size allowed by Zero Trust policy")
		return
	}
	base := path.Base(name)
	if base == "" || base == "." {
		base = "root"
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="`+strings.ReplaceAll(base, `"`, "")+`.zip"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(result.Content)
}

func (s *Server) moveInstanceObject(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var in struct {
		From   string `json:"from"`
		To     string `json:"to"`
		Folder bool   `json:"folder"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in); err != nil {
		fail(w, http.StatusBadRequest, "from and to paths are required")
		return
	}
	dest, err := efsMoveDest(in.From, in.To, in.Folder)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	src := strings.Trim(in.From, "/")
	if spec, err := s.instanceFileSpec(id); err == nil {
		if err := connectXFileAllowed(spec, cxFileMove, src, 0); err != nil {
			fail(w, http.StatusForbidden, err.Error())
			return
		}
		if err := connectXFileAllowed(spec, cxFileMove, dest, 0); err != nil {
			fail(w, http.StatusForbidden, err.Error())
			return
		}
	}
	_, code, message := s.requestInstanceFile(r, id, proto.InstanceFileRequest{Action: "move", Path: src, Dest: dest})
	if code != http.StatusOK {
		fail(w, code, message)
		return
	}
	s.audit(r, "instance.file.move", id, src+" -> "+dest, nil)
	writeJSON(w, http.StatusOK, map[string]any{"moved": true, "from": src, "to": dest})
}
