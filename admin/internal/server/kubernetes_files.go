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

	model "github.com/clofix/filevps/admin/internal/kubernetes"
	"github.com/clofix/filevps/worker/pkg/proto"
)

func (s *Server) requestKubernetesFile(r *http.Request, cluster model.Cluster, request proto.InstanceFileRequest) (proto.VolumeFileResult, int, string) {
	if !validVolumeRelativePath(request.Path, request.Action == "list" || request.Action == "archive") {
		return proto.VolumeFileResult{}, http.StatusBadRequest, "invalid cluster file path"
	}
	if request.Action == "move" && !validVolumeRelativePath(request.Dest, false) {
		return proto.VolumeFileResult{}, http.StatusBadRequest, "invalid destination path"
	}
	p := principalFrom(r)
	if p.Role == "Read Only" || !hasIAMPermission(p, "kubernetes:manage") {
		return proto.VolumeFileResult{}, http.StatusForbidden, "permission denied: kubernetes:manage"
	}
	if !kubernetesClusterReady(cluster) {
		return proto.VolumeFileResult{}, http.StatusConflict, "cluster must be running before browsing its worker filesystem"
	}
	control, ok := kubernetesControlNode(cluster)
	if !ok || strings.TrimSpace(control.WorkerID) == "" {
		return proto.VolumeFileResult{}, http.StatusConflict, "control plane worker is missing"
	}
	worker, err := s.Store.GetWorker(control.WorkerID)
	if err != nil || worker.Status != "active" {
		return proto.VolumeFileResult{}, http.StatusConflict, "cluster worker is not active"
	}
	request.InstanceID = cluster.ID
	opID := "cksfileop/" + randHex(12)
	resultCh := make(chan proto.OpResult, 1)
	s.volumeFileMu.Lock()
	s.volumeFileWait[opID] = volumeFileWaiter{workerID: control.WorkerID, result: resultCh}
	s.volumeFileMu.Unlock()
	op := proto.Operation{ID: opID, Action: "cks-file", InstanceID: cluster.ID, InstanceFile: &request}
	if err := s.Store.QueueOp(control.WorkerID, op); err != nil {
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

func (s *Server) listKubernetesFiles(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	cluster, ok := s.loadKubernetesCluster(w, r)
	if !ok {
		return
	}
	rel := strings.Trim(r.URL.Query().Get("path"), "/")
	result, code, message := s.requestKubernetesFile(r, cluster, proto.InstanceFileRequest{Action: "list", Path: rel})
	if code != http.StatusOK {
		fail(w, code, message)
		return
	}
	if result.Entries == nil {
		result.Entries = []proto.VolumeFileEntry{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"path": rel, "entries": result.Entries})
}

func (s *Server) readKubernetesFile(w http.ResponseWriter, r *http.Request) {
	cluster, ok := s.loadKubernetesCluster(w, r)
	if !ok {
		return
	}
	name := strings.Trim(r.URL.Query().Get("path"), "/")
	result, code, message := s.requestKubernetesFile(r, cluster, proto.InstanceFileRequest{Action: "read", Path: name})
	if code != http.StatusOK {
		fail(w, code, message)
		return
	}
	if r.URL.Query().Get("text") == "1" {
		if !utf8.Valid(result.Content) {
			fail(w, http.StatusUnsupportedMediaType, "file is not valid UTF-8 text; download instead")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"path": name, "content": string(result.Content), "size": len(result.Content)})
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

func (s *Server) writeKubernetesFile(w http.ResponseWriter, r *http.Request) {
	cluster, ok := s.loadKubernetesCluster(w, r)
	if !ok {
		return
	}
	name := strings.Trim(r.URL.Query().Get("path"), "/")
	if !validVolumeRelativePath(name, false) {
		fail(w, http.StatusBadRequest, "invalid file path")
		return
	}
	content, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<20))
	if err != nil {
		fail(w, http.StatusRequestEntityTooLarge, "file exceeds the 4 MB limit")
		return
	}
	_, code, message := s.requestKubernetesFile(r, cluster, proto.InstanceFileRequest{Action: "write", Path: name, Content: content})
	if code != http.StatusOK {
		fail(w, code, message)
		return
	}
	s.auditAccount(r, cluster.Owner, "kubernetes.file.write", cluster.ID, name, map[string]any{"size": len(content)})
	writeJSON(w, http.StatusOK, map[string]any{"saved": true, "path": name, "size": len(content)})
}

func (s *Server) createKubernetesFolder(w http.ResponseWriter, r *http.Request) {
	cluster, ok := s.loadKubernetesCluster(w, r)
	if !ok {
		return
	}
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
	_, code, message := s.requestKubernetesFile(r, cluster, proto.InstanceFileRequest{Action: "mkdir", Path: name})
	if code != http.StatusOK {
		fail(w, code, message)
		return
	}
	s.auditAccount(r, cluster.Owner, "kubernetes.folder.create", cluster.ID, name, nil)
	writeJSON(w, http.StatusCreated, map[string]any{"created": true, "path": name})
}

func (s *Server) deleteKubernetesFile(w http.ResponseWriter, r *http.Request) {
	cluster, ok := s.loadKubernetesCluster(w, r)
	if !ok {
		return
	}
	name := strings.Trim(r.URL.Query().Get("path"), "/")
	if !validVolumeRelativePath(name, false) {
		fail(w, http.StatusBadRequest, "invalid path")
		return
	}
	_, code, message := s.requestKubernetesFile(r, cluster, proto.InstanceFileRequest{Action: "delete", Path: name, Recursive: r.URL.Query().Get("recursive") == "1"})
	if code != http.StatusOK {
		fail(w, code, message)
		return
	}
	s.auditAccount(r, cluster.Owner, "kubernetes.file.delete", cluster.ID, name, nil)
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "path": name})
}

func (s *Server) archiveKubernetesFolder(w http.ResponseWriter, r *http.Request) {
	cluster, ok := s.loadKubernetesCluster(w, r)
	if !ok {
		return
	}
	name := strings.Trim(r.URL.Query().Get("path"), "/")
	result, code, message := s.requestKubernetesFile(r, cluster, proto.InstanceFileRequest{Action: "archive", Path: name})
	if code != http.StatusOK {
		fail(w, code, message)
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

func (s *Server) moveKubernetesObject(w http.ResponseWriter, r *http.Request) {
	cluster, ok := s.loadKubernetesCluster(w, r)
	if !ok {
		return
	}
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
	_, code, message := s.requestKubernetesFile(r, cluster, proto.InstanceFileRequest{Action: "move", Path: src, Dest: dest})
	if code != http.StatusOK {
		fail(w, code, message)
		return
	}
	s.auditAccount(r, cluster.Owner, "kubernetes.file.move", cluster.ID, src+" -> "+dest, nil)
	writeJSON(w, http.StatusOK, map[string]any{"moved": true, "from": src, "to": dest})
}
