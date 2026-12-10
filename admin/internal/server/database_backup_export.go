package server

import (
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	model "github.com/clofix/filevps/admin/internal/database"
	"github.com/clofix/filevps/admin/internal/objectstore"
	db "github.com/clofix/filevps/worker/pkg/database"
)

// backupExportFormat is the user-facing file type: SQL dumps are served uncompressed.
// MongoDB archives keep gzip because mongorestore needs --gzip to read them.
func backupExportFormat(backup model.Backup) string {
	if backup.Engine != "mongodb" && strings.HasSuffix(backup.Format, ".gz") {
		return strings.TrimSuffix(backup.Format, ".gz")
	}
	if backup.Format == "" {
		return "bin"
	}
	return backup.Format
}

func backupExportName(backup model.Backup) string {
	return backup.Database + "-" + backup.Created.UTC().Format("20060102-150405") + "." + backupExportFormat(backup)
}

// openBackupExport decrypts the stored backup and, for SQL, removes gzip.
func (s *Server) openBackupExport(backup model.Backup) (io.Reader, func(), error) {
	file, err := os.Open(s.databaseBackupPath(backup.ID))
	if err != nil {
		return nil, nil, fmt.Errorf("backup file unavailable")
	}
	info, err := file.Stat()
	var key []byte
	if err != nil || info.Size() != backup.Bytes || s.openDatabase(backup.ID, backup.EncryptedKey, &key) != nil || backup.PlainBytes < 0 {
		file.Close()
		return nil, nil, fmt.Errorf("backup metadata or encryption key is invalid")
	}
	reader, err := db.OpenReader(file, backup.Bytes, backup.PlainBytes, key, backup.ID)
	if err != nil {
		file.Close()
		return nil, nil, fmt.Errorf("backup integrity verification failed")
	}
	if backupExportFormat(backup) == backup.Format {
		return reader, func() { file.Close() }, nil
	}
	gz, err := gzip.NewReader(reader)
	if err != nil {
		file.Close()
		return nil, nil, fmt.Errorf("backup is not valid gzip")
	}
	return gz, func() { gz.Close(); file.Close() }, nil
}

func (s *Server) serveDatabaseBackupDownload(w http.ResponseWriter, r *http.Request, backup model.Backup) {
	reader, done, err := s.openBackupExport(backup)
	if err != nil {
		fail(w, 409, err.Error())
		return
	}
	defer done()
	name := backupExportName(backup)
	contentType := "application/octet-stream"
	if backupExportFormat(backup) == "sql" {
		contentType = "application/sql"
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "private, no-store")
	if backupExportFormat(backup) == backup.Format {
		w.Header().Set("Content-Length", fmt.Sprint(backup.PlainBytes))
	}
	io.Copy(w, reader)
}

// uploadBackupExport writes the readable dump to S3 and returns its object key.
func (s *Server) uploadBackupExport(config objectstore.Config, backup model.Backup) (string, error) {
	reader, done, err := s.openBackupExport(backup)
	if err != nil {
		return "", err
	}
	defer done()
	temp, err := os.CreateTemp(s.databases.Root(), ".export-*.tmp")
	if err != nil {
		return "", err
	}
	defer func() { temp.Close(); os.Remove(temp.Name()) }()
	hash := sha256.New()
	// The dump can never be larger than the project disk it came from.
	limit := backup.ProjectSpec.DiskMB << 20
	if limit <= 0 {
		limit = 64 << 30
	}
	n, err := io.Copy(io.MultiWriter(temp, hash), io.LimitReader(reader, limit+1))
	if err != nil {
		return "", err
	}
	if n > limit {
		return "", fmt.Errorf("backup export exceeds the project disk size")
	}
	if _, err = temp.Seek(0, io.SeekStart); err != nil {
		return "", err
	}
	key := "database-backups/" + backupExportName(backup)
	contentType := "application/octet-stream"
	if backupExportFormat(backup) == "sql" {
		contentType = "application/sql"
	}
	if err = objectstore.PutReader(config, key, contentType, temp, n, hex.EncodeToString(hash.Sum(nil))); err != nil {
		return "", err
	}
	return key, nil
}

func legacyBackupS3Key(backup model.Backup) string {
	return "database-backups/" + backup.ID + ".enc"
}

func backupS3Key(backup model.Backup) string {
	if backup.S3Key != "" {
		return backup.S3Key
	}
	return legacyBackupS3Key(backup)
}

var legacyS3Retry = struct {
	sync.Mutex
	after map[string]time.Time
}{after: map[string]time.Time{}}

// migrateLegacyS3Backups replaces encrypted .enc objects from older versions with readable dumps.
func (s *Server) migrateLegacyS3Backups() {
	d := s.databases
	d.Lock()
	items := []model.Backup{}
	for _, b := range d.Backups {
		if b.State == "READY" && b.Destination == "s3" && b.ConnectionID != "" && b.S3Key == "" {
			items = append(items, b)
		}
	}
	d.Unlock()
	for _, b := range items {
		legacyS3Retry.Lock()
		wait := time.Now().Before(legacyS3Retry.after[b.ID])
		legacyS3Retry.Unlock()
		if wait {
			continue
		}
		config, err := s.S3.GetConnection(b.ConnectionID)
		key := ""
		if err == nil {
			key, err = s.uploadBackupExport(config, b)
		}
		if err != nil {
			legacyS3Retry.Lock()
			legacyS3Retry.after[b.ID] = time.Now().Add(time.Hour)
			legacyS3Retry.Unlock()
			continue
		}
		_ = objectstore.Delete(config, legacyBackupS3Key(b), false)
		d.Lock()
		if current, ok := d.Backups[b.ID]; ok && current.S3Key == "" {
			before := s.databaseCheckpoint()
			current.S3Key = key
			d.Backups[b.ID] = current
			_ = s.saveDatabase(before)
		}
		d.Unlock()
	}
}
