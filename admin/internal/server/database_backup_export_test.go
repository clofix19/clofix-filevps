package server

import (
	"bytes"
	"compress/gzip"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	model "github.com/clofix/filevps/admin/internal/database"
	db "github.com/clofix/filevps/worker/pkg/database"
)

func TestDatabaseBackupDownloadIsPlainSQL(t *testing.T) {
	s, _ := newSrv(t)
	if s.databases == nil {
		t.Skip("database store unavailable")
	}
	const dump = "CREATE TABLE wp_posts (ID int);\nINSERT INTO wp_posts VALUES (1);\n"
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write([]byte(dump))
	zw.Close()
	id := "dbb-" + strings.Repeat("e", 32)
	key, _ := newDatabaseBackupKey()
	path := s.databaseBackupPath(id)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	f, _ := os.Create(path)
	_, err := db.Encrypt(f, bytes.NewReader(gz.Bytes()), key, id, int64(gz.Len()))
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := s.sealDatabase(id, key)
	if err != nil {
		t.Fatal(err)
	}
	info, _ := os.Stat(path)
	created := time.Date(2026, 12, 9, 17, 45, 12, 0, time.UTC)
	b := model.Backup{ID: id, Database: "clofix", Engine: "mysql", Format: "sql.gz", State: "READY", EncryptedKey: sealed, Bytes: info.Size(), PlainBytes: int64(gz.Len()), Created: created}
	w := httptest.NewRecorder()
	s.serveDatabaseBackupDownload(w, httptest.NewRequest("GET", "/x", nil), b)
	if w.Code != 200 || w.Body.String() != dump {
		t.Fatalf("download: %d %q", w.Code, w.Body.String())
	}
	if cd := w.Header().Get("Content-Disposition"); !strings.Contains(cd, `clofix-20261209-174512.sql"`) {
		t.Fatalf("filename: %s", cd)
	}
	if got := backupExportFormat(model.Backup{Engine: "mongodb", Format: "archive.gz"}); got != "archive.gz" {
		t.Fatal("mongodb archives keep gzip", got)
	}
}
