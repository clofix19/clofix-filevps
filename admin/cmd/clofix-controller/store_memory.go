//go:build !postgres

package main

import (
	"database/sql"
	"log"

	"github.com/clofix/filevps/admin/internal/store"
)

func storeFactory() store.Store {
	log.Println("WARNING: using in-memory store (state lost on restart); build with -tags postgres for PostgreSQL")
	return store.NewMemory()
}

func sshSecureDB() *sql.DB { return nil }
