//go:build postgres

package sshsecure

import (
	"database/sql"
	"log"
)

// NewRepositoryFromDB returns a Postgres-backed repository and ensures schema.
func NewRepositoryFromDB(db *sql.DB) Repository {
	if db == nil {
		return NewMemory()
	}
	p := NewPostgres(db)
	if err := p.EnsureSchema(); err != nil {
		log.Printf("sshsecure schema: %v (falling back to memory)", err)
		return NewMemory()
	}
	return p
}
