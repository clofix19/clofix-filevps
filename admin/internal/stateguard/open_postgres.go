//go:build postgres

package stateguard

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
		log.Printf("stateguard schema: %v (falling back to memory)", err)
		return NewMemory()
	}
	return p
}
