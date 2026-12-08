//go:build postgres

package connectx

import (
	"database/sql"
	"log"
)

// NewRepositoryFromDB returns a Postgres-backed pairing repository.
func NewRepositoryFromDB(db *sql.DB) Repository {
	if db == nil {
		return NewMemory()
	}
	p := NewPostgres(db)
	if err := p.EnsureSchema(); err != nil {
		log.Printf("connectx pairing schema: %v (falling back to memory)", err)
		return NewMemory()
	}
	return p
}
