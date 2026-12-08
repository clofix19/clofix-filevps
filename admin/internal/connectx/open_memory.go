//go:build !postgres

package connectx

import "database/sql"

// NewRepositoryFromDB returns an in-memory pairing store (non-postgres builds).
func NewRepositoryFromDB(_ *sql.DB) Repository {
	return NewMemory()
}
