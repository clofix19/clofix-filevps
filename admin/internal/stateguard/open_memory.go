//go:build !postgres

package stateguard

import "database/sql"

// NewRepositoryFromDB ignores db outside postgres builds.
func NewRepositoryFromDB(db *sql.DB) Repository {
	return NewMemory()
}
