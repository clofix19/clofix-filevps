//go:build !postgres

package sshsecure

import "database/sql"

// NewRepositoryFromDB ignores db outside postgres builds.
func NewRepositoryFromDB(db *sql.DB) Repository {
	return NewMemory()
}
