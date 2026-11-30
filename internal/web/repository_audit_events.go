package web

import (
	"context"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"scrutineer/internal/db"
)

func (s *Server) createRepositoryWithAudit(ctx context.Context, repo *db.Repository) (created, promoted bool, err error) {
	err = s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var err error
		created, promoted, err = insertRepositoryWithAudit(tx, repo)
		return err
	})
	if err != nil {
		return false, false, err
	}
	return created, promoted, nil
}

// insertRepositoryWithAudit participates in the caller's mutation transaction.
// promoted reports that an existing dependency row became a user row.
func insertRepositoryWithAudit(tx *gorm.DB, repo *db.Repository) (created, promoted bool, err error) {
	requested := repo.Origin
	insert := tx.Clauses(clause.OnConflict{
		Columns: []clause.Column{{Name: "url"}}, DoNothing: true,
	}).Create(repo)
	if insert.Error != nil {
		return false, false, insert.Error
	}
	if insert.RowsAffected == 0 {
		if err := tx.Where("url = ?", repo.URL).First(repo).Error; err != nil {
			return false, false, err
		}
		promoted, err := upgradeRepositoryOrigin(tx, repo, requested)
		return false, promoted, err
	}
	if err := logRepositoryMutation(tx, db.AuditEventRepositoryCreated, *repo); err != nil {
		return false, false, err
	}
	return true, false, nil
}

// upgradeRepositoryOrigin promotes an existing dependency row to user when a
// person adds the same URL by hand. It never downgrades a user row.
func upgradeRepositoryOrigin(tx *gorm.DB, repo *db.Repository, requested string) (bool, error) {
	if requested != db.RepositoryOriginUser || repo.Origin != db.RepositoryOriginDependency {
		return false, nil
	}
	promoted, err := promoteOrigin(tx, repo.ID)
	if err != nil || !promoted {
		return false, err
	}
	repo.Origin = db.RepositoryOriginUser
	return true, nil
}

// promoteOrigin flips one dependency row to user and reports whether it did.
func promoteOrigin(tx *gorm.DB, repoID uint) (bool, error) {
	res := tx.Model(&db.Repository{}).
		Where("id = ? AND origin = ?", repoID, db.RepositoryOriginDependency).
		UpdateColumn("origin", db.RepositoryOriginUser)
	return res.RowsAffected > 0, res.Error
}

// promoteRepositoryOrigin marks a dependency as added by the user once a scan
// of it has been queued from its page.
func (s *Server) promoteRepositoryOrigin(ctx context.Context, repoID uint) error {
	_, err := promoteOrigin(s.DB.WithContext(ctx), repoID)
	return err
}

func deleteRepositoryWithAudit(tx *gorm.DB, repo db.Repository) error {
	result := tx.Delete(&repo)
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected != 1 {
		return gorm.ErrRecordNotFound
	}
	return logRepositoryMutation(tx, db.AuditEventRepositoryDeleted, repo)
}

func logRepositoryMutation(tx *gorm.DB, kind string, repo db.Repository) error {
	// These shared paths are operator-initiated. There is no authenticated
	// operator identity; URLs and configuration may contain secrets.
	return db.LogEvent(tx, db.AuditEventInput{
		Kind: kind, SubjectType: db.AuditSubjectRepository, SubjectID: repo.ID,
		Source: db.SourceAnalyst,
		Payload: map[string]any{
			"repository_id": repo.ID,
			"name":          repo.Name,
			"full_name":     repo.FullName,
		},
	})
}
