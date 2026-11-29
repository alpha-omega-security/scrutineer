package web

import (
	"context"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"scrutineer/internal/db"
)

func (s *Server) createRepositoryWithAudit(ctx context.Context, repo *db.Repository) (bool, error) {
	var created bool
	err := s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var err error
		created, err = insertRepositoryWithAudit(tx, repo)
		return err
	})
	return created && err == nil, err
}

// insertRepositoryWithAudit participates in the caller's mutation transaction.
func insertRepositoryWithAudit(tx *gorm.DB, repo *db.Repository) (bool, error) {
	requested := repo.Origin
	insert := tx.Clauses(clause.OnConflict{
		Columns: []clause.Column{{Name: "url"}}, DoNothing: true,
	}).Create(repo)
	if insert.Error != nil {
		return false, insert.Error
	}
	if insert.RowsAffected == 0 {
		if err := tx.Where("url = ?", repo.URL).First(repo).Error; err != nil {
			return false, err
		}
		return false, upgradeRepositoryOrigin(tx, repo, requested)
	}
	if err := logRepositoryMutation(tx, db.AuditEventRepositoryCreated, *repo); err != nil {
		return false, err
	}
	return true, nil
}

// upgradeRepositoryOrigin promotes an existing dependency row to user when a
// person adds the same URL by hand. It never downgrades a user row.
func upgradeRepositoryOrigin(tx *gorm.DB, repo *db.Repository, requested string) error {
	if requested != db.RepositoryOriginUser || repo.Origin != db.RepositoryOriginDependency {
		return nil
	}
	if err := tx.Model(repo).UpdateColumn("origin", db.RepositoryOriginUser).Error; err != nil {
		return err
	}
	repo.Origin = db.RepositoryOriginUser
	return nil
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
