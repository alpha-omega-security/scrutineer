package web

import (
	"context"
	"errors"

	"scrutineer/internal/db"
)

func (s *Server) bulkImportRepo(ctx context.Context, input RepoInput, model string, rescan bool) (created, queued bool, err error) {
	repo, created, promoted, err := s.createRepoRow(ctx, &input, db.RepositoryOriginUser)
	if err != nil {
		return created, false, err
	}
	if !created && !rescan && input.Branch == "" && input.SubPath == "" && !s.promotedWithoutScans(repo, promoted) {
		return false, false, nil
	}
	queued, err = s.enqueueDefaultTriage(ctx, repo, input, model, true)
	if errors.Is(err, ErrRepoFederationOptOut) {
		return created, false, nil
	}
	return created, queued, err
}
