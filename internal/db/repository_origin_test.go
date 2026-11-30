package db

import "testing"

func TestRepositoryOrigin_defaultsToUser(t *testing.T) {
	gdb := newTestDB(t)
	repo := Repository{URL: "https://example.com/a", Name: "a"}
	if err := gdb.Create(&repo).Error; err != nil {
		t.Fatal(err)
	}
	var got Repository
	if err := gdb.First(&got, repo.ID).Error; err != nil {
		t.Fatal(err)
	}
	if got.Origin != RepositoryOriginUser {
		t.Errorf("origin = %q, want %q", got.Origin, RepositoryOriginUser)
	}
}

func TestBackfillRepositoryOrigin(t *testing.T) {
	gdb := newTestDB(t)
	mk := func(name string) Repository {
		r := Repository{URL: "https://example.com/" + name, Name: name}
		if err := gdb.Create(&r).Error; err != nil {
			t.Fatal(err)
		}
		return r
	}
	a, b, c, d, e, f, other := mk("a"), mk("b"), mk("c"), mk("d"), mk("e"), mk("f"), mk("other")
	generated := SBOMUpload{Name: "g", Origin: SBOMOriginGenerated, Packages: []SBOMPackage{
		{Name: "a", SourceRepositoryID: &a.ID},
		{Name: "b", SourceRepositoryID: &b.ID},
		{Name: "f", SourceRepositoryID: &f.ID},
	}}
	uploaded := SBOMUpload{Name: "u", Origin: SBOMOriginUploaded, Packages: []SBOMPackage{
		{Name: "c", Scope: "direct", SourceRepositoryID: &c.ID},
		{Name: "d", Scope: "transitive", SourceRepositoryID: &d.ID},
	}}
	for _, up := range []*SBOMUpload{&generated, &uploaded} {
		if err := gdb.Create(up).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := gdb.Create(&Scan{RepositoryID: b.ID}).Error; err != nil {
		t.Fatal(err)
	}

	// f has no scan of its own but holds a finding, so a person used it.
	otherScan := Scan{RepositoryID: other.ID}
	if err := gdb.Create(&otherScan).Error; err != nil {
		t.Fatal(err)
	}
	if err := gdb.Create(&Finding{ScanID: otherScan.ID, RepositoryID: f.ID}).Error; err != nil {
		t.Fatal(err)
	}

	if err := backfillRepositoryOrigin(gdb); err != nil {
		t.Fatal(err)
	}

	want := map[uint]string{
		a.ID: RepositoryOriginDependency,
		b.ID: RepositoryOriginUser,
		c.ID: RepositoryOriginUser,
		d.ID: RepositoryOriginDependency,
		e.ID: RepositoryOriginUser,
		f.ID: RepositoryOriginUser,
	}
	for id, origin := range want {
		var got Repository
		if err := gdb.First(&got, id).Error; err != nil {
			t.Fatal(err)
		}
		if got.Origin != origin {
			t.Errorf("repo %d origin = %q, want %q", id, got.Origin, origin)
		}
	}
}

func TestEnsureRepositoryOriginBackfill(t *testing.T) {
	gdb := newTestDB(t)
	markerCount := func() int64 {
		var n int64
		if err := gdb.Model(&Setting{}).Where("key = ?", repositoryOriginBackfillKey).Count(&n).Error; err != nil {
			t.Fatal(err)
		}
		return n
	}
	originOf := func(id uint) string {
		var got Repository
		if err := gdb.First(&got, id).Error; err != nil {
			t.Fatal(err)
		}
		return got.Origin
	}
	if markerCount() != 1 {
		t.Fatal("migrate did not write the backfill marker")
	}

	if err := gdb.Where("key = ?", repositoryOriginBackfillKey).Delete(&Setting{}).Error; err != nil {
		t.Fatal(err)
	}
	repo := Repository{URL: "https://example.com/a", Name: "a"}
	if err := gdb.Create(&repo).Error; err != nil {
		t.Fatal(err)
	}
	up := SBOMUpload{Name: "g", Origin: SBOMOriginGenerated, Packages: []SBOMPackage{{Name: "a", SourceRepositoryID: &repo.ID}}}
	if err := gdb.Create(&up).Error; err != nil {
		t.Fatal(err)
	}
	if err := ensureRepositoryOriginBackfill(gdb); err != nil {
		t.Fatal(err)
	}
	if got := originOf(repo.ID); got != RepositoryOriginDependency {
		t.Errorf("origin = %q, want %q", got, RepositoryOriginDependency)
	}
	if markerCount() != 1 {
		t.Error("marker missing after backfill")
	}

	if err := gdb.Model(&repo).Update("origin", RepositoryOriginUser).Error; err != nil {
		t.Fatal(err)
	}
	if err := ensureRepositoryOriginBackfill(gdb); err != nil {
		t.Fatal(err)
	}
	if got := originOf(repo.ID); got != RepositoryOriginUser {
		t.Errorf("origin = %q after marker set, want %q", got, RepositoryOriginUser)
	}
}
