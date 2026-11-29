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
	a, b, c, d, e := mk("a"), mk("b"), mk("c"), mk("d"), mk("e")
	generated := SBOMUpload{Name: "g", Origin: SBOMOriginGenerated, Packages: []SBOMPackage{
		{Name: "a", SourceRepositoryID: &a.ID},
		{Name: "b", SourceRepositoryID: &b.ID},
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

	if err := backfillRepositoryOrigin(gdb); err != nil {
		t.Fatal(err)
	}

	want := map[uint]string{
		a.ID: RepositoryOriginDependency,
		b.ID: RepositoryOriginUser,
		c.ID: RepositoryOriginUser,
		d.ID: RepositoryOriginDependency,
		e.ID: RepositoryOriginUser,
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
