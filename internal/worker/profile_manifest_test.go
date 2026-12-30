package worker

import "testing"

func TestMatchProfileNodeManifest(t *testing.T) {
	for _, tt := range []struct {
		name, report, want string
	}{
		{"workspace package", `{"manifests":[{"ecosystem":"npm","path":"package.json","kind":"manifest"}]}`, "node"},
		{"case insensitive ecosystem", `{"manifests":[{"ecosystem":"NPM","path":"package.json","kind":"manifest"}]}`, "node"},
		{"nested package", `{"manifests":[{"ecosystem":"npm","path":"docs/package.json","kind":"manifest"}]}`, ""},
		{"lockfile only", `{"manifests":[{"ecosystem":"npm","path":"package.json","kind":"lockfile"}]}`, ""},
		{"other ecosystem", `{"manifests":[{"ecosystem":"composer","path":"package.json","kind":"manifest"}]}`, ""},
		{"PHP priority", `{"package_managers":[{"name":"Composer"}],"manifests":[{"ecosystem":"npm","path":"package.json","kind":"manifest"}]}`, "php"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := matchProfile([]byte(tt.report)); got.Name != tt.want {
				t.Fatalf("profile = %q, want %q", got.Name, tt.want)
			}
		})
	}
}

func TestMatchProfileNestedCargo(t *testing.T) {
	const nested = `"package_managers":[{"name":"Cargo","config_files":["frontend/src-tauri/Cargo.toml"]}]`
	for _, tt := range []struct {
		name, report, want string
	}{
		{"Python dominant", `{"languages":[{"name":"Python"},{"name":"Rust"}],` + nested + `}`, "python"},
		{"TypeScript dominant", `{"languages":[{"name":"TypeScript"},{"name":"Python"},{"name":"Rust"}],` + nested + `}`, "node"},
		{"C dominant", `{"languages":[{"name":"C"},{"name":"Rust"}],"tools":{"build":[{"name":"Make"}]},` + nested + `}`, "c-cpp"},
		{"Rust dominant", `{"languages":[{"name":"Rust"},{"name":"Python"}],"tools":{"build":[{"name":"Make"}]},` + nested + `}`, "rust"},
		{"dominant language without a profile", `{"languages":[{"name":"Shell"},{"name":"Rust"}],` + nested + `}`, "rust"},
		{"no languages", `{` + nested + `}`, "rust"},
		{"root package manager still wins", `{"languages":[{"name":"TypeScript"}],"package_managers":[{"name":"pip"},{"name":"Cargo","config_files":["src-tauri/Cargo.toml"]}]}`, "python"},
		{"root crate", `{"languages":[{"name":"Python"},{"name":"Rust"}],"package_managers":[{"name":"Cargo","config_files":["Cargo.toml","Cargo.lock"]}]}`, "rust"},
		{"root lockfile without a root manifest", `{"languages":[{"name":"Python"}],"package_managers":[{"name":"Cargo","config_files":["src-tauri/Cargo.toml","Cargo.lock"]}]}`, "python"},
		{"location not reported", `{"languages":[{"name":"Python"},{"name":"Rust"}],"package_managers":[{"name":"Cargo"}]}`, "rust"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := matchProfile([]byte(tt.report)); got.Name != tt.want {
				t.Fatalf("profile = %q, want %q", got.Name, tt.want)
			}
		})
	}
}
