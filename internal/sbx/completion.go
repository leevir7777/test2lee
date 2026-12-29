package sbx

import (
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// OpenForCompletion opens only existing state for the CLI's __complete
// queries. It does not initialize a runtime, create state, or repair updates.
func OpenForCompletion() (*Service, error) {
	p, err := DefaultPaths()
	if err != nil {
		return nil, err
	}
	if os.Getenv("LEE_SANDBOX_CANDIDATE") == "1" {
		// Completion has no authenticated candidate handoff.
		return nil, ErrStateDBRecoveryRequired
	}
	s := &Service{Paths: p, launchDisabled: true}
	res, err := s.completionState()
	if err != nil {
		return nil, err
	}
	db, err := completionDB(res.Path)
	if err != nil {
		return nil, err
	}
	s.Store = &Store{db: db}
	s.Store.writeBlocked.Store(true)
	// Validate only the columns used for completion. An older usable DB
	// should not require a migration just to complete an environment name.
	rows, err := db.Query(completionQuery + " LIMIT 0")
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := rows.Close(); err != nil {
		_ = db.Close()
		return nil, err
	}
	if res.GenerationID != "" {
		id, err := s.Store.Setting(activeGenerationSetting)
		if err != nil {
			_ = db.Close()
			return nil, err
		}
		if id != "" && id != res.GenerationID {
			_ = db.Close()
			return nil, ErrStateDBRecoveryRequired
		}
	}
	// An update may have committed while SQLite opened the file. Do not
	// present the previous generation as the new one, even for completion.
	current, err := s.completionState()
	if err != nil || res.Source != current.Source || res.GenerationID != current.GenerationID || !sameFilePath(res.Path, current.Path) {
		_ = db.Close()
		if err != nil {
			return nil, err
		}
		return nil, ErrStateDBRecoveryRequired
	}
	return s, nil
}

func (s *Service) completionState() (*StateDBResolution, error) {
	p := s.Paths
	var res *StateDBResolution
	if override := dbEnvOverride(); override != "" {
		// The normal explicit-path validator probes for write access.
		abs, err := filepath.Abs(override)
		if err != nil {
			return nil, err
		}
		res = &StateDBResolution{Path: abs, Source: stateDBSourceEnv}
	} else {
		if fi, err := os.Lstat(p.ActiveDBPointer()); err == nil && !fi.Mode().IsRegular() {
			return nil, ErrStateDBRecoveryRequired
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		var err error
		res, err = p.ResolveStateDB()
		if err != nil {
			return nil, err
		}
	}
	// Mirror ResolveStateDBForService's committed-generation check without
	// UpdateControl(), which would create or migrate the control database.
	controlPath := p.UpdateControlDB()
	if _, err := os.Lstat(controlPath); errors.Is(err, os.ErrNotExist) {
		return res, nil
	} else if err != nil {
		return nil, err
	}
	db, err := completionDB(controlPath)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	active, err := (&UpdateControlDB{db: db}).GetActiveDeployment()
	if err != nil {
		return nil, err
	}
	if active != nil && active.GenerationID != "" &&
		(!safeSessionID(active.GenerationID) || res.Source != stateDBSourcePointer || res.GenerationID != active.GenerationID ||
			!sameFilePath(res.Path, activeDBPathForGen(s, active.GenerationID))) {
		return nil, ErrStateDBRecoveryRequired
	}
	return res, nil
}

// SQLite may create a WAL and shared-memory index even in mode=ro. A closed
// database can be read immutable. An active WAL must be read through the
// existing index so committed rows still in the WAL are not lost.
func completionDB(path string) (*sql.DB, error) {
	var wal, shm bool
	for _, suffix := range []string{"", "-journal", "-wal", "-shm"} {
		fi, err := os.Lstat(path + suffix)
		if suffix != "" && errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if !fi.Mode().IsRegular() {
			return nil, ErrStateDBRecoveryRequired
		}
		switch suffix {
		case "-journal":
			if fi.Size() > 0 {
				return nil, ErrStateDBRecoveryRequired
			}
		case "-wal":
			wal = fi.Size() > 0
		case "-shm":
			shm = fi.Size() > 0
		}
	}
	if err := verifyDBFileIdentity(path); err != nil {
		return nil, err
	}
	escaped := (&url.URL{Path: filepath.ToSlash(path)}).EscapedPath()
	uri := "file:" + escaped + "?mode=ro&_pragma=query_only(1)&_pragma=temp_store(MEMORY)"
	if !wal {
		uri += "&immutable=1"
	} else if !shm {
		return nil, fmt.Errorf("%w: missing WAL index", ErrStateDBRecoveryRequired)
	}
	db, err := sql.Open("sqlite", uri)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	return db, nil
}

const completionQuery = "SELECT id,name,status FROM sandboxes ORDER BY created_at DESC,id"

// CompletionSandboxes reads display fields without loading credentials.
func (s *Service) CompletionSandboxes() ([]*Sandbox, error) {
	rows, err := s.Store.db.Query(completionQuery)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []*Sandbox
	for rows.Next() {
		var sb Sandbox
		if err := rows.Scan(&sb.ID, &sb.Name, &sb.Status); err != nil {
			return nil, err
		}
		list = append(list, &sb)
	}
	return list, rows.Err()
}

// CompletionProjects does not look up host directories or open a guest.
func (s *Service) CompletionProjects(id string) []Project {
	if id == "" {
		return nil
	}
	var list []Project
	for _, p := range s.loadProjects() {
		if p.SandboxID == id && validateGuestCwd(p.GuestPath) == nil {
			list = append(list, Project{SandboxID: id, GuestPath: p.GuestPath})
		}
	}
	return list
}

// CompletionMappings reads only saved mappings with a matching saved grant.
// DirMounts and authorizeMountSource inspect live guest or host state and
// must never run on Tab. A suggestion says nothing about mount readiness.
func (s *Service) CompletionMappings(id string) []DirMount {
	if id == "" {
		return nil
	}
	grants, err := s.loadMountGrants(id)
	if err != nil {
		return nil
	}
	var out []DirMount
	for _, m := range s.loadMounts(id) {
		if !strings.HasPrefix(m.GuestPath, "/workspace/") || path.Clean(m.GuestPath) != m.GuestPath ||
			validateGuestCwd(m.GuestPath) != nil || m.GrantID == "" || !filepath.IsAbs(m.HostPath) ||
			!strings.EqualFold(filepath.Clean(m.HostPath), m.RealSource) || filepath.Dir(m.RealSource) == m.RealSource {
			continue
		}
		for _, g := range grants {
			if g.SandboxID != id || g.ID != m.GrantID || !filepath.IsAbs(g.RealRoot) || filepath.Dir(g.RealRoot) == g.RealRoot {
				continue
			}
			if rel, err := filepath.Rel(g.RealRoot, m.RealSource); err == nil && filepath.IsLocal(rel) {
				out = append(out, DirMount{HostPath: m.RealSource, GuestPath: m.GuestPath})
				break
			}
		}
	}
	return out
}
