package scanner

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// RulesContentName is the report's tool content entry for sast rules read
// from a path. OpenCTEM compares it between runs: a finding is marked fixed
// only when both runs ran the same rules.
const RulesContentName = "repository-rules"

// PathRules describes the sast rules a run read from a path.
type PathRules struct {
	// SHA256 of the rule files' relative paths and bytes; empty when it
	// could not be made (the rules are unknown).
	SHA256 string
}

// Limits of a rules digest: past them the rules are unknown.
const (
	maxRuleEntries = 20000
	maxRuleFiles   = 5000
	maxRuleBytes   = 32 << 20
)

// registryRules reports whether the engine fetches the rules itself instead
// of reading a path.
func registryRules(cfg string) bool {
	return cfg == "auto" || strings.Contains(cfg, "://") ||
		strings.HasPrefix(cfg, "p/") || strings.HasPrefix(cfg, "r/") || strings.HasPrefix(cfg, "s/")
}

// pathRules describes the rules cfg names, nil when they are not read from a
// path of the pipeline's (the image's pack, a registry pack). A relative path
// is relative to dir (the engine runs there).
func pathRules(cfg, dir string) *PathRules {
	if cfg == PackDir || registryRules(cfg) {
		return nil
	}
	if !filepath.IsAbs(cfg) {
		cfg = filepath.Join(dir, cfg)
	}
	sum, err := rulesDigest(cfg, dir)
	if err != nil {
		return &PathRules{}
	}
	return &PathRules{SHA256: sum}
}

// rulesDigest digests what the engine loads from path: the file, or every
// .yml and .yaml file below the directory. A link that leaves the rules
// directory (or, for path itself, the scanned directory dir) is refused.
func rulesDigest(path, dir string) (string, error) {
	path = filepath.Clean(path)
	root, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", err
	}
	if within(path, dir) {
		base, err := filepath.EvalSymlinks(dir)
		if err != nil {
			return "", err
		}
		if !within(root, base) {
			return "", errors.New("the rules path leaves the scanned directory")
		}
	}
	fi, err := os.Stat(root)
	if err != nil {
		return "", err
	}
	files := map[string]string{} // relative path -> file to read
	if fi.Mode().IsRegular() {
		files[filepath.Base(path)] = root
	} else if err := ruleFiles(root, files); err != nil {
		return "", err
	}
	if len(files) == 0 {
		return "", errors.New("no rule files")
	}
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	slices.Sort(names)
	h := sha256.New()
	total := int64(0)
	for _, n := range names {
		f, err := os.Open(files[n]) // #nosec G304 -- a regular file of the rules path, checked above
		if err != nil {
			return "", err
		}
		data, err := io.ReadAll(io.LimitReader(f, maxRuleBytes-total+1))
		_ = f.Close()
		if err != nil {
			return "", err
		}
		if total += int64(len(data)); total > maxRuleBytes {
			return "", errors.New("the rules are too large")
		}
		// Lengths first: no two sets of files give the same input.
		_, _ = fmt.Fprintf(h, "%d:%s%d:", len(n), n, len(data))
		_, _ = h.Write(data)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ruleFiles adds the rule files below root to files.
func ruleFiles(root string, files map[string]string) error {
	entries := 0
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entries++; entries > maxRuleEntries {
			return errors.New("too many entries in the rules directory")
		}
		read, mode := p, d.Type()
		if mode&fs.ModeSymlink != 0 {
			if read, err = filepath.EvalSymlinks(p); err != nil {
				return err
			}
			if !within(read, root) {
				return errors.New("a link leaves the rules directory")
			}
			fi, err := os.Stat(read)
			if err != nil {
				return err
			}
			// A linked directory inside: its files are read where they are.
			if fi.IsDir() {
				return nil
			}
			mode = fi.Mode().Type()
		}
		if d.IsDir() || (filepath.Ext(p) != ".yml" && filepath.Ext(p) != ".yaml") {
			return nil
		}
		if !mode.IsRegular() {
			return errors.New("a rule file is not a regular file")
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		if len(files) >= maxRuleFiles {
			return errors.New("too many rule files")
		}
		files[filepath.ToSlash(rel)] = read
		return nil
	})
}
