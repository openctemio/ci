package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/openctemio/ci/internal/gate"
)

// status is what a scan job hands to the final gate job: whether the scan
// completed and reached the platform, and the counts the local gate needs.
// It holds no finding text, so it can travel as a CI artifact.
type status struct {
	Capability string     `json:"capability"`
	Tool       string     `json:"tool"`
	Version    string     `json:"tool_version,omitempty"`
	OK         bool       `json:"ok"`
	Pushed     bool       `json:"pushed"`
	Error      string     `json:"error,omitempty"`
	Tally      gate.Tally `json:"tally"`
	// Pending names the CTIS report, beside the status file, that the job
	// could not upload; the gate job uploads it into the same run.
	Pending string `json:"pending,omitempty"`
	// Upload says whether the results reached OpenCTEM: "uploaded",
	// "not_uploaded" (it should have, and UploadReason says why not) or
	// "skipped" (the job does not report, and UploadReason says why).
	Upload       string `json:"upload,omitempty"`
	UploadReason string `json:"upload_reason,omitempty"`
	// FailOnOutage: the organization's gate policy wants a change that
	// OpenCTEM could not judge to fail. The gate job reads it here too, for
	// when it cannot sign in itself. It can only make the gate stricter.
	FailOnOutage bool `json:"fail_on_outage,omitempty"`
	// Busy: the results were not uploaded because OpenCTEM stayed busy. The
	// gate job only words its messages by it.
	Busy bool `json:"busy,omitempty"`
	// ErrorClass is the kind of failure of a scan that is not OK.
	ErrorClass string `json:"error_class,omitempty"`
	// Partial: the tool failed, and what it found before failing was
	// uploaded marked partial. The capability still counts as failed.
	Partial bool `json:"partial,omitempty"`
	// UnusedConfig names the scanner configuration and ignore files of the
	// scanned tree. They had no effect on the results.
	UnusedConfig []string `json:"unused_config,omitempty"`
	// dir is where the status file was read from (not serialized).
	dir string
}

// pendingSuffix ends the name of a report a scan job could not upload.
const pendingSuffix = ".pending.ctis.json"

// maxPendingSize bounds a pending report the gate job reads. Upload sends
// a large report in parts, so this is not the platform's request limit.
const maxPendingSize = 256 << 20

var pendingNameRe = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}\.pending\.ctis\.json$`)

// readPending reads the report a status names as pending: a plain file
// beside the status file, under its fixed name pattern and size cap.
func readPending(st status) ([]byte, error) {
	if !pendingNameRe.MatchString(st.Pending) || st.Pending != st.Capability+pendingSuffix {
		return nil, errors.New("the pending report has an unexpected name")
	}
	path := filepath.Join(st.dir, st.Pending)
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxPendingSize {
		return nil, errors.New("the pending report is not a plain file within the size limit")
	}
	return os.ReadFile(path) // #nosec G304 -- fixed name beside a status file the pipeline handed over
}

// statusSuffix ends every status file name.
const statusSuffix = ".status.json"

// Limits on what the gate job reads.
const (
	maxStatusFiles = 64
	maxStatusSize  = 64 << 10
)

var capNameRe = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)

// unusedConfigRe and maxUnusedConfig bound the file names a status may hold.
var unusedConfigRe = regexp.MustCompile(`^[a-z.-]{1,64}$`)

const maxUnusedConfig = 16

func writeStatus(path string, s status) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	if dir := filepath.Dir(path); dir != "" {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return err
		}
	}
	return os.WriteFile(path, append(b, '\n'), 0o644) // #nosec G306 -- a CI artifact, no secret
}

// readStatuses reads every *.status.json under dir (one level of
// subdirectories, the shape CI artifact downloads take), keyed by
// capability. Two files for one capability are an error: a job cannot
// stand in for another.
func readStatuses(dir string) (map[string]status, error) {
	var files []string
	for _, pattern := range []string{"*" + statusSuffix, "*/*" + statusSuffix} {
		m, err := filepath.Glob(filepath.Join(dir, pattern))
		if err != nil {
			return nil, err
		}
		files = append(files, m...)
	}
	if len(files) > maxStatusFiles {
		return nil, fmt.Errorf("more than %d status files under %s", maxStatusFiles, dir)
	}
	out := map[string]status{}
	for _, f := range files {
		s, err := readStatus(f)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		s.dir = filepath.Dir(f)
		if _, dup := out[s.Capability]; dup {
			return nil, fmt.Errorf("two status files for capability %q", s.Capability)
		}
		out[s.Capability] = s
	}
	return out, nil
}

func readStatus(path string) (status, error) {
	var s status
	fi, err := os.Lstat(path)
	if err != nil {
		return s, err
	}
	if !fi.Mode().IsRegular() {
		return s, errors.New("not a regular file")
	}
	f, err := os.Open(path) // #nosec G304 -- a status file the pipeline handed over
	if err != nil {
		return s, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxStatusSize+1))
	if err != nil {
		return s, err
	}
	if len(data) > maxStatusSize {
		return s, errors.New("status file too large")
	}
	if err := json.Unmarshal(data, &s); err != nil {
		return s, fmt.Errorf("not a status file: %w", err)
	}
	s.Capability = strings.ToLower(strings.TrimSpace(s.Capability))
	if !capNameRe.MatchString(s.Capability) {
		return s, errors.New("status file names no valid capability")
	}
	if !validUploadState(s.Upload) || !classRe.MatchString(s.UploadReason) || !classRe.MatchString(s.ErrorClass) {
		return s, errors.New("status file has an invalid upload state")
	}
	if len(s.UnusedConfig) > maxUnusedConfig {
		return s, errors.New("status file names too many unused files")
	}
	for _, f := range s.UnusedConfig {
		if !unusedConfigRe.MatchString(f) {
			return s, errors.New("status file names an invalid unused file")
		}
	}
	for k, v := range s.Tally.Severity {
		if v < 0 || len(k) > 16 {
			return s, errors.New("status file has an invalid tally")
		}
	}
	for k, v := range s.Tally.Risk {
		if v < 0 || len(k) > 16 {
			return s, errors.New("status file has an invalid tally")
		}
	}
	return s, nil
}
