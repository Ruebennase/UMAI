package demoapp

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/umai-protocol/umai/pkg/umaispool"
)

// DocumentInfo describes a sample document stored in the demo application's local documents directory.
type DocumentInfo struct {
	Name    string    `json:"name"`
	Size    int64     `json:"size"`
	ModTime time.Time `json:"mod_time"`
	SHA256  string    `json:"sha256,omitempty"`
}

// DocStore manages the demo application's per-user local document workspaces (<dataDir>/docs/u-<hash>/),
// completely decoupled from pkg/umaispool's outbox/inbox spool directories.
type DocStore struct {
	mu            sync.RWMutex
	docsDir       string
	stagingDir    string
	maxUploadSize int64
	defaultUser   string
}

// NewDocStore initializes <dataDir>/docs/ and its private staging folder (<dataDir>/.docs-staging/).
func NewDocStore(dataDir string, maxUploadSize int64) (*DocStore, error) {
	absDataDir, err := filepath.Abs(dataDir)
	if err != nil {
		return nil, fmt.Errorf("resolving data directory: %w", err)
	}
	if maxUploadSize <= 0 {
		maxUploadSize = umaispool.DefaultMaxUploadSize
	}
	docsDir := filepath.Join(absDataDir, "docs")
	stagingDir := filepath.Join(absDataDir, ".docs-staging")

	_ = os.RemoveAll(stagingDir)
	for _, dir := range []string{docsDir, stagingDir} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return nil, fmt.Errorf("creating directory %s: %w", dir, err)
		}
	}

	return &DocStore{
		docsDir:       docsDir,
		stagingDir:    stagingDir,
		maxUploadSize: maxUploadSize,
		defaultUser:   "admin",
	}, nil
}

// SetDefaultUser sets the default username used by single-user helper methods.
func (ds *DocStore) SetDefaultUser(username string) {
	if username == "" {
		return
	}
	ds.mu.Lock()
	ds.defaultUser = username
	ds.mu.Unlock()
}

func (ds *DocStore) userDirLocked(username string) (string, error) {
	if username == "" {
		username = ds.defaultUser
	}
	if username == "" {
		username = "admin"
	}
	sum := sha256.Sum256([]byte("umai-demo-user:" + username))
	dir := filepath.Join(ds.docsDir, "u-"+hex.EncodeToString(sum[:16]))
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	return dir, nil
}

// ListDocuments lists all regular files in the default user's document workspace.
func (ds *DocStore) ListDocuments() ([]DocumentInfo, error) {
	return ds.ListDocumentsForUser("")
}

// ListDocumentsForUser lists all regular files in username's isolated document workspace.
func (ds *DocStore) ListDocumentsForUser(username string) ([]DocumentInfo, error) {
	ds.mu.Lock()
	userDir, err := ds.userDirLocked(username)
	ds.mu.Unlock()
	if err != nil {
		return nil, err
	}

	ds.mu.RLock()
	defer ds.mu.RUnlock()

	entries, err := os.ReadDir(userDir)
	if err != nil {
		return nil, err
	}

	var docs []DocumentInfo
	for _, entry := range entries {
		if entry.IsDir() || entry.Name() == ".DS_Store" {
			continue
		}
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		docs = append(docs, DocumentInfo{
			Name:    entry.Name(),
			Size:    info.Size(),
			ModTime: info.ModTime().UTC(),
		})
	}
	return docs, nil
}

// SaveDocument atomically writes an uploaded document into the default user's workspace.
func (ds *DocStore) SaveDocument(filename string, r io.Reader) (*DocumentInfo, error) {
	return ds.SaveDocumentForUser("", filename, r)
}

// SaveDocumentForUser atomically writes an uploaded document into username's isolated workspace.
func (ds *DocStore) SaveDocumentForUser(username, filename string, r io.Reader) (*DocumentInfo, error) {
	cleanName, err := umaispool.SanitizeFilename(filename)
	if err != nil {
		return nil, err
	}

	ds.mu.Lock()
	defer ds.mu.Unlock()

	userDir, err := ds.userDirLocked(username)
	if err != nil {
		return nil, err
	}
	targetPath := filepath.Join(userDir, cleanName)
	nameHash := sha256.Sum256([]byte(cleanName))
	tmpPath := filepath.Join(ds.stagingDir, fmt.Sprintf("doc-%s-%d", hex.EncodeToString(nameHash[:8]), time.Now().UTC().UnixNano()))

	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if err != nil {
		return nil, err
	}

	hasher := sha256.New()
	limitReader := io.LimitReader(r, ds.maxUploadSize+1)
	writer := io.MultiWriter(f, hasher)

	n, err := io.Copy(writer, limitReader)
	if err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return nil, err
	}
	if n > ds.maxUploadSize {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return nil, umaispool.ErrFileTooLarge
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return nil, err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return nil, err
	}
	if err := umaispool.SyncDir(ds.stagingDir); err != nil {
		_ = os.Remove(tmpPath)
		return nil, err
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		_ = os.Remove(tmpPath)
		return nil, err
	}
	if err := umaispool.SyncDir(userDir); err != nil {
		return nil, err
	}

	return &DocumentInfo{
		Name:    cleanName,
		Size:    n,
		ModTime: time.Now().UTC(),
		SHA256:  hex.EncodeToString(hasher.Sum(nil)),
	}, nil
}

// GetDocumentPath returns the validated path of a regular document file in the default user's workspace.
func (ds *DocStore) GetDocumentPath(filename string) (string, error) {
	return ds.GetDocumentPathForUser("", filename)
}

// GetDocumentPathForUser returns the validated path of a regular document file in username's isolated workspace.
func (ds *DocStore) GetDocumentPathForUser(username, filename string) (string, error) {
	cleanName, err := umaispool.SanitizeFilename(filename)
	if err != nil {
		return "", err
	}

	ds.mu.Lock()
	userDir, err := ds.userDirLocked(username)
	ds.mu.Unlock()
	if err != nil {
		return "", err
	}

	ds.mu.RLock()
	defer ds.mu.RUnlock()

	targetPath := filepath.Join(userDir, cleanName)
	if fi, err := os.Lstat(targetPath); err != nil || !fi.Mode().IsRegular() {
		return "", umaispool.ErrNotFound
	}
	return targetPath, nil
}

// DeleteDocument removes a document from the default user's workspace.
func (ds *DocStore) DeleteDocument(filename string) error {
	return ds.DeleteDocumentForUser("", filename)
}

// DeleteDocumentForUser removes a document from username's isolated workspace.
func (ds *DocStore) DeleteDocumentForUser(username, filename string) error {
	cleanName, err := umaispool.SanitizeFilename(filename)
	if err != nil {
		return err
	}

	ds.mu.Lock()
	defer ds.mu.Unlock()

	userDir, err := ds.userDirLocked(username)
	if err != nil {
		return err
	}
	targetPath := filepath.Join(userDir, cleanName)
	if err := os.Remove(targetPath); err != nil {
		if os.IsNotExist(err) {
			return umaispool.ErrNotFound
		}
		return err
	}
	return nil
}
