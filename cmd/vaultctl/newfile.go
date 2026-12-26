package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// syncFile is (*os.File).Sync; tests make it fail.
var syncFile = (*os.File).Sync

// newFile is a file prepared before its content exists: a temporary file
// in the destination's folder, so that a folder that can't be written is
// found out first. Its final name appears only with publish, complete and
// synced, and never replaces a file.
type newFile struct {
	path string
	tmp  *os.File
}

// createNew prepares path, which must not exist. The caller defers discard.
func createNew(path string) (*newFile, error) {
	if path == "" {
		return nil, errors.New("-out is required")
	}
	if _, err := os.Lstat(path); err == nil {
		return nil, fmt.Errorf("%s exists; an envelope is never overwritten", path)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*") // mode 0600
	if err != nil {
		return nil, err
	}
	return &newFile{path: path, tmp: tmp}, nil
}

// discard removes the temporary file, if it is still there.
func (n *newFile) discard() {
	_ = n.tmp.Close()
	_ = os.Remove(n.tmp.Name())
}

// publish writes b and gives the file its final name. After an error
// neither name is left (another's file at path is untouched).
func (n *newFile) publish(b []byte) error {
	defer n.discard()
	if _, err := n.tmp.Write(b); err != nil {
		return err
	}
	if err := syncFile(n.tmp); err != nil {
		return err
	}
	if err := n.tmp.Close(); err != nil {
		return err
	}
	if err := os.Link(n.tmp.Name(), n.path); err != nil { // refuses an existing name
		return err
	}
	err := os.Remove(n.tmp.Name())
	if err == nil {
		err = syncDir(filepath.Dir(n.path))
	}
	if err != nil {
		return errors.Join(err, os.Remove(n.path))
	}
	return nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(syncFile(d), d.Close())
}
