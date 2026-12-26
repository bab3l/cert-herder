package certimport

import (
	"context"
	"errors"
	"io"
	"io/fs"
)

// skippedDirs hold copies or third-party files.
var skippedDirs = map[string]bool{
	".git": true, ".hg": true, ".svn": true, ".bzr": true,
	".terraform": true, "node_modules": true,
}

// Scan examines a directory tree. Symbolic links are reported but not followed: a
// target inside the tree is found by itself. For a directory on disk pass
// os.OpenRoot(dir).FS() rather than os.DirFS, because it also withstands links that are
// swapped in while the scan runs.
//
// Unreadable files are findings. An error means that the root cannot be read or that
// ctx ended.
func Scan(ctx context.Context, fsys fs.FS, opts Options) (*Report, error) {
	opts, err := opts.withDefaults(50_000, 100_000_000)
	if err != nil {
		return nil, err
	}
	c := newCollector(opts)
	files := 0
	err = fs.WalkDir(fsys, ".", func(name string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			if name == "." {
				return err
			}
			c.unreadable(name, err)
			return nil
		}
		if d.IsDir() {
			if skippedDirs[d.Name()] {
				return fs.SkipDir
			}
			return nil
		}
		if files++; files > opts.Limits.Files {
			c.report.Truncated = true
			c.report.Findings.add(CodeLimit, Error, "stopped after %d files", opts.Limits.Files)
			return fs.SkipAll
		}
		if err := c.scanFile(ctx, fsys, name, d); err != nil {
			return err
		}
		if c.full {
			return fs.SkipAll
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return c.assemble(ctx)
}

func (c *collector) scanFile(ctx context.Context, fsys fs.FS, name string, d fs.DirEntry) error {
	f := File{Path: name}
	switch {
	case d.Type()&fs.ModeSymlink != 0:
		if looksRelevant(name) {
			f.Findings.add(CodeSymlink, Info, "symbolic link, not followed")
		}
		c.addFile(f)
		return nil
	case !d.Type().IsRegular(): // opening a named pipe would block
		c.addFile(f)
		return nil
	}
	data, err := readLimited(fsys, name, c.opts.Limits.FileSize)
	switch {
	case errors.Is(err, ErrTooLarge):
		if looksRelevant(name) {
			f.Findings.add(CodeTooLarge, Error, "larger than %d bytes, not read", c.opts.Limits.FileSize)
		}
		c.addFile(f)
		return nil
	case err != nil:
		c.unreadable(name, err)
		return nil
	}
	return c.read(ctx, name, data)
}

func (c *collector) unreadable(name string, err error) {
	// The path is in the report already.
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) {
		err = pathErr.Err
	}
	f := File{Path: name}
	f.Findings.add(CodeUnreadable, Error, "cannot be read: %s", clean(err.Error()))
	c.addFile(f)
}

func readLimited(fsys fs.FS, name string, limit int64) ([]byte, error) {
	f, err := fsys.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if info.Size() > limit {
		return nil, ErrTooLarge
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(data)) > limit {
		err = ErrTooLarge
	}
	return data, err
}
