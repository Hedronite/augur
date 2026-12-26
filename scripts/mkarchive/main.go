// Command mkarchive writes a deterministic .tar.gz: the same inputs give the
// same bytes on any host. Entries are sorted by name, carry uid/gid 0 and empty
// user and group names, the given mtime, mode 0755 for directories and
// executable files or 0644 otherwise, and the gzip header has no file name and
// no timestamp. Symlinks are refused. Stdlib only.
//
//	mkarchive OUT.tar.gz TOPDIR EPOCH DEST=SRC [DEST=SRC ...]
//
// When SRC is a directory it is walked recursively under TOPDIR/DEST.
package main

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

var (
	exit             = os.Exit
	stderr io.Writer = os.Stderr
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		if _, werr := fmt.Fprintf(stderr, "mkarchive: %v\n", err); werr != nil {
			exit(1)
			return
		}
		exit(1)
	}
}

type entry struct {
	name string
	src  string // empty for a directory
	mode int64
	size int64
}

type archiveArgs struct {
	out   string
	top   string
	epoch int64
	specs []string
}

func run(args []string) error {
	cfg, err := parseArgs(args)
	if err != nil {
		return err
	}
	byName, err := collectSpecs(cfg.top, cfg.specs)
	if err != nil {
		return err
	}
	return writeArchive(cfg.out, byName, cfg.epoch)
}

func parseArgs(args []string) (archiveArgs, error) {
	if len(args) < 4 {
		return archiveArgs{}, errors.New("usage: mkarchive OUT.tar.gz TOPDIR EPOCH DEST=SRC [DEST=SRC ...]")
	}
	epoch, err := strconv.ParseInt(args[2], 10, 64)
	if err != nil || epoch < 0 {
		return archiveArgs{}, fmt.Errorf("EPOCH %q is not a non-negative integer", args[2])
	}
	top := args[1]
	if !validTopDir(top) {
		return archiveArgs{}, fmt.Errorf("TOPDIR %q must be a single plain directory name", top)
	}
	return archiveArgs{out: args[0], top: top, epoch: epoch, specs: args[3:]}, nil
}

func validTopDir(top string) bool {
	return top != "" && !strings.ContainsAny(top, "/\\") && top != "." && top != ".."
}

func parseSpec(spec string) (dest, src string, ok bool) {
	dest, src, ok = strings.Cut(spec, "=")
	if !ok {
		return "", "", false
	}
	if dest == "" || src == "" {
		return "", "", false
	}
	if path.Clean(dest) != dest || strings.HasPrefix(dest, "/") || strings.HasPrefix(dest, "../") {
		return "", "", false
	}
	return dest, src, true
}

func collectSpecs(top string, specs []string) (map[string]entry, error) {
	byName := map[string]entry{top + "/": {name: top + "/", mode: 0o755}}
	for _, spec := range specs {
		dest, src, ok := parseSpec(spec)
		if !ok {
			return nil, fmt.Errorf("bad entry %q: want DEST=SRC with a clean relative DEST", spec)
		}
		if err := collect(byName, top, dest, src); err != nil {
			return nil, err
		}
	}
	return byName, nil
}

func writeArchive(out string, byName map[string]entry, epoch int64) error {
	names := make([]string, 0, len(byName))
	for n := range byName {
		names = append(names, n)
	}
	sort.Strings(names)

	f, err := createRootFile(out)
	if err != nil {
		return err
	}
	zw, err := gzip.NewWriterLevel(f, gzip.BestCompression)
	if err != nil {
		return errors.Join(err, f.Close())
	}
	tw := tar.NewWriter(zw)
	mtime := time.Unix(epoch, 0).UTC()
	for _, n := range names {
		if err := writeEntry(tw, byName[n], mtime); err != nil {
			return errors.Join(err, f.Close())
		}
	}
	if err := tw.Close(); err != nil {
		return errors.Join(err, f.Close())
	}
	return errors.Join(zw.Close(), f.Close())
}

func writeEntry(tw *tar.Writer, e entry, mtime time.Time) error {
	hdr := &tar.Header{Name: e.name, Mode: e.mode, ModTime: mtime, Format: tar.FormatUSTAR}
	if e.src == "" {
		hdr.Typeflag = tar.TypeDir
		return tw.WriteHeader(hdr)
	}
	hdr.Typeflag, hdr.Size = tar.TypeReg, e.size
	if err := tw.WriteHeader(hdr); err != nil {
		return err
	}
	return copyFile(tw, e.src)
}

func createRootFile(out string) (f *os.File, err error) {
	clean := filepath.Clean(out)
	root, err := os.OpenRoot(filepath.Dir(clean))
	if err != nil {
		return nil, err
	}
	defer func() {
		err = errors.Join(err, root.Close())
	}()
	return root.Create(filepath.Base(clean))
}

func lstatInRoot(src string) (fs.FileInfo, error) {
	clean := filepath.Clean(src)
	root, err := os.OpenRoot(filepath.Dir(clean))
	if err != nil {
		return nil, err
	}
	info, statErr := root.Lstat(filepath.Base(clean))
	closeErr := root.Close()
	if statErr != nil || closeErr != nil {
		return nil, errors.Join(statErr, closeErr)
	}
	return info, nil
}

func openInRoot(src string) (f *os.File, err error) {
	clean := filepath.Clean(src)
	root, err := os.OpenRoot(filepath.Dir(clean))
	if err != nil {
		return nil, err
	}
	defer func() {
		err = errors.Join(err, root.Close())
	}()
	return root.Open(filepath.Base(clean))
}

// collect adds src (a file or a tree) at top/dest, and the directories above it.
func collect(byName map[string]entry, top, dest, src string) error {
	info, err := lstatInRoot(src)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return addEntry(byName, top, dest, src, info)
	}
	return walkDir(byName, top, dest, src)
}

func addParents(byName map[string]entry, top, rel string) {
	dir := path.Dir(rel)
	if dir == "." {
		return
	}
	var prefix strings.Builder
	prefix.WriteString(top)
	prefix.WriteByte('/')
	for part := range strings.SplitSeq(dir, "/") {
		prefix.WriteString(part)
		prefix.WriteByte('/')
		n := prefix.String()
		byName[n] = entry{name: n, mode: 0o755}
	}
}

func addEntry(byName map[string]entry, top, rel, p string, fi fs.FileInfo) error {
	if fi.Mode()&fs.ModeSymlink != 0 {
		return fmt.Errorf("%s is a symbolic link; refusing", p)
	}
	addParents(byName, top, rel)
	if fi.IsDir() {
		n := top + "/" + rel + "/"
		byName[n] = entry{name: n, mode: 0o755}
		return nil
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", p)
	}
	mode := int64(0o644)
	if fi.Mode()&0o111 != 0 {
		mode = 0o755
	}
	n := top + "/" + rel
	byName[n] = entry{name: n, src: p, mode: mode, size: fi.Size()}
	return nil
}

func walkDir(byName map[string]entry, top, dest, src string) error {
	clean := filepath.Clean(src)
	root, err := os.OpenRoot(clean)
	if err != nil {
		return err
	}
	walkErr := fs.WalkDir(root.FS(), ".", func(rel string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		full := filepath.Join(clean, filepath.FromSlash(rel))
		if rel == "." {
			return addEntry(byName, top, dest, full, fi)
		}
		return addEntry(byName, top, path.Join(dest, rel), full, fi)
	})
	return errors.Join(walkErr, root.Close())
}

func copyFile(w io.Writer, src string) (err error) {
	f, err := openInRoot(src)
	if err != nil {
		return err
	}
	defer func() {
		err = errors.Join(err, f.Close())
	}()
	_, err = io.Copy(w, f)
	return err
}
