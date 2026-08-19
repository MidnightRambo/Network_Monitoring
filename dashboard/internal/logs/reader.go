package logs

import (
	"bufio"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
)

type FileState struct {
	Path   string
	Inode  uint64
	Size   int64
	Offset int64
	Mtime  int64
}

type Reader struct {
	LogDir string
}

func NewReader(logDir string) *Reader {
	return &Reader{LogDir: logDir}
}

func (r *Reader) DiscoverFiles() ([]string, error) {
	entries, err := os.ReadDir(r.LogDir)
	if err != nil {
		return nil, fmt.Errorf("read log dir: %w", err)
	}

	var files []string
	for _, e := range entries {
		name := e.Name()
		if name == "access.log" || strings.HasPrefix(name, "access.log.") {
			files = append(files, filepath.Join(r.LogDir, name))
		}
	}

	sort.Slice(files, func(i, j int) bool {
		return filePriority(files[i]) < filePriority(files[j])
	})

	return files, nil
}

func filePriority(path string) int {
	base := filepath.Base(path)
	switch {
	case base == "access.log":
		return 0
	case strings.HasSuffix(base, ".gz"):
		return 2
	default:
		return 1
	}
}

func StatFile(path string) (*FileState, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, fmt.Errorf("stat unsupported for %s", path)
	}
	return &FileState{
		Path:  path,
		Inode: st.Ino,
		Size:  info.Size(),
		Mtime: info.ModTime().UnixNano(),
	}, nil
}

func (r *Reader) ReadFrom(path string, offset int64, handler func(*Entry) error) (int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return offset, err
	}
	defer f.Close()

	if offset > 0 {
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			return offset, err
		}
	}

	var reader io.Reader = f
	if strings.HasSuffix(path, ".gz") {
		gz, err := gzip.NewReader(f)
		if err != nil {
			return offset, fmt.Errorf("gzip open: %w", err)
		}
		defer gz.Close()
		reader = gz
		offset = 0
	}

	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	for scanner.Scan() {
		entry, err := ParseLine(scanner.Text())
		if err != nil || entry == nil {
			continue
		}
		if err := handler(entry); err != nil {
			return offset, err
		}
	}

	if strings.HasSuffix(path, ".gz") {
		info, _ := os.Stat(path)
		if info != nil {
			return info.Size(), scanner.Err()
		}
	}

	newOffset, err := f.Seek(0, io.SeekCurrent)
	if err != nil {
		return offset, scanner.Err()
	}
	return newOffset, scanner.Err()
}

func (r *Reader) TailActive(handler func(*Entry) error, state *FileState) (*FileState, int64, error) {
	path := filepath.Join(r.LogDir, "access.log")
	info, err := os.Stat(path)
	if err != nil {
		return state, 0, err
	}
	st, _ := info.Sys().(*syscall.Stat_t)
	inode := uint64(0)
	if st != nil {
		inode = st.Ino
	}

	offset := int64(0)
	if state != nil && state.Path == path && state.Inode == inode && state.Size <= info.Size() {
		offset = state.Offset
	}

	newOffset, err := r.ReadFrom(path, offset, handler)
	if err != nil {
		return state, 0, err
	}

	newState := &FileState{
		Path:   path,
		Inode:  inode,
		Size:   info.Size(),
		Offset: newOffset,
		Mtime:  info.ModTime().UnixNano(),
	}
	return newState, newOffset - offset, nil
}

func DirReadable(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Readdir(1)
	return err
}
