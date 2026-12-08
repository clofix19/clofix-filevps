package lifecycle

import (
	"archive/zip"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/clofix/filevps/worker/pkg/proto"
)

const (
	maxVolumeFileBytes    = 4 << 20
	maxVolumeArchiveFiles = 2000
	maxVolumeArchiveBytes = 64 << 20
)

func volumePathParts(name string, allowRoot bool) ([]string, error) {
	if name == "" && allowRoot {
		return nil, nil
	}
	if name == "" || filepath.IsAbs(name) || filepath.Clean(name) != name || strings.ContainsAny(name, "\\\x00\r\n") || len(name) > 1024 {
		return nil, errors.New("invalid volume-relative path")
	}
	parts := strings.Split(name, "/")
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return nil, errors.New("invalid volume-relative path")
		}
	}
	return parts, nil
}

func openVolumeDir(rootFD int, parts []string) (int, error) {
	fd, err := syscall.Dup(rootFD)
	if err != nil {
		return -1, err
	}
	for _, part := range parts {
		next, err := syscall.Openat(fd, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
		_ = syscall.Close(fd)
		if err != nil {
			return -1, fmt.Errorf("open volume folder %q: %w", part, err)
		}
		fd = next
	}
	return fd, nil
}

func openVolumeParent(rootFD int, parts []string) (int, string, error) {
	if len(parts) == 0 {
		return -1, "", errors.New("volume root cannot be used for this operation")
	}
	fd, err := openVolumeDir(rootFD, parts[:len(parts)-1])
	return fd, parts[len(parts)-1], err
}

// ManageVolumeFile confines every path component with openat and O_NOFOLLOW,
// so a guest-created symlink cannot redirect admin file operations outside the volume.
func (e *Engine) ManageVolumeFile(req proto.VolumeFileRequest) (proto.VolumeFileResult, error) {
	root, err := e.volumePath(req.VolumeID)
	if err != nil {
		return proto.VolumeFileResult{}, err
	}
	if err := e.ensureVolumeMounted(req.VolumeID); err != nil {
		return proto.VolumeFileResult{}, err
	}
	return manageRootFile(root, "volume", req.Action, req.Path, req.Dest, req.Content, req.Recursive)
}

// ManageInstanceFile browses/edits the VPS merged rootfs (guest filesystem) with the same
// openat + O_NOFOLLOW confinement as volume explorer.
func (e *Engine) ManageInstanceFile(req proto.InstanceFileRequest) (proto.VolumeFileResult, error) {
	if req.InstanceID == "" || strings.Contains(req.InstanceID, "/") || strings.Contains(req.InstanceID, "..") {
		return proto.VolumeFileResult{}, errors.New("invalid instance id")
	}
	root := e.merged(req.InstanceID)
	st, err := os.Stat(root)
	if err != nil || !st.IsDir() {
		return proto.VolumeFileResult{}, errors.New("instance rootfs is not mounted; start the VPS first")
	}
	return manageRootFile(root, "instance", req.Action, req.Path, req.Dest, req.Content, req.Recursive)
}

// ManageHostFile browses/edits the CKS worker host filesystem (same confinement as volume explorer).
func ManageHostFile(req proto.InstanceFileRequest) (proto.VolumeFileResult, error) {
	return manageRootFile("/", "cks-host", req.Action, req.Path, req.Dest, req.Content, req.Recursive)
}

func manageRootFile(root, label, action, path, dest string, content []byte, recursive bool) (proto.VolumeFileResult, error) {
	parts, err := volumePathParts(path, action == "list" || action == "archive")
	if err != nil {
		return proto.VolumeFileResult{}, err
	}
	rootFD, err := syscall.Open(root, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return proto.VolumeFileResult{}, fmt.Errorf("open %s root: %w", label, err)
	}
	defer syscall.Close(rootFD)

	switch action {
	case "list":
		fd, err := openVolumeDir(rootFD, parts)
		if err != nil {
			return proto.VolumeFileResult{}, err
		}
		// Use the pinned directory descriptor as the parent path. A relative name
		// here makes DirEntry.Info stat relative to the worker's cwd, hiding every
		// entry; the procfs fd path also keeps metadata lookups anchored to this
		// already-open directory.
		dir := os.NewFile(uintptr(fd), fmt.Sprintf("/proc/self/fd/%d", fd))
		defer dir.Close()
		entries, err := dir.ReadDir(-1)
		if err != nil {
			return proto.VolumeFileResult{}, err
		}
		if len(entries) > 2000 {
			return proto.VolumeFileResult{}, errors.New("folder contains over 2,000 items; reduce the folder size before browsing")
		}
		out := proto.VolumeFileResult{Entries: make([]proto.VolumeFileEntry, 0, len(entries))}
		for _, item := range entries {
			info, err := item.Info()
			if err != nil {
				continue
			}
			kind := "file"
			if item.Type()&os.ModeSymlink != 0 {
				kind = "symlink"
			} else if item.IsDir() {
				kind = "folder"
			}
			childParts := append(append([]string(nil), parts...), item.Name())
			out.Entries = append(out.Entries, proto.VolumeFileEntry{Name: item.Name(), Path: strings.Join(childParts, "/"), Kind: kind, Size: info.Size(), Modified: info.ModTime()})
		}
		return out, nil
	case "read":
		parentFD, name, err := openVolumeParent(rootFD, parts)
		if err != nil {
			return proto.VolumeFileResult{}, err
		}
		defer syscall.Close(parentFD)
		fd, err := syscall.Openat(parentFD, name, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
		if err != nil {
			return proto.VolumeFileResult{}, fmt.Errorf("open %s file: %w", label, err)
		}
		f := os.NewFile(uintptr(fd), name)
		defer f.Close()
		st, err := f.Stat()
		if err != nil {
			return proto.VolumeFileResult{}, err
		}
		if !st.Mode().IsRegular() {
			return proto.VolumeFileResult{}, errors.New("only regular files can be downloaded")
		}
		if st.Size() > maxVolumeFileBytes {
			return proto.VolumeFileResult{}, errors.New("file exceeds the 4 MB explorer limit")
		}
		body, err := io.ReadAll(io.LimitReader(f, maxVolumeFileBytes+1))
		if err != nil {
			return proto.VolumeFileResult{}, err
		}
		if len(body) > maxVolumeFileBytes {
			return proto.VolumeFileResult{}, errors.New("file exceeds the 4 MB explorer limit")
		}
		return proto.VolumeFileResult{Content: body}, nil
	case "write":
		if len(content) > maxVolumeFileBytes {
			return proto.VolumeFileResult{}, errors.New("upload exceeds the 4 MB explorer limit")
		}
		parentFD, name, err := openVolumeParent(rootFD, parts)
		if err != nil {
			return proto.VolumeFileResult{}, err
		}
		defer syscall.Close(parentFD)
		fd, err := syscall.Openat(parentFD, name, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_TRUNC|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0o644)
		if err != nil {
			return proto.VolumeFileResult{}, fmt.Errorf("write %s file: %w", label, err)
		}
		f := os.NewFile(uintptr(fd), name)
		defer f.Close()
		if _, err := f.Write(content); err != nil {
			return proto.VolumeFileResult{}, err
		}
		return proto.VolumeFileResult{}, f.Sync()
	case "mkdir":
		parentFD, name, err := openVolumeParent(rootFD, parts)
		if err != nil {
			return proto.VolumeFileResult{}, err
		}
		defer syscall.Close(parentFD)
		if err := syscall.Mkdirat(parentFD, name, 0o755); err != nil {
			if !errors.Is(err, syscall.EEXIST) {
				return proto.VolumeFileResult{}, fmt.Errorf("create %s folder: %w", label, err)
			}
			fd, openErr := syscall.Openat(parentFD, name, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
			if openErr != nil {
				return proto.VolumeFileResult{}, fmt.Errorf("path already exists and is not a safe directory: %w", openErr)
			}
			_ = syscall.Close(fd)
		}
		return proto.VolumeFileResult{}, nil
	case "delete":
		parentFD, name, err := openVolumeParent(rootFD, parts)
		if err != nil {
			return proto.VolumeFileResult{}, err
		}
		defer syscall.Close(parentFD)
		if err := removeVolumeEntry(parentFD, name, recursive); err != nil {
			return proto.VolumeFileResult{}, err
		}
		return proto.VolumeFileResult{}, nil
	case "archive":
		return archiveVolumeFolder(rootFD, parts)
	case "move":
		destParts, destErr := volumePathParts(dest, false)
		if destErr != nil {
			return proto.VolumeFileResult{}, destErr
		}
		srcPath := strings.Join(parts, "/")
		destPath := strings.Join(destParts, "/")
		if srcPath == destPath {
			return proto.VolumeFileResult{}, errors.New("destination must be different from the source")
		}
		if strings.HasPrefix(destPath+"/", srcPath+"/") {
			return proto.VolumeFileResult{}, errors.New("cannot move a folder into itself")
		}
		srcParent, srcName, err := openVolumeParent(rootFD, parts)
		if err != nil {
			return proto.VolumeFileResult{}, err
		}
		defer syscall.Close(srcParent)
		destParent, destName, err := openVolumeParent(rootFD, destParts)
		if err != nil {
			return proto.VolumeFileResult{}, err
		}
		defer syscall.Close(destParent)
		existing, existErr := syscall.Openat(destParent, destName, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
		if existErr == nil {
			_ = syscall.Close(existing)
			return proto.VolumeFileResult{}, errors.New("destination already exists")
		}
		if !errors.Is(existErr, syscall.ENOENT) {
			return proto.VolumeFileResult{}, fmt.Errorf("check destination: %w", existErr)
		}
		if err := syscall.Renameat(srcParent, srcName, destParent, destName); err != nil {
			return proto.VolumeFileResult{}, fmt.Errorf("move %s path: %w", label, err)
		}
		return proto.VolumeFileResult{}, nil
	default:
		return proto.VolumeFileResult{}, fmt.Errorf("unsupported %s file action", label)
	}
}

func archiveVolumeFolder(rootFD int, parts []string) (proto.VolumeFileResult, error) {
	fd, err := openVolumeDir(rootFD, parts)
	if err != nil {
		return proto.VolumeFileResult{}, err
	}
	defer syscall.Close(fd)
	base := "volume"
	if len(parts) > 0 {
		base = parts[len(parts)-1]
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	if _, err := zw.Create(base + "/"); err != nil {
		_ = zw.Close()
		return proto.VolumeFileResult{}, err
	}
	var files, total int64
	if err := addVolumeZip(fd, base, zw, &files, &total); err != nil {
		_ = zw.Close()
		return proto.VolumeFileResult{}, err
	}
	if err := zw.Close(); err != nil {
		return proto.VolumeFileResult{}, err
	}
	return proto.VolumeFileResult{Content: buf.Bytes()}, nil
}

func addVolumeZip(dirFD int, zipName string, zw *zip.Writer, files, total *int64) error {
	dup, err := syscall.Dup(dirFD)
	if err != nil {
		return err
	}
	dir := os.NewFile(uintptr(dup), fmt.Sprintf("/proc/self/fd/%d", dup))
	defer dir.Close()
	entries, err := dir.ReadDir(-1)
	if err != nil {
		return err
	}
	if len(entries) > maxVolumeArchiveFiles {
		return errors.New("folder contains over 2,000 items; download files individually")
	}
	for _, item := range entries {
		info, err := item.Info()
		if err != nil {
			continue
		}
		name := item.Name()
		childZip := name
		if zipName != "" {
			childZip = zipName + "/" + name
		}
		if item.Type()&os.ModeSymlink != 0 {
			continue
		}
		if item.IsDir() {
			if _, err := zw.Create(childZip + "/"); err != nil {
				return err
			}
			childFD, err := syscall.Openat(dirFD, name, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
			if err != nil {
				return fmt.Errorf("open volume folder %q: %w", name, err)
			}
			walkErr := addVolumeZip(childFD, childZip, zw, files, total)
			_ = syscall.Close(childFD)
			if walkErr != nil {
				return walkErr
			}
			continue
		}
		if !info.Mode().IsRegular() {
			continue
		}
		*files++
		*total += info.Size()
		if *files > maxVolumeArchiveFiles || *total > maxVolumeArchiveBytes {
			return errors.New("folder is too large to zip; download files individually")
		}
		ffd, err := syscall.Openat(dirFD, name, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
		if err != nil {
			return fmt.Errorf("open volume file %q: %w", name, err)
		}
		f := os.NewFile(uintptr(ffd), name)
		h := &zip.FileHeader{Name: childZip, Method: zip.Deflate, Modified: info.ModTime()}
		fw, headerErr := zw.CreateHeader(h)
		if headerErr != nil {
			f.Close()
			return headerErr
		}
		_, copyErr := io.Copy(fw, f)
		f.Close()
		if copyErr != nil {
			return copyErr
		}
	}
	return nil
}

func removeVolumeEntry(parentFD int, name string, recursive bool) error {
	fd, err := syscall.Openat(parentFD, name, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err == nil {
		dir := os.NewFile(uintptr(fd), name)
		children, readErr := dir.ReadDir(-1)
		if readErr != nil {
			dir.Close()
			return readErr
		}
		if len(children) > 0 && !recursive {
			dir.Close()
			return errors.New("folder is not empty; enable recursive delete to remove its contents")
		}
		for _, child := range children {
			if err := removeVolumeEntry(fd, child.Name(), true); err != nil {
				dir.Close()
				return err
			}
		}
		dir.Close()
		if err := os.Remove(fmt.Sprintf("/proc/self/fd/%d/%s", parentFD, name)); err != nil {
			return fmt.Errorf("remove volume folder: %w", err)
		}
		return nil
	}
	if !errors.Is(err, syscall.ENOTDIR) && !errors.Is(err, syscall.ELOOP) {
		return err
	}
	if err := syscall.Unlinkat(parentFD, name); err != nil {
		return fmt.Errorf("remove volume file: %w", err)
	}
	return nil
}
