package main

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	pb "github.com/jim-technologies/invariantmcp/mcpconfig/v1"
)

// ConfigService implements the mcpconfig.v1.ConfigService RPCs.
type ConfigService struct{}

func (s *ConfigService) Convert(_ context.Context, req *pb.ConvertRequest) (*pb.ConvertResponse, error) {
	inPath := expandHome(req.In)
	outPath := expandHome(req.Out)

	from, err := adapterForPath(inPath)
	if err != nil {
		return nil, fmt.Errorf("source: %w", err)
	}
	to, err := adapterForPath(outPath)
	if err != nil {
		return nil, fmt.Errorf("target: %w", err)
	}

	data, err := os.ReadFile(inPath)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", inPath, err)
	}
	cfg, err := from.Import(data)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", from.ID(), err)
	}

	if err := os.MkdirAll(filepath.Dir(outPath), 0o700); err != nil {
		return nil, fmt.Errorf("create dir for %s: %w", outPath, err)
	}
	dir, err := os.OpenRoot(filepath.Dir(outPath))
	if err != nil {
		return nil, fmt.Errorf("open target directory for %s: %w", outPath, err)
	}
	defer dir.Close()
	name := filepath.Base(outPath)
	lock, err := lockDestination(dir)
	if err != nil {
		return nil, fmt.Errorf("lock target directory for %s: %w", outPath, err)
	}
	defer lock.Close()
	out, count, original, err := exportOrMergeTarget(dir, name, to, cfg)
	if err != nil {
		return nil, fmt.Errorf("target %s: %w", outPath, err)
	}
	if err := writePrivateOutput(dir, name, out, original); err != nil {
		return nil, fmt.Errorf("write %s: %w", outPath, err)
	}

	return &pb.ConvertResponse{
		ServerCount: int32(count),
		Path:        outPath,
		Message:     fmt.Sprintf("wrote %d merged servers from %s to %s (%s)", count, from.ID(), to.ID(), outPath),
	}, nil
}

func expandHome(path string) string {
	if strings.HasPrefix(path, "~/") {
		home, _ := os.UserHomeDir()
		return filepath.Join(home, path[2:])
	}
	return path
}

func exportOrMergeTarget(dir *os.Root, name string, adapter Adapter, source *UniversalConfig) ([]byte, int, os.FileInfo, error) {
	file, err := openDestination(dir, name)
	if os.IsNotExist(err) {
		out, err := adapter.Export(source)
		if err != nil {
			return nil, 0, nil, fmt.Errorf("export %s: %w", adapter.ID(), err)
		}
		return out, len(source.Servers), nil, nil
	}
	if err != nil {
		return nil, 0, nil, err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return nil, 0, nil, err
	}
	if !opened.Mode().IsRegular() {
		return nil, 0, nil, fmt.Errorf("destination must be a regular file")
	}
	data, err := io.ReadAll(file)
	if err != nil {
		return nil, 0, nil, err
	}
	out, count, err := adapter.Merge(data, source)
	if err != nil {
		return nil, 0, nil, fmt.Errorf("merge existing %s target: %w", adapter.ID(), err)
	}
	return out, count, opened, nil
}

func writePrivateOutput(dir *os.Root, name string, content []byte, original os.FileInfo) error {
	if original != nil {
		return replaceDestination(dir, name, content, original)
	}
	return withPrivateOutput(dir, content, func(temp string) error {
		// Publish a newly created destination only while its name is still free.
		return dir.Link(temp, name)
	})
}

func withPrivateOutput(dir *os.Root, content []byte, publish func(string) error) error {
	temp := ".invariantmcp-" + rand.Text()
	file, err := createPrivateOutput(dir, temp)
	if err != nil {
		return err
	}
	defer dir.Remove(temp)
	_, writeErr := file.Write(content)
	if err := file.Close(); err != nil && writeErr == nil {
		return err
	}
	if writeErr != nil {
		return writeErr
	}
	return publish(temp)
}

func checkDestinationUnchanged(original, current os.FileInfo) error {
	if !os.SameFile(original, current) || original.Size() != current.Size() ||
		original.Mode() != current.Mode() || !original.ModTime().Equal(current.ModTime()) {
		return fmt.Errorf("destination changed during merge")
	}
	return nil
}
