package main

import (
	"context"
	"errors"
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
	return convert(req, conversionFileOps{
		openSource:       openSourceFile,
		prepareDirectory: prepareDestinationDirectory,
		openDirectory:    openDestinationDirectory,
	})
}

type conversionFileOps struct {
	openSource       func(string) (io.ReadCloser, error)
	prepareDirectory func(string) error
	openDirectory    func(string) (*destinationDirectory, error)
}

func openSourceFile(path string) (io.ReadCloser, error) {
	return os.Open(path)
}

func convert(req *pb.ConvertRequest, files conversionFileOps) (response *pb.ConvertResponse, err error) {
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

	source, err := files.openSource(inPath)
	if err != nil {
		return nil, fmt.Errorf("open source %s: %w", inPath, err)
	}
	data, err := io.ReadAll(source)
	joinCloseError(&err, "close source", source.Close())
	if err != nil {
		return nil, fmt.Errorf("read source %s: %w", inPath, err)
	}
	cfg, err := from.Import(data)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", from.ID(), err)
	}

	directory := filepath.Dir(outPath)
	if err := files.prepareDirectory(directory); err != nil {
		return nil, fmt.Errorf("create dir for %s: %w", outPath, err)
	}
	dir, err := files.openDirectory(directory)
	if err != nil {
		return nil, fmt.Errorf("open target directory for %s: %w", outPath, err)
	}
	defer func() {
		joinCloseError(&err, "close target directory", dir.Close())
		if err != nil && response != nil {
			err = fmt.Errorf("output %s was published: %w", outPath, err)
			response = nil
		}
	}()
	name := filepath.Base(outPath)
	lock, err := lockDestination(dir)
	if err != nil {
		return nil, fmt.Errorf("lock target directory for %s: %w", outPath, err)
	}
	defer func() { joinCloseError(&err, "close target directory lock", lock.Close()) }()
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

func exportOrMergeTarget(dir *destinationDirectory, name string, adapter Adapter, source *UniversalConfig) (_ []byte, _ int, _ os.FileInfo, err error) {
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
	defer func() { joinCloseError(&err, "close destination after reading", file.Close()) }()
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

func writePrivateOutput(dir *destinationDirectory, name string, content []byte, original os.FileInfo) error {
	if original != nil {
		return replaceDestination(dir, name, content, original)
	}
	return createDestination(dir, name, content)
}

func joinCloseError(err *error, operation string, closeErr error) {
	if closeErr != nil {
		*err = errors.Join(*err, fmt.Errorf("%s: %w", operation, closeErr))
	}
}

func checkDestinationUnchanged(original, current os.FileInfo) error {
	if !os.SameFile(original, current) || original.Size() != current.Size() ||
		original.Mode() != current.Mode() || !original.ModTime().Equal(current.ModTime()) {
		return fmt.Errorf("destination changed during merge")
	}
	return nil
}
