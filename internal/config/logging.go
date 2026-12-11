package config

import (
	"errors"
	"fmt"
)

func buildLogging(raw *rawLogging, dir string) (LoggingOptions, error) {
	switch raw.Level {
	case "debug", "info", "warn", "error":
	default:
		return LoggingOptions{}, fmt.Errorf("logging.level: unknown level %q", raw.Level)
	}
	var filePath string
	switch raw.Destination {
	case "stderr":
		if raw.FilePath != "" {
			return LoggingOptions{}, errors.New("logging.file_path: rejected for the stderr destination")
		}
	case "file":
		if raw.FilePath == "" {
			return LoggingOptions{}, errors.New("logging.file_path: required for the file destination")
		}
		resolved, err := resolveOperatorPath(dir, raw.FilePath)
		if err != nil {
			return LoggingOptions{}, fmt.Errorf("logging.file_path: %w", err)
		}
		filePath = resolved
	default:
		return LoggingOptions{}, fmt.Errorf("logging.destination: unknown destination %q", raw.Destination)
	}
	if raw.MaxFileBytes <= 0 {
		return LoggingOptions{}, errors.New("logging.max_file_bytes: must be positive")
	}
	maxFiles, err := positiveUint32("logging.max_files", raw.MaxFiles)
	if err != nil {
		return LoggingOptions{}, err
	}
	return LoggingOptions{
		Level:        raw.Level,
		Destination:  raw.Destination,
		FilePath:     filePath,
		MaxFileBytes: raw.MaxFileBytes,
		MaxFiles:     maxFiles,
	}, nil
}
