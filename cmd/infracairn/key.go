package main

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func ensureLocalKey(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err == nil {
		return strings.TrimSpace(string(raw)), nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("read local capability key: %w", err)
	}
	material := make([]byte, 32)
	if _, err := rand.Read(material); err != nil {
		return "", err
	}
	value := base64.RawURLEncoding.EncodeToString(material)
	tmp, err := os.CreateTemp(filepath.Dir(path), "local-key-")
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name())
	if _, err := fmt.Fprintln(tmp, value); err != nil {
		return "", errors.Join(err, tmp.Close())
	}
	if err := errors.Join(tmp.Sync(), tmp.Close()); err != nil {
		return "", err
	}
	if err := os.Link(tmp.Name(), path); err != nil {
		if errors.Is(err, os.ErrExist) {
			b, err := os.ReadFile(path)
			return strings.TrimSpace(string(b)), err
		}
		return "", err
	}
	return value, nil
}
