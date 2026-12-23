package convert

import (
	"fmt"
	"os/exec"
	"path/filepath"
)

const workDir = "/srv/media"

// Thumbnail renders a small preview of an uploaded image.
func Thumbnail(name, size string) (string, error) {
	src := filepath.Join(workDir, "uploads", name)
	dst := filepath.Join(workDir, "thumbs", name+".png")
	cmd := exec.Command("sh", "-c", fmt.Sprintf("convert %s -resize %s %s", src, size, dst))
	if err := cmd.Run(); err != nil {
		return "", err
	}
	return dst, nil
}
