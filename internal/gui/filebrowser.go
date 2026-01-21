package gui

import (
	"os/exec"
	"runtime"
)

// openFileBrowser opens the system file browser to the specified path
func openFileBrowser(path string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "linux":
		cmd = exec.Command("xdg-open", path)
	case "darwin":
		cmd = exec.Command("open", path)
	case "windows":
		cmd = exec.Command("explorer", path)
	default:
		return
	}
	
	go cmd.Run()
}
