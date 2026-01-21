package gui

import (
	"fmt"
	"os"
	"path/filepath"
	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	fynestorage "fyne.io/fyne/v2/storage"
	"fyne.io/fyne/v2/widget"
	"gxpass/internal/crypto"
	"gxpass/internal/storage"
)

// FilesTab represents the files management tab
type FilesTab struct {
	window              fyne.Window
	loadedKeyLabel      *widget.Label
	encryptedFileList   *widget.List
	decryptedFileList   *widget.List
	encryptedFiles      []string
	decryptedFiles      []string
	encryptedSelected   int
	decryptedSelected   int
	decryptBtn          *widget.Button
	showBtn             *widget.Button
	secureDeleteBtn     *widget.Button
	addFileBtn          *widget.Button
	addDirBtn           *widget.Button
	loadedKeyPath       string
	loadedKeyPassword   string
	loadedKeyFullPath   string
}

// NewFilesTab creates a new files tab (deprecated - use FilesTab directly)
func NewFilesTab(window fyne.Window) fyne.CanvasObject {
	ft := &FilesTab{
		window: window,
	}
	return ft.buildUI()
}

func (ft *FilesTab) buildUI() fyne.CanvasObject {
	// Loaded key label
	ft.loadedKeyLabel = widget.NewLabel("No key loaded")
	
	// Encrypted files list
	ft.encryptedFileList = widget.NewList(
		func() int {
			return len(ft.encryptedFiles)
		},
		func() fyne.CanvasObject {
			return widget.NewLabel("template")
		},
		func(id widget.ListItemID, obj fyne.CanvasObject) {
			obj.(*widget.Label).SetText(ft.encryptedFiles[id])
		},
	)
	ft.encryptedFileList.OnSelected = func(id widget.ListItemID) {
		ft.encryptedSelected = int(id)
		ft.decryptedSelected = -1
		ft.updateButtons()
	}
	ft.encryptedSelected = -1
	
	// Decrypted files list
	ft.decryptedFileList = widget.NewList(
		func() int {
			return len(ft.decryptedFiles)
		},
		func() fyne.CanvasObject {
			return widget.NewLabel("template")
		},
		func(id widget.ListItemID, obj fyne.CanvasObject) {
			obj.(*widget.Label).SetText(ft.decryptedFiles[id])
		},
	)
	ft.decryptedFileList.OnSelected = func(id widget.ListItemID) {
		ft.decryptedSelected = int(id)
		ft.encryptedSelected = -1
		ft.updateButtons()
	}
	ft.decryptedSelected = -1
	
	// Buttons
	ft.decryptBtn = widget.NewButton("Decrypt", func() {
		ft.decryptFile()
	})
	ft.decryptBtn.Hide()
	
	ft.showBtn = widget.NewButton("Show", func() {
		ft.showDecrypted()
	})
	ft.showBtn.Hide()
	
	ft.secureDeleteBtn = widget.NewButton("Secure Delete", func() {
		ft.secureDelete()
	})
	ft.secureDeleteBtn.Hide()
	
	ft.addFileBtn = widget.NewButton("+ File", func() {
		ft.addFile()
	})
	
	ft.addDirBtn = widget.NewButton("+ Dir", func() {
		ft.addDirectory()
	})
	
	// Refresh button
	refreshBtn := widget.NewButton("Refresh", func() {
		ft.refreshFileList()
	})
	
	// Key refresh button
	keyRefreshBtn := widget.NewButton("🔄", func() {
		ft.promptForKeyOnLaunch()
	})
	
	// Layout - two lists side by side
	encryptedLabel := widget.NewLabel("Encrypted Files")
	decryptedLabel := widget.NewLabel("Decrypted Files")
	
	encryptedContainer := container.NewBorder(
		encryptedLabel,
		ft.decryptBtn,
		nil,
		nil,
		ft.encryptedFileList,
	)
	
	decryptedContainer := container.NewBorder(
		decryptedLabel,
		container.NewHBox(ft.showBtn, ft.secureDeleteBtn),
		nil,
		nil,
		ft.decryptedFileList,
	)
	
	listsContainer := container.NewHSplit(encryptedContainer, decryptedContainer)
	listsContainer.SetOffset(0.5)
	
	topContainer := container.NewVBox(
		container.NewBorder(nil, nil, widget.NewLabel("Loaded Key:"), keyRefreshBtn, ft.loadedKeyLabel),
		refreshBtn,
	)
	
	bottomContainer := container.NewHBox(ft.addFileBtn, ft.addDirBtn)
	
	content := container.NewBorder(
		topContainer,
		bottomContainer,
		nil,
		nil,
		listsContainer,
	)
	
	// Initial refresh
	ft.refreshFileList()
	
	// Don't prompt on launch - only prompt when tab is selected or when action is needed
	// This will be handled by checkAndPromptForKey()
	
	return content
}

// checkAndPromptForKey checks if key is loaded and prompts if not
func (ft *FilesTab) checkAndPromptForKey() {
	if ft.loadedKeyPath == "" || ft.loadedKeyPassword == "" {
		ft.promptForKeyOnLaunch()
	}
}

// promptForKeyOnLaunch prompts user to load a key file on application launch
func (ft *FilesTab) promptForKeyOnLaunch() {
	// Ensure directories exist
	if err := storage.EnsureDirectories(); err != nil {
		dialog.ShowError(err, ft.window)
		return
	}
	
	// Get keys directory
	keysDir, err := storage.GetKeysDir()
	if err != nil {
		dialog.ShowError(err, ft.window)
		return
	}
	
	// Convert keys directory to ListableURI
	keysURI := fynestorage.NewFileURI(keysDir)
	listableURI, err := fynestorage.ListerForURI(keysURI)
	if err != nil {
		listableURI = nil
	}
	
	// Create file dialog with keys directory as starting location
	fileDialog := dialog.NewFileOpen(func(reader fyne.URIReadCloser, err error) {
		if err != nil {
			return
		}
		if reader == nil {
			return
		}
		defer reader.Close()
		
		keyFilePath := reader.URI().Path()
		
		// Get relative path for storage
		keysDir, _ := storage.GetKeysDir()
		relPath, err := filepath.Rel(keysDir, keyFilePath)
		if err != nil {
			relPath = filepath.Base(keyFilePath)
		}
		
		// Now prompt for password with retry
		showKeyPasswordDialog(ft.window, keyFilePath, func(password string) {
			ft.loadedKeyPath = relPath
			ft.loadedKeyPassword = password
			ft.loadedKeyFullPath = keyFilePath
			ft.loadedKeyLabel.SetText(filepath.Base(keyFilePath))
		}, func() {
			// On failure, allow user to select different key
			ft.promptForKeyOnLaunch()
		})
	}, ft.window)
	
	// Set the starting location to keys directory if we have a listable URI
	if listableURI != nil {
		fileDialog.SetLocation(listableURI)
	}
	fileDialog.Show()
}

func (ft *FilesTab) updateButtons() {
	// Show decrypt button only if encrypted file is selected
	if ft.encryptedSelected >= 0 && ft.encryptedSelected < len(ft.encryptedFiles) {
		ft.decryptBtn.Show()
	} else {
		ft.decryptBtn.Hide()
	}
	
	// Show show/delete buttons only if decrypted file is selected
	if ft.decryptedSelected >= 0 && ft.decryptedSelected < len(ft.decryptedFiles) {
		ft.showBtn.Show()
		ft.secureDeleteBtn.Show()
	} else {
		ft.showBtn.Hide()
		ft.secureDeleteBtn.Hide()
	}
}

func (ft *FilesTab) refreshFileList() {
	// Refresh decrypted files (these don't need decryption, just listing)
	decryptedFiles, err := storage.ListDecryptedFiles()
	if err != nil {
		dialog.ShowError(err, ft.window)
		return
	}
	ft.decryptedFiles = decryptedFiles
	
	// Refresh encrypted files - only show files that can be decrypted with current key
	if ft.loadedKeyPassword == "" {
		// No key loaded, don't show encrypted files
		ft.encryptedFiles = []string{}
		ft.encryptedFileList.Refresh()
		ft.decryptedFileList.Refresh()
		ft.updateButtons()
		return
	}
	
	encryptedFiles, err := storage.ListFileFiles()
	if err != nil {
		dialog.ShowError(err, ft.window)
		return
	}
	
	// Filter out files that can't be decrypted with the current key
	validFiles := []string{}
	for _, filename := range encryptedFiles {
		// Read the encrypted file and try to decrypt (just to verify, don't extract)
		filesDir, err := storage.GetFilesDir()
		if err != nil {
			continue
		}
		
		encryptedPath := filepath.Join(filesDir, filename)
		encrypted, err := os.ReadFile(encryptedPath)
		if err != nil {
			continue
		}
		
		// Try to decrypt (just verify it works, don't extract)
		_, err = crypto.Decrypt(encrypted, []byte(ft.loadedKeyPassword))
		if err != nil {
			// Skip files that can't be decrypted
			continue
		}
		validFiles = append(validFiles, filename)
	}
	
	ft.encryptedFiles = validFiles
	ft.encryptedFileList.Refresh()
	ft.decryptedFileList.Refresh()
	
	ft.updateButtons()
}

func (ft *FilesTab) decryptFile() {
	if ft.encryptedSelected < 0 || ft.encryptedSelected >= len(ft.encryptedFiles) {
		dialog.ShowInformation("Error", "Please select an encrypted file from the list", ft.window)
		return
	}
	
	// Check if key is loaded, prompt if not
	ft.checkAndPromptForKey()
	if ft.loadedKeyPath == "" || ft.loadedKeyPassword == "" {
		return // User cancelled key loading
	}
	
	filename := ft.encryptedFiles[ft.encryptedSelected]
	
	// Check if key is already loaded
	if ft.loadedKeyPath != "" && ft.loadedKeyPassword != "" {
		// Use loaded key
		_, err := storage.DecryptFile(filename, []byte(ft.loadedKeyPassword))
		if err != nil {
			dialog.ShowError(fmt.Errorf("failed to decrypt file: %w", err), ft.window)
			return
		}
		dialog.ShowInformation("Success", "File decrypted successfully", ft.window)
		ft.refreshFileList()
		return
	}
	
	// Prompt for key file and password
	showKeyFilePasswordDialog(ft.window, func(keyFile, keyPassword string) {
		// Update loaded key
		keysDir, _ := storage.GetKeysDir()
		relPath, err := filepath.Rel(keysDir, keyFile)
		if err != nil {
			relPath = filepath.Base(keyFile)
		}
		ft.loadedKeyPath = relPath
		ft.loadedKeyPassword = keyPassword
		ft.loadedKeyLabel.SetText(filepath.Base(keyFile))
		
		// Decrypt file
		_, err = storage.DecryptFile(filename, []byte(keyPassword))
		if err != nil {
			dialog.ShowError(fmt.Errorf("failed to decrypt file: %w", err), ft.window)
			return
		}
		dialog.ShowInformation("Success", "File decrypted successfully", ft.window)
		ft.refreshFileList()
	})
}

func (ft *FilesTab) showDecrypted() {
	if ft.decryptedSelected < 0 || ft.decryptedSelected >= len(ft.decryptedFiles) {
		dialog.ShowInformation("Error", "Please select a decrypted file from the list", ft.window)
		return
	}
	
	decryptedDir, _ := storage.GetDecryptedDir()
	selectedPath := filepath.Join(decryptedDir, ft.decryptedFiles[ft.decryptedSelected])
	openFileBrowser(selectedPath)
}

func (ft *FilesTab) secureDelete() {
	if ft.decryptedSelected < 0 || ft.decryptedSelected >= len(ft.decryptedFiles) {
		dialog.ShowInformation("Error", "Please select a decrypted file from the list", ft.window)
		return
	}
	
	decryptedDir, _ := storage.GetDecryptedDir()
	selectedPath := filepath.Join(decryptedDir, ft.decryptedFiles[ft.decryptedSelected])
	
	// Confirm deletion
	dialog.ShowConfirm("Secure Delete", "Are you sure you want to securely delete this file/directory? This cannot be undone.", func(confirmed bool) {
		if !confirmed {
			return
		}
		
		if err := storage.SecureDelete(selectedPath); err != nil {
			dialog.ShowError(fmt.Errorf("failed to securely delete: %w", err), ft.window)
			return
		}
		
		dialog.ShowInformation("Success", "File/directory securely deleted", ft.window)
		ft.refreshFileList()
	}, ft.window)
}

func (ft *FilesTab) addFile() {
	// Store selected files
	var selectedFiles []string
	
	// Function to handle file selection (can be called multiple times)
	var selectFile func()
	selectFile = func() {
		dialog.ShowFileOpen(func(reader fyne.URIReadCloser, err error) {
			if err != nil || reader == nil {
				return
			}
			defer reader.Close()
			
			selectedFiles = append(selectedFiles, reader.URI().Path())
			
			// Ask if user wants to add more files
			dialog.ShowConfirm("Add More Files?", "Do you want to add another file?", func(addMore bool) {
				if addMore {
					selectFile()
				} else if len(selectedFiles) > 0 {
					// Show name dialog
					showFileStoreNameDialog(ft.window, selectedFiles, false, func(name string) {
						// Check if key is loaded
						if ft.loadedKeyPath != "" && ft.loadedKeyPassword != "" {
							// Encrypt and store files
							if err := storage.EncryptFiles(name, selectedFiles, false, []byte(ft.loadedKeyPassword)); err != nil {
								dialog.ShowError(fmt.Errorf("failed to encrypt files: %w", err), ft.window)
								return
							}
							dialog.ShowInformation("Success", "Files encrypted and stored successfully", ft.window)
							ft.refreshFileList()
							selectedFiles = nil
							return
						}
						
		// Prompt for key
		showKeyFilePasswordDialog(ft.window, func(keyFile, keyPassword string) {
			keysDir, _ := storage.GetKeysDir()
			relPath, err := filepath.Rel(keysDir, keyFile)
			if err != nil {
				relPath = filepath.Base(keyFile)
			}
			ft.loadedKeyPath = relPath
			ft.loadedKeyPassword = keyPassword
			ft.loadedKeyFullPath = keyFile
			ft.loadedKeyLabel.SetText(filepath.Base(keyFile))
							
							if err := storage.EncryptFiles(name, selectedFiles, false, []byte(keyPassword)); err != nil {
								dialog.ShowError(fmt.Errorf("failed to encrypt files: %w", err), ft.window)
								return
							}
							dialog.ShowInformation("Success", "Files encrypted and stored successfully", ft.window)
							ft.refreshFileList()
							selectedFiles = nil
						})
					})
				}
			}, ft.window)
		}, ft.window)
	}
	
	selectFile()
}

func (ft *FilesTab) addDirectory() {
	// Check if key is loaded, prompt if not
	ft.checkAndPromptForKey()
	if ft.loadedKeyPath == "" || ft.loadedKeyPassword == "" {
		return // User cancelled key loading
	}
	
	// Select directory
	dialog.ShowFolderOpen(func(uri fyne.ListableURI, err error) {
		if err != nil || uri == nil {
			return
		}
		
		dirPath := uri.Path()
		
		// Show name dialog
		showFileStoreNameDialog(ft.window, []string{dirPath}, true, func(name string) {
			// Check if key is loaded
			if ft.loadedKeyPath != "" && ft.loadedKeyPassword != "" {
				// Encrypt and store directory
				if err := storage.EncryptFiles(name, []string{dirPath}, true, []byte(ft.loadedKeyPassword)); err != nil {
					dialog.ShowError(fmt.Errorf("failed to encrypt directory: %w", err), ft.window)
					return
				}
				dialog.ShowInformation("Success", "Directory encrypted and stored successfully", ft.window)
				ft.refreshFileList()
				return
			}
			
			// Prompt for key
			showKeyFilePasswordDialog(ft.window, func(keyFile, keyPassword string) {
				keysDir, _ := storage.GetKeysDir()
				relPath, err := filepath.Rel(keysDir, keyFile)
				if err != nil {
					relPath = filepath.Base(keyFile)
				}
				ft.loadedKeyPath = relPath
				ft.loadedKeyPassword = keyPassword
				ft.loadedKeyFullPath = keyFile
				ft.loadedKeyLabel.SetText(filepath.Base(keyFile))
				
				if err := storage.EncryptFiles(name, []string{dirPath}, true, []byte(keyPassword)); err != nil {
					dialog.ShowError(fmt.Errorf("failed to encrypt directory: %w", err), ft.window)
					return
				}
				dialog.ShowInformation("Success", "Directory encrypted and stored successfully", ft.window)
				ft.refreshFileList()
			})
		})
	}, ft.window)
}

// showFileStoreNameDialog shows a dialog to get a name for storing files
func showFileStoreNameDialog(window fyne.Window, paths []string, isDir bool, callback func(name string)) {
	// Get file/directory info
	var infoText string
	var totalSize int64
	var fileList []string
	
	if isDir && len(paths) > 0 {
		dirPath := paths[0]
		infoText = fmt.Sprintf("Directory: %s\n", filepath.Base(dirPath))
		
		// Walk directory to get size and file list
		filepath.Walk(dirPath, func(path string, info os.FileInfo, err error) error {
			if err != nil {
				return nil
			}
			if !info.IsDir() {
				totalSize += info.Size()
				relPath, _ := filepath.Rel(dirPath, path)
				fileList = append(fileList, relPath)
			}
			return nil
		})
		
		infoText += fmt.Sprintf("Size: %s\n", formatSize(totalSize))
		infoText += fmt.Sprintf("Files: %d\n", len(fileList))
		if len(fileList) > 0 {
			infoText += "\nFiles/Directories:\n"
			maxShow := 10
			for i, f := range fileList {
				if i >= maxShow {
					infoText += fmt.Sprintf("... and %d more\n", len(fileList)-maxShow)
					break
				}
				infoText += fmt.Sprintf("  - %s\n", f)
			}
		}
	} else {
		// Multiple files
		infoText = fmt.Sprintf("Files to encrypt: %d\n\n", len(paths))
		for i, path := range paths {
			info, err := os.Stat(path)
			if err == nil {
				size := info.Size()
				totalSize += size
				infoText += fmt.Sprintf("%s: %s\n", filepath.Base(path), formatSize(size))
			}
			if i >= 9 && len(paths) > 10 {
				infoText += fmt.Sprintf("... and %d more files\n", len(paths)-10)
				break
			}
		}
		infoText += fmt.Sprintf("\nTotal Size: %s\n", formatSize(totalSize))
	}
	
	nameLabel := widget.NewLabel("Name:")
	nameEntry := widget.NewEntry()
	nameEntry.SetPlaceHolder("Enter name...")
	
	infoLabel := widget.NewLabel(infoText)
	infoLabel.Wrapping = fyne.TextWrapWord
	
	// Use scroll container for long file lists with proper minimum width
	infoScroll := container.NewScroll(infoLabel)
	infoScroll.SetMinSize(fyne.NewSize(600, 200)) // Set minimum width for proper text display
	
	form := container.NewVBox(
		infoScroll,
		container.NewPadded(widget.NewSeparator()),
		nameLabel,
		nameEntry,
	)
	
	// Create custom window for better size control
	var dialogWindow fyne.Window
	dialogWindow = fyne.CurrentApp().NewWindow("Store " + func() string {
		if isDir {
			return "Directory"
		}
		return "Files"
	}())
	
	okBtn := widget.NewButton("OK", func() {
		name := nameEntry.Text
		if name == "" {
			dialog.ShowInformation("Error", "Please enter a name", window)
			return
		}
		callback(name)
		dialogWindow.Close()
	})
	
	cancelBtn := widget.NewButton("Cancel", func() {
		dialogWindow.Close()
	})
	
	buttonContainer := container.NewHBox(okBtn, cancelBtn)
	content := container.NewVBox(
		container.NewPadded(form),
		buttonContainer,
	)
	
	// Set dynamic size based on content - wider for better text display
	dialogWindow.Resize(fyne.NewSize(650, 400))
	dialogWindow.CenterOnScreen()
	dialogWindow.SetContent(content)
	dialogWindow.Show()
}

func formatSize(size int64) string {
	const unit = 1024
	if size < unit {
		return fmt.Sprintf("%d B", size)
	}
	div, exp := int64(unit), 0
	for n := size / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(size)/float64(div), "KMGTPE"[exp])
}


