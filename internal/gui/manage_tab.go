package gui

import (
	"fmt"
	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"
	"gxpass/internal/storage"
)

// ManageTab represents the manage/backup tab
type ManageTab struct {
	window fyne.Window
}

// NewManageTab creates a new manage tab
func NewManageTab(window fyne.Window) fyne.CanvasObject {
	mt := &ManageTab{
		window: window,
	}
	return mt.buildUI()
}

func (mt *ManageTab) buildUI() fyne.CanvasObject {
	// Backup button
	backupBtn := widget.NewButton("Backup GXPass", func() {
		mt.backupGXPass()
	})
	
	// Restore button
	restoreBtn := widget.NewButton("Load GXPass Backup", func() {
		mt.restoreGXPass()
	})
	
	// Info label
	infoLabel := widget.NewLabel("Backup and restore your GXPass data.\nBackups are encrypted and compressed.")
	infoLabel.Wrapping = fyne.TextWrapWord
	
	content := container.NewVBox(
		infoLabel,
		container.NewPadded(widget.NewSeparator()),
		backupBtn,
		restoreBtn,
	)
	
	return container.NewPadded(content)
}

func (mt *ManageTab) backupGXPass() {
	// Prompt for backup password
	showBackupPasswordDialog(mt.window, func(password string) {
		// Create backup
		if err := storage.CreateBackup([]byte(password)); err != nil {
			dialog.ShowError(fmt.Errorf("failed to create backup: %w", err), mt.window)
			return
		}
		dialog.ShowInformation("Success", "Backup created successfully", mt.window)
	}, func() {
		// User cancelled
	})
}

func (mt *ManageTab) restoreGXPass() {
	// Select backup file
	dialog.ShowFileOpen(func(reader fyne.URIReadCloser, err error) {
		if err != nil {
			return
		}
		if reader == nil {
			return
		}
		defer reader.Close()
		
		backupPath := reader.URI().Path()
		
		// Prompt for backup password
		showBackupPasswordDialog(mt.window, func(password string) {
			// Restore backup
			if err := storage.RestoreBackup(backupPath, []byte(password)); err != nil {
				dialog.ShowError(fmt.Errorf("failed to restore backup: %w", err), mt.window)
				return
			}
			dialog.ShowInformation("Success", "Backup restored successfully. Please restart the application.", mt.window)
		}, func() {
			// User cancelled
		})
	}, mt.window)
}

// showBackupPasswordDialog shows a dialog to get backup password
func showBackupPasswordDialog(window fyne.Window, callback func(password string), onCancel func()) {
	passwordLabel := widget.NewLabel("Backup Password:")
	passwordEntry := widget.NewPasswordEntry()
	passwordEntry.SetPlaceHolder("Enter backup password...")
	
	errorLabel := widget.NewLabel("")
	errorLabel.Hide()
	
	form := container.NewVBox(
		passwordLabel,
		passwordEntry,
		errorLabel,
	)
	
	var dialogWindow fyne.Window
	
	okBtn := widget.NewButton("OK", func() {
		password := passwordEntry.Text
		if password == "" {
			errorLabel.SetText("Please enter a backup password")
			errorLabel.Show()
			return
		}
		dialogWindow.Close()
		callback(password)
	})
	
	cancelBtn := widget.NewButton("Cancel", func() {
		dialogWindow.Close()
		if onCancel != nil {
			onCancel()
		}
	})
	
	buttonContainer := container.NewHBox(okBtn, cancelBtn)
	content := container.NewVBox(form, buttonContainer)
	
	dialogWindow = fyne.CurrentApp().NewWindow("Backup Password")
	dialogWindow.Resize(fyne.NewSize(450, 200))
	dialogWindow.CenterOnScreen()
	dialogWindow.SetContent(container.NewPadded(content))
	dialogWindow.Show()
}
