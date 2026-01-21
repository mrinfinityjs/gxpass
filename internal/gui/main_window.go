package gui

import (
	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"
)

// MainWindow represents the main application window
type MainWindow struct {
	app           fyne.App
	window        fyne.Window
	filesTab      *FilesTab
	twoFATab      *TwoFATab
	wireguardTab  *WireguardTab
}

// NewMainWindow creates a new main window
func NewMainWindow(app fyne.App) *MainWindow {
	mw := &MainWindow{
		app: app,
	}
	mw.window = app.NewWindow("GXPass - Encrypted Password Manager")
	mw.window.Resize(fyne.NewSize(800, 600))
	mw.window.CenterOnScreen()
	
	mw.setupUI()
	
	return mw
}

func (mw *MainWindow) setupUI() {
	// Create debug log widget
	debugLog := GetDebugLog()
	debugEntry := widget.NewMultiLineEntry()
	debugEntry.Disable() // Make read-only
	debugLog.SetTextWidget(debugEntry)
	debugLog.Add("GXPass started - Debug log initialized")
	
	// Create tabs
	passTab := NewMainTab(mw.window)
	
	// Create FilesTab instance and build UI
	mw.filesTab = &FilesTab{window: mw.window}
	filesTabObj := mw.filesTab.buildUI()
	
	// Create 2FA tab instance and build UI
	mw.twoFATab = &TwoFATab{window: mw.window}
	twoFATabObj := mw.twoFATab.buildUI()
	
	// Create WireGuard tab instance and build UI
	mw.wireguardTab = &WireguardTab{window: mw.window}
	wireguardTabObj := mw.wireguardTab.buildUI()
	
	// Create ManageTab
	manageTab := NewManageTab(mw.window)
	
	tabs := container.NewAppTabs(
		container.NewTabItem("Pass", passTab),
		container.NewTabItem("Files", filesTabObj),
		container.NewTabItem("2FA", twoFATabObj),
		container.NewTabItem("WireGuard", wireguardTabObj),
		container.NewTabItem("Manage", manageTab),
	)
	
	// Create debug box at the bottom
	debugLabel := widget.NewLabel("Debug Log:")
	debugScroll := container.NewScroll(debugEntry)
	debugScroll.SetMinSize(fyne.NewSize(0, 150))
	debugBox := container.NewBorder(
		debugLabel,
		nil,
		nil,
		nil,
		debugScroll,
	)
	
	// Set up tab selection handler - prompt for key only when tab is selected
	tabs.OnSelected = func(tab *container.TabItem) {
		if tab.Text == "Files" && mw.filesTab != nil {
			// Files tab was selected - check if key is needed
			mw.filesTab.checkAndPromptForKey()
		} else if tab.Text == "2FA" && mw.twoFATab != nil {
			// 2FA tab was selected - check if key is needed
			mw.twoFATab.checkAndPromptForKey()
		} else if tab.Text == "WireGuard" && mw.wireguardTab != nil {
			// WireGuard tab was selected - check if key is needed
			mw.wireguardTab.checkAndPromptForKey()
		}
	}
	
	// Create main content with tabs and debug box
	mainContent := container.NewBorder(
		nil,
		debugBox,
		nil,
		nil,
		tabs,
	)
	
	mw.window.SetContent(mainContent)
}

// ShowAndRun shows the window and runs the app
func (mw *MainWindow) ShowAndRun() {
	mw.window.ShowAndRun()
}
