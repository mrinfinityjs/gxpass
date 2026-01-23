package gui

import (
	"fmt"
	"os"
	"time"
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
	passTab       *MainTab
}

// NewMainWindow creates a new main window
func NewMainWindow(app fyne.App) *MainWindow {
	fmt.Fprintf(os.Stderr, "NewMainWindow: Creating MainWindow struct...\n")
	mw := &MainWindow{
		app: app,
	}
	fmt.Fprintf(os.Stderr, "NewMainWindow: Creating window...\n")
	mw.window = app.NewWindow("GXPass - Encrypted Password Manager")
	fmt.Fprintf(os.Stderr, "NewMainWindow: Window created, resizing...\n")
	mw.window.Resize(fyne.NewSize(800, 600))
	mw.window.CenterOnScreen()
	
	fmt.Fprintf(os.Stderr, "NewMainWindow: Setting up UI...\n")
	// Setup UI - this must complete before ShowAndRun
	mw.setupUI()
	fmt.Fprintf(os.Stderr, "NewMainWindow: UI setup complete, returning...\n")
	
	return mw
}

func (mw *MainWindow) setupUI() {
	fmt.Fprintf(os.Stderr, "setupUI: Getting debug log...\n")
	// Create debug log widget first (this might load from file, so do it early)
	debugLog := GetDebugLog()
	fmt.Fprintf(os.Stderr, "setupUI: Creating debug entry widget...\n")
	debugEntry := widget.NewMultiLineEntry()
	debugEntry.Disable() // Make read-only
	debugLog.SetTextWidget(debugEntry)
	
	// Add initial message after widget is set
	fmt.Fprintf(os.Stderr, "setupUI: About to call debugLog.Add()...\n")
	debugLog.Add("GXPass started - Debug log initialized")
	fmt.Fprintf(os.Stderr, "setupUI: debugLog.Add() complete\n")
	
	fmt.Fprintf(os.Stderr, "setupUI: Creating Pass tab...\n")
	// Create tabs - store MainTab reference
	fmt.Fprintf(os.Stderr, "setupUI: Creating MainTab struct...\n")
	mw.passTab = &MainTab{window: mw.window}
	fmt.Fprintf(os.Stderr, "setupUI: Calling buildUI on MainTab...\n")
	passTab := mw.passTab.buildUI()
	fmt.Fprintf(os.Stderr, "setupUI: Pass tab buildUI complete\n")
	
	fmt.Fprintf(os.Stderr, "setupUI: Creating Files tab...\n")
	// Create FilesTab instance and build UI
	mw.filesTab = &FilesTab{window: mw.window}
	filesTabObj := mw.filesTab.buildUI()
	
	fmt.Fprintf(os.Stderr, "setupUI: Creating 2FA tab...\n")
	// Create 2FA tab instance and build UI
	mw.twoFATab = &TwoFATab{window: mw.window}
	twoFATabObj := mw.twoFATab.buildUI()
	
	fmt.Fprintf(os.Stderr, "setupUI: Creating WireGuard tab...\n")
	// Create WireGuard tab instance and build UI
	mw.wireguardTab = &WireguardTab{window: mw.window}
	wireguardTabObj := mw.wireguardTab.buildUI()
	
	fmt.Fprintf(os.Stderr, "setupUI: Creating Manage tab...\n")
	// Create ManageTab
	manageTab := NewManageTab(mw.window)
	
	fmt.Fprintf(os.Stderr, "setupUI: Creating tabs container...\n")
	tabs := container.NewAppTabs(
		container.NewTabItem("Pass", passTab),
		container.NewTabItem("Files", filesTabObj),
		container.NewTabItem("2FA", twoFATabObj),
		container.NewTabItem("WireGuard", wireguardTabObj),
		container.NewTabItem("Manage", manageTab),
	)
	
	fmt.Fprintf(os.Stderr, "setupUI: Creating debug box...\n")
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
	
	fmt.Fprintf(os.Stderr, "setupUI: Setting up tab selection handler...\n")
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
	
	fmt.Fprintf(os.Stderr, "setupUI: Creating main content...\n")
	// Create main content with tabs and debug box
	mainContent := container.NewBorder(
		nil,
		debugBox,
		nil,
		nil,
		tabs,
	)
	
	fmt.Fprintf(os.Stderr, "setupUI: Setting window content...\n")
	mw.window.SetContent(mainContent)
	fmt.Fprintf(os.Stderr, "setupUI: Complete!\n")
}

// ShowAndRun shows the window and runs the app
func (mw *MainWindow) ShowAndRun() {
	fmt.Fprintf(os.Stderr, "ShowAndRun: Starting...\n")
	
	// Prompt for key on launch for Pass tab (default tab) after window is shown
	// Use a goroutine to prompt after window is fully rendered
	go func() {
		// Wait a bit longer to ensure window is fully rendered and event loop is running
		time.Sleep(500 * time.Millisecond)
		if mw.passTab != nil && !mw.passTab.IsKeyLoaded() {
			mw.passTab.promptForKeyOnLaunch()
		}
	}()
	
	fmt.Fprintf(os.Stderr, "ShowAndRun: Calling window.ShowAndRun()...\n")
	// ShowAndRun both shows the window and starts the event loop (blocks until window is closed)
	mw.window.ShowAndRun()
	fmt.Fprintf(os.Stderr, "ShowAndRun: window.ShowAndRun() returned (window closed)\n")
}
