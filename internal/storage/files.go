package storage

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"gxpass/internal/crypto"
)

const (
	baseDir = ".gxpass"
	keysDir = "keys"
	filesDir = "files"
	decryptedDir = "decrypted"
	passwordsDir = "passwords"
	twoFADir = "2fa"
	wireguardDir = "wireguard"
	p2pDir = "p2p"
)

// GetBaseDir returns the base directory path
func GetBaseDir() (string, error) {
	homeDir, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(homeDir, baseDir), nil
}

// GetKeysDir returns the keys directory path
func GetKeysDir() (string, error) {
	base, err := GetBaseDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, keysDir), nil
}

// GetFilesDir returns the files directory path
func GetFilesDir() (string, error) {
	base, err := GetBaseDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, filesDir), nil
}

// GetDecryptedDir returns the decrypted files directory path
func GetDecryptedDir() (string, error) {
	files, err := GetFilesDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(files, decryptedDir), nil
}

// GetPasswordsDir returns the passwords directory path
func GetPasswordsDir() (string, error) {
	base, err := GetBaseDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, passwordsDir), nil
}

// Get2FADir returns the 2FA directory path
func Get2FADir() (string, error) {
	base, err := GetBaseDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, twoFADir), nil
}

// GetWireguardDir returns the WireGuard directory path
func GetWireguardDir() (string, error) {
	base, err := GetBaseDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, wireguardDir), nil
}

// GetP2PDir returns the P2P directory path
func GetP2PDir() (string, error) {
	base, err := GetBaseDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, p2pDir), nil
}

// GetP2PSenderDir returns the P2P directory for a specific sender's key file
func GetP2PSenderDir(senderKeyFile string) (string, error) {
	p2pDir, err := GetP2PDir()
	if err != nil {
		return "", err
	}
	// Sanitize sender key file name
	sanitized := SanitizeFilename(senderKeyFile)
	return filepath.Join(p2pDir, sanitized+".gxp"), nil
}

// SanitizeFilename creates a secure filename from a name
func SanitizeFilename(name string) string {
	// Remove all non-alphanumeric characters except hyphens and underscores
	var builder strings.Builder
	for _, r := range name {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_' {
			builder.WriteRune(r)
		} else {
			builder.WriteRune('_')
		}
	}
	sanitized := builder.String()
	
	// If empty or too long, use hash
	if sanitized == "" || len(sanitized) > 200 {
		hash := sha256.Sum256([]byte(name))
		sanitized = hex.EncodeToString(hash[:])[:16]
	}
	
	return sanitized
}

// EnsureDirectories creates necessary directories if they don't exist with proper permissions
func EnsureDirectories() error {
	base, err := GetBaseDir()
	if err != nil {
		return err
	}
	
	// Create base directory if it doesn't exist with 0700 permissions
	if _, err := os.Stat(base); os.IsNotExist(err) {
		if err := os.MkdirAll(base, 0700); err != nil {
			return err
		}
	}
	
	keys, err := GetKeysDir()
	if err != nil {
		return err
	}
	
	// Create keys directory if it doesn't exist with 0700 permissions
	if _, err := os.Stat(keys); os.IsNotExist(err) {
		if err := os.MkdirAll(keys, 0700); err != nil {
			return err
		}
	}
	
	// Create files directory if it doesn't exist
	files, err := GetFilesDir()
	if err != nil {
		return err
	}
	if _, err := os.Stat(files); os.IsNotExist(err) {
		if err := os.MkdirAll(files, 0700); err != nil {
			return err
		}
	}
	
	// Create decrypted directory if it doesn't exist
	decrypted, err := GetDecryptedDir()
	if err != nil {
		return err
	}
	if _, err := os.Stat(decrypted); os.IsNotExist(err) {
		if err := os.MkdirAll(decrypted, 0700); err != nil {
			return err
		}
	}
	
	// Create passwords directory if it doesn't exist
	passwords, err := GetPasswordsDir()
	if err != nil {
		return err
	}
	if _, err := os.Stat(passwords); os.IsNotExist(err) {
		if err := os.MkdirAll(passwords, 0700); err != nil {
			return err
		}
	}
	
	// Create 2FA directory if it doesn't exist
	twoFA, err := Get2FADir()
	if err != nil {
		return err
	}
	if _, err := os.Stat(twoFA); os.IsNotExist(err) {
		if err := os.MkdirAll(twoFA, 0700); err != nil {
			return err
		}
	}
	
	// Create WireGuard directory if it doesn't exist
	wireguard, err := GetWireguardDir()
	if err != nil {
		return err
	}
	if _, err := os.Stat(wireguard); os.IsNotExist(err) {
		if err := os.MkdirAll(wireguard, 0700); err != nil {
			return err
		}
	}
	
	// Create P2P directory if it doesn't exist
	p2p, err := GetP2PDir()
	if err != nil {
		return err
	}
	if _, err := os.Stat(p2p); os.IsNotExist(err) {
		if err := os.MkdirAll(p2p, 0700); err != nil {
			return err
		}
	}
	
	return nil
}

// ListPasswordFiles returns all .gxp files in the passwords directory
func ListPasswordFiles() ([]string, error) {
	passwords, err := GetPasswordsDir()
	if err != nil {
		return nil, err
	}
	
	var files []string
	err = filepath.Walk(passwords, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if !info.IsDir() && strings.HasSuffix(path, ".gxp") {
			rel, err := filepath.Rel(passwords, path)
			if err != nil {
				return err
			}
			files = append(files, rel)
		}
		return nil
	})
	
	return files, err
}

// ListKeyFiles returns all key files in the keys directory
func ListKeyFiles() ([]string, error) {
	keys, err := GetKeysDir()
	if err != nil {
		return nil, err
	}
	
	var files []string
	err = filepath.Walk(keys, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if !info.IsDir() && strings.HasSuffix(path, ".gxp") {
			rel, err := filepath.Rel(keys, path)
			if err != nil {
				return err
			}
			files = append(files, rel)
		}
		return nil
	})
	
	return files, err
}

// PasswordEntry represents a stored password entry
type PasswordEntry struct {
	Name     string `json:"name"`
	Password string `json:"password"`
}

// StorePassword stores an encrypted password entry
func StorePassword(name, password string, keyPassword []byte) error {
	if err := EnsureDirectories(); err != nil {
		return err
	}
	
	passwords, err := GetPasswordsDir()
	if err != nil {
		return err
	}
	
	// Create entry
	entry := PasswordEntry{
		Name:     name,
		Password: password,
	}
	
	// Encode to JSON
	jsonData, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	
	// Encrypt with private key (using key password)
	encrypted, err := crypto.Encrypt(jsonData, keyPassword)
	if err != nil {
		return err
	}
	
	// Create filename
	filename := SanitizeFilename(name) + ".gxp"
	filepath := filepath.Join(passwords, filename)
	
	// Write file
	return os.WriteFile(filepath, encrypted, 0600)
}

// LoadPassword loads and decrypts a password entry
func LoadPassword(filename string, keyPassword []byte) (*PasswordEntry, error) {
	passwords, err := GetPasswordsDir()
	if err != nil {
		return nil, err
	}
	
	filepath := filepath.Join(passwords, filename)
	
	// Read encrypted file
	encrypted, err := os.ReadFile(filepath)
	if err != nil {
		return nil, err
	}
	
	// Decrypt
	jsonData, err := crypto.Decrypt(encrypted, keyPassword)
	if err != nil {
		return nil, fmt.Errorf("decryption failed: %w", err)
	}
	
	// Decode JSON
	var entry PasswordEntry
	if err := json.Unmarshal(jsonData, &entry); err != nil {
		return nil, err
	}
	
	return &entry, nil
}

// StorePrivateKey stores an already-encrypted private key
func StorePrivateKey(name string, encryptedKey []byte, password []byte) error {
	if err := EnsureDirectories(); err != nil {
		return err
	}
	
	keys, err := GetKeysDir()
	if err != nil {
		return err
	}
	
	// Key is already encrypted, just store it
	// Create filename
	filename := SanitizeFilename(name) + ".gxp"
	filepath := filepath.Join(keys, filename)
	
	// Write file
	return os.WriteFile(filepath, encryptedKey, 0600)
}

// LoadPrivateKey loads and decrypts a private key
func LoadPrivateKey(filename string, password []byte) ([]byte, error) {
	keys, err := GetKeysDir()
	if err != nil {
		return nil, err
	}
	
	filepath := filepath.Join(keys, filename)
	
	// Read encrypted file
	encrypted, err := os.ReadFile(filepath)
	if err != nil {
		return nil, err
	}
	
	// Decrypt
	return crypto.Decrypt(encrypted, password)
}

// ListFileFiles returns all .gxp files in the files directory
func ListFileFiles() ([]string, error) {
	files, err := GetFilesDir()
	if err != nil {
		return nil, err
	}
	
	var fileList []string
	err = filepath.Walk(files, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if !info.IsDir() && strings.HasSuffix(path, ".gxp") {
			rel, err := filepath.Rel(files, path)
			if err != nil {
				return err
			}
			// Skip files in decrypted directory
			if !strings.HasPrefix(rel, decryptedDir+string(filepath.Separator)) {
				fileList = append(fileList, rel)
			}
		}
		return nil
	})
	
	return fileList, err
}

// ListDecryptedFiles returns all files and directories in the decrypted directory
func ListDecryptedFiles() ([]string, error) {
	decrypted, err := GetDecryptedDir()
	if err != nil {
		return nil, err
	}
	
	var fileList []string
	err = filepath.Walk(decrypted, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		
		// Get relative path
		rel, err := filepath.Rel(decrypted, path)
		if err != nil {
			return err
		}
		
		// Skip the root directory itself
		if rel == "." {
			return nil
		}
		
		// Only add top-level items (direct children of decrypted directory)
		if filepath.Dir(rel) == "." {
			fileList = append(fileList, rel)
		}
		
		return nil
	})
	
	return fileList, err
}

// EncryptFiles encrypts and stores files or directories
func EncryptFiles(name string, paths []string, isDir bool, keyPassword []byte) error {
	if err := EnsureDirectories(); err != nil {
		return err
	}
	
	filesDir, err := GetFilesDir()
	if err != nil {
		return err
	}
	
	// Create a zip file in memory using bytes.Buffer
	var zipData bytes.Buffer
	zipWriter := zip.NewWriter(&zipData)
	
	// Add files to zip
	for _, path := range paths {
		if isDir {
			// Add entire directory
			basePath := path
			err := filepath.Walk(path, func(filePath string, info os.FileInfo, err error) error {
				if err != nil {
					return err
				}
				
				// Get relative path from base
				relPath, err := filepath.Rel(basePath, filePath)
				if err != nil {
					return err
				}
				
				// Normalize path separators for zip
				relPath = filepath.ToSlash(relPath)
				
				if info.IsDir() {
					// Create directory entry (must end with /)
					if relPath != "." {
						relPath += "/"
						_, err := zipWriter.Create(relPath)
						return err
					}
					return nil
				}
				
				// Create zip entry for file
				zipEntry, err := zipWriter.Create(relPath)
				if err != nil {
					return err
				}
				
				// Read and write file
				fileData, err := os.ReadFile(filePath)
				if err != nil {
					return err
				}
				_, err = zipEntry.Write(fileData)
				return err
			})
			if err != nil {
				zipWriter.Close()
				return err
			}
		} else {
			// Add single file
			fileName := filepath.Base(path)
			zipEntry, err := zipWriter.Create(fileName)
			if err != nil {
				zipWriter.Close()
				return err
			}
			
			fileData, err := os.ReadFile(path)
			if err != nil {
				zipWriter.Close()
				return err
			}
			_, err = zipEntry.Write(fileData)
			if err != nil {
				zipWriter.Close()
				return err
			}
		}
	}
	
	// Close zip writer
	if err := zipWriter.Close(); err != nil {
		return err
	}
	
	// Get zip data
	zipBytes := zipData.Bytes()
	
	// Encrypt zip data
	encrypted, err := crypto.Encrypt(zipBytes, keyPassword)
	if err != nil {
		return err
	}
	
	// Create filename
	var filename string
	if isDir {
		filename = SanitizeFilename(name) + ".dir.gxp"
	} else {
		filename = SanitizeFilename(name) + ".gxp"
	}
	filepath := filepath.Join(filesDir, filename)
	
	// Write encrypted file
	return os.WriteFile(filepath, encrypted, 0600)
}

// DecryptFile decrypts and extracts a file or directory
func DecryptFile(filename string, keyPassword []byte) (string, error) {
	if err := EnsureDirectories(); err != nil {
		return "", err
	}
	
	filesDir, err := GetFilesDir()
	if err != nil {
		return "", err
	}
	
	decryptedDir, err := GetDecryptedDir()
	if err != nil {
		return "", err
	}
	
	// Read encrypted file
	encryptedPath := filepath.Join(filesDir, filename)
	encrypted, err := os.ReadFile(encryptedPath)
	if err != nil {
		return "", err
	}
	
	// Decrypt
	zipData, err := crypto.Decrypt(encrypted, keyPassword)
	if err != nil {
		return "", fmt.Errorf("decryption failed: %w", err)
	}
	
	// Create zip reader
	zipReader, err := zip.NewReader(bytes.NewReader(zipData), int64(len(zipData)))
	if err != nil {
		return "", err
	}
	
	// Extract to decrypted directory
	// Use filename without extension as subdirectory name
	baseName := strings.TrimSuffix(filename, filepath.Ext(filename))
	baseName = strings.TrimSuffix(baseName, ".dir")
	extractPath := filepath.Join(decryptedDir, baseName)
	
	if err := os.MkdirAll(extractPath, 0700); err != nil {
		return "", err
	}
	
	// Extract all files
	for _, file := range zipReader.File {
		filePath := filepath.Join(extractPath, file.Name)
		
		// Create directory if needed
		if file.FileInfo().IsDir() {
			os.MkdirAll(filePath, 0700)
			continue
		}
		
		// Create parent directories
		if err := os.MkdirAll(filepath.Dir(filePath), 0700); err != nil {
			return "", err
		}
		
		// Create file
		outFile, err := os.OpenFile(filePath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, file.FileInfo().Mode())
		if err != nil {
			return "", err
		}
		
		// Copy file data
		rc, err := file.Open()
		if err != nil {
			outFile.Close()
			return "", err
		}
		
		_, err = io.Copy(outFile, rc)
		rc.Close()
		outFile.Close()
		
		if err != nil {
			return "", err
		}
	}
	
	return extractPath, nil
}

// CreateBackup creates an encrypted backup of the entire ~/.gxpass directory
func CreateBackup(backupPassword []byte) error {
	if err := EnsureDirectories(); err != nil {
		return err
	}
	
	base, err := GetBaseDir()
	if err != nil {
		return err
	}
	
	// Create zip file in memory with full compression
	var zipData bytes.Buffer
	zipWriter := zip.NewWriter(&zipData)
	
	// Register compressor with best compression level
	zipWriter.RegisterCompressor(zip.Deflate, func(out io.Writer) (io.WriteCloser, error) {
		return flate.NewWriter(out, flate.BestCompression)
	})
	
	// Walk the entire .gxpass directory
	err = filepath.Walk(base, func(filePath string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		
		// Get relative path from base
		relPath, err := filepath.Rel(base, filePath)
		if err != nil {
			return err
		}
		
		// Skip the backup file itself if it exists
		if strings.HasPrefix(relPath, "gxpass_backup_") && strings.HasSuffix(relPath, ".zip.gxp") {
			return nil
		}
		
		// Normalize path separators for zip
		relPath = filepath.ToSlash(relPath)
		
		if info.IsDir() {
			// Create directory entry (must end with /)
			if relPath != "." {
				relPath += "/"
				_, err := zipWriter.Create(relPath)
				return err
			}
			return nil
		}
		
		// Create zip entry for file with best compression
		zipEntry, err := zipWriter.CreateHeader(&zip.FileHeader{
			Name:   relPath,
			Method: zip.Deflate,
		})
		if err != nil {
			return err
		}
		
		// Read and write file
		fileData, err := os.ReadFile(filePath)
		if err != nil {
			return err
		}
		_, err = zipEntry.Write(fileData)
		return err
	})
	if err != nil {
		zipWriter.Close()
		return err
	}
	
	// Close zip writer
	if err := zipWriter.Close(); err != nil {
		return err
	}
	
	// Get zip data
	zipBytes := zipData.Bytes()
	
	// Encrypt zip data
	encrypted, err := crypto.Encrypt(zipBytes, backupPassword)
	if err != nil {
		return err
	}
	
	// Create filename with date
	dateStr := time.Now().Format("2006-01-02_15-04-05")
	filename := fmt.Sprintf("gxpass_backup_%s.zip.gxp", dateStr)
	backupPath := filepath.Join(base, filename)
	
	// Write encrypted backup file
	return os.WriteFile(backupPath, encrypted, 0600)
}

// RestoreBackup restores a backup by decrypting and extracting it
func RestoreBackup(backupPath string, backupPassword []byte) error {
	// Read encrypted backup file
	encrypted, err := os.ReadFile(backupPath)
	if err != nil {
		return err
	}
	
	// Decrypt
	zipData, err := crypto.Decrypt(encrypted, backupPassword)
	if err != nil {
		return fmt.Errorf("decryption failed: %w", err)
	}
	
	// Create zip reader
	zipReader, err := zip.NewReader(bytes.NewReader(zipData), int64(len(zipData)))
	if err != nil {
		return err
	}
	
	// Get base directory
	base, err := GetBaseDir()
	if err != nil {
		return err
	}
	
	// Extract all files, but skip backup files
	for _, file := range zipReader.File {
		// Skip backup files in the zip
		if strings.HasPrefix(file.Name, "gxpass_backup_") && strings.HasSuffix(file.Name, ".zip.gxp") {
			continue
		}
		
		filePath := filepath.Join(base, file.Name)
		
		// Create directory if needed
		if file.FileInfo().IsDir() {
			os.MkdirAll(filePath, 0700)
			continue
		}
		
		// Create parent directories
		if err := os.MkdirAll(filepath.Dir(filePath), 0700); err != nil {
			return err
		}
		
		// Create file
		outFile, err := os.OpenFile(filePath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, file.FileInfo().Mode())
		if err != nil {
			return err
		}
		
		// Copy file data
		rc, err := file.Open()
		if err != nil {
			outFile.Close()
			return err
		}
		
		_, err = io.Copy(outFile, rc)
		rc.Close()
		outFile.Close()
		
		if err != nil {
			return err
		}
	}
	
	return nil
}

// TwoFAEntry represents a stored 2FA entry
type TwoFAEntry struct {
	Name   string `json:"name"`
	Secret string `json:"secret"` // Base32 encoded secret
	Issuer string `json:"issuer,omitempty"` // Optional issuer (e.g., "Google", "GitHub")
}

// Store2FA stores an encrypted 2FA entry
func Store2FA(name, secret, issuer string, keyPassword []byte) error {
	if err := EnsureDirectories(); err != nil {
		return err
	}
	
	twoFADir, err := Get2FADir()
	if err != nil {
		return err
	}
	
	// Create entry
	entry := TwoFAEntry{
		Name:   name,
		Secret: secret,
		Issuer: issuer,
	}
	
	// Encode to JSON
	jsonData, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	
	// Encrypt with private key (using key password)
	encrypted, err := crypto.Encrypt(jsonData, keyPassword)
	if err != nil {
		return err
	}
	
	// Create filename
	filename := SanitizeFilename(name) + ".gxp"
	filepath := filepath.Join(twoFADir, filename)
	
	// Write file
	return os.WriteFile(filepath, encrypted, 0600)
}

// Load2FA loads and decrypts a 2FA entry
func Load2FA(filename string, keyPassword []byte) (*TwoFAEntry, error) {
	twoFADir, err := Get2FADir()
	if err != nil {
		return nil, err
	}
	
	filepath := filepath.Join(twoFADir, filename)
	
	// Read encrypted file
	encrypted, err := os.ReadFile(filepath)
	if err != nil {
		return nil, err
	}
	
	// Decrypt
	jsonData, err := crypto.Decrypt(encrypted, keyPassword)
	if err != nil {
		return nil, fmt.Errorf("decryption failed: %w", err)
	}
	
	// Decode JSON
	var entry TwoFAEntry
	if err := json.Unmarshal(jsonData, &entry); err != nil {
		return nil, err
	}
	
	return &entry, nil
}

// List2FAFiles returns all .gxp files in the 2FA directory
func List2FAFiles() ([]string, error) {
	twoFADir, err := Get2FADir()
	if err != nil {
		return nil, err
	}
	
	var files []string
	err = filepath.Walk(twoFADir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if !info.IsDir() && strings.HasSuffix(path, ".gxp") {
			rel, err := filepath.Rel(twoFADir, path)
			if err != nil {
				return err
			}
			files = append(files, rel)
		}
		return nil
	})
	
	return files, err
}

// StoreWireguardConfig stores an encrypted WireGuard config
func StoreWireguardConfig(name string, configContent string, keyPassword []byte) error {
	if err := EnsureDirectories(); err != nil {
		return err
	}
	
	wireguardDir, err := GetWireguardDir()
	if err != nil {
		return err
	}
	
	// Encrypt the config content
	encrypted, err := crypto.Encrypt([]byte(configContent), keyPassword)
	if err != nil {
		return err
	}
	
	// Create filename
	filename := SanitizeFilename(name) + ".gxp"
	filepath := filepath.Join(wireguardDir, filename)
	
	// Write encrypted file
	return os.WriteFile(filepath, encrypted, 0600)
}

// LoadWireguardConfig loads and decrypts a WireGuard config
func LoadWireguardConfig(filename string, keyPassword []byte) (string, error) {
	wireguardDir, err := GetWireguardDir()
	if err != nil {
		return "", err
	}
	
	filepath := filepath.Join(wireguardDir, filename)
	
	// Read encrypted file
	encrypted, err := os.ReadFile(filepath)
	if err != nil {
		return "", err
	}
	
	// Decrypt
	configData, err := crypto.Decrypt(encrypted, keyPassword)
	if err != nil {
		return "", fmt.Errorf("decryption failed: %w", err)
	}
	
	return string(configData), nil
}

// ListWireguardConfigs returns all .gxp files in the WireGuard directory
func ListWireguardConfigs() ([]string, error) {
	wireguardDir, err := GetWireguardDir()
	if err != nil {
		return nil, err
	}
	
	var files []string
	err = filepath.Walk(wireguardDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if !info.IsDir() && strings.HasSuffix(path, ".gxp") {
			rel, err := filepath.Rel(wireguardDir, path)
			if err != nil {
				return err
			}
			files = append(files, rel)
		}
		return nil
	})
	
	return files, err
}

// StoreP2PFile stores a file received via P2P transfer in the sender's directory
func StoreP2PFile(senderKeyFile, filename string, data []byte) error {
	if err := EnsureDirectories(); err != nil {
		return err
	}
	
	senderDir, err := GetP2PSenderDir(senderKeyFile)
	if err != nil {
		return err
	}
	
	// Create sender directory if it doesn't exist
	if err := os.MkdirAll(senderDir, 0700); err != nil {
		return err
	}
	
	// Sanitize filename to prevent directory traversal
	sanitizedFilename := SanitizeFilename(filename)
	// Ensure filename doesn't contain path separators
	sanitizedFilename = filepath.Base(sanitizedFilename)
	
	filePath := filepath.Join(senderDir, sanitizedFilename)
	
	// Ensure the file path is within the sender directory (security check)
	absSenderDir, err := filepath.Abs(senderDir)
	if err != nil {
		return err
	}
	absFilePath, err := filepath.Abs(filePath)
	if err != nil {
		return err
	}
	if !strings.HasPrefix(absFilePath, absSenderDir) {
		return fmt.Errorf("security violation: file path outside sender directory")
	}
	
	return os.WriteFile(filePath, data, 0600)
}

// StoreP2PDirectory stores a directory (zip file) received via P2P transfer
func StoreP2PDirectory(senderKeyFile, dirName string, zipData []byte) error {
	if err := EnsureDirectories(); err != nil {
		return err
	}
	
	senderDir, err := GetP2PSenderDir(senderKeyFile)
	if err != nil {
		return err
	}
	
	// Create sender directory if it doesn't exist
	if err := os.MkdirAll(senderDir, 0700); err != nil {
		return err
	}
	
	// Sanitize directory name
	sanitizedDirName := SanitizeFilename(dirName)
	
	// Create subdirectory for this directory transfer
	dirPath := filepath.Join(senderDir, sanitizedDirName)
	if err := os.MkdirAll(dirPath, 0700); err != nil {
		return err
	}
	
	// Store zip file
	zipPath := filepath.Join(dirPath, "file.zip")
	
	// Security check: ensure zip path is within sender directory
	absSenderDir, err := filepath.Abs(senderDir)
	if err != nil {
		return err
	}
	absZipPath, err := filepath.Abs(zipPath)
	if err != nil {
		return err
	}
	if !strings.HasPrefix(absZipPath, absSenderDir) {
		return fmt.Errorf("security violation: zip path outside sender directory")
	}
	
	if err := os.WriteFile(zipPath, zipData, 0600); err != nil {
		return err
	}
	
	// Extract zip file to the same directory
	zipReader, err := zip.NewReader(bytes.NewReader(zipData), int64(len(zipData)))
	if err != nil {
		return fmt.Errorf("failed to read zip: %w", err)
	}
	
	for _, file := range zipReader.File {
		filePath := filepath.Join(dirPath, file.Name)
		
		// Security check: ensure extracted file is within the directory
		absDirPath, err := filepath.Abs(dirPath)
		if err != nil {
			return err
		}
		absFilePath, err := filepath.Abs(filePath)
		if err != nil {
			return err
		}
		if !strings.HasPrefix(absFilePath, absDirPath) {
			return fmt.Errorf("security violation: extracted file path outside directory")
		}
		
		// Create directory if needed
		if file.FileInfo().IsDir() {
			if err := os.MkdirAll(filePath, 0700); err != nil {
				return err
			}
			continue
		}
		
		// Create parent directories
		if err := os.MkdirAll(filepath.Dir(filePath), 0700); err != nil {
			return err
		}
		
		// Extract file
		outFile, err := os.OpenFile(filePath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, file.FileInfo().Mode())
		if err != nil {
			return err
		}
		
		rc, err := file.Open()
		if err != nil {
			outFile.Close()
			return err
		}
		
		_, err = io.Copy(outFile, rc)
		rc.Close()
		outFile.Close()
		
		if err != nil {
			return err
		}
	}
	
	return nil
}

// GetP2PSynced2FADir returns the directory for synced 2FA entries from a specific sender
func GetP2PSynced2FADir(senderKeyFile string) (string, error) {
	senderDir, err := GetP2PSenderDir(senderKeyFile)
	if err != nil {
		return "", err
	}
	return filepath.Join(senderDir, "synced_2fa"), nil
}

// StoreSynced2FA stores a synced 2FA entry from a peer
func StoreSynced2FA(senderKeyFile string, entry *TwoFAEntry) error {
	if err := EnsureDirectories(); err != nil {
		return err
	}
	
	syncedDir, err := GetP2PSynced2FADir(senderKeyFile)
	if err != nil {
		return err
	}
	
	// Create directory if it doesn't exist
	if err := os.MkdirAll(syncedDir, 0700); err != nil {
		return err
	}
	
	// Encode to JSON (not encrypted - already decrypted from sender)
	jsonData, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	
	// Create filename
	filename := SanitizeFilename(entry.Name) + ".json"
	filePath := filepath.Join(syncedDir, filename)
	
	// Security check
	absSyncedDir, err := filepath.Abs(syncedDir)
	if err != nil {
		return err
	}
	absFilePath, err := filepath.Abs(filePath)
	if err != nil {
		return err
	}
	if !strings.HasPrefix(absFilePath, absSyncedDir) {
		return fmt.Errorf("security violation: file path outside synced 2FA directory")
	}
	
	return os.WriteFile(filePath, jsonData, 0600)
}

// LoadSynced2FA loads a synced 2FA entry
func LoadSynced2FA(senderKeyFile, filename string) (*TwoFAEntry, error) {
	syncedDir, err := GetP2PSynced2FADir(senderKeyFile)
	if err != nil {
		return nil, err
	}
	
	filePath := filepath.Join(syncedDir, filename)
	
	// Read JSON file (not encrypted)
	jsonData, err := os.ReadFile(filePath)
	if err != nil {
		return nil, err
	}
	
	// Decode JSON
	var entry TwoFAEntry
	if err := json.Unmarshal(jsonData, &entry); err != nil {
		return nil, err
	}
	
	return &entry, nil
}

// ListSynced2FAFiles returns all synced 2FA files from a sender
func ListSynced2FAFiles(senderKeyFile string) ([]string, error) {
	syncedDir, err := GetP2PSynced2FADir(senderKeyFile)
	if err != nil {
		return nil, err
	}
	
	var files []string
	err = filepath.Walk(syncedDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if !info.IsDir() && strings.HasSuffix(path, ".json") {
			rel, err := filepath.Rel(syncedDir, path)
			if err != nil {
				return err
			}
			files = append(files, rel)
		}
		return nil
	})
	
	return files, err
}

// ListAllSynced2FASenders returns all sender key files that have synced 2FA entries
func ListAllSynced2FASenders() ([]string, error) {
	p2pDir, err := GetP2PDir()
	if err != nil {
		return nil, err
	}
	
	var senders []string
	err = filepath.Walk(p2pDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		// Check if this is a synced_2fa directory
		if info.IsDir() && filepath.Base(path) == "synced_2fa" {
			// Get the sender key file name (parent directory name without .gxp)
			parentDir := filepath.Dir(path)
			senderKeyFile := filepath.Base(parentDir)
			if strings.HasSuffix(senderKeyFile, ".gxp") {
				senderKeyFile = strings.TrimSuffix(senderKeyFile, ".gxp")
				senders = append(senders, senderKeyFile)
			}
		}
		return nil
	})
	
	return senders, err
}
