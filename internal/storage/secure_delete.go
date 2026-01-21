package storage

import (
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
)

// SecureDelete securely deletes a file or directory by overwriting with random data
func SecureDelete(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	
	if info.IsDir() {
		return secureDeleteDirectory(path)
	}
	
	return secureDeleteFile(path)
}

// secureDeleteFile securely deletes a file
func secureDeleteFile(filePath string) error {
	// Get file size
	info, err := os.Stat(filePath)
	if err != nil {
		return err
	}
	
	fileSize := info.Size()
	if fileSize == 0 {
		// Empty file, just delete
		return os.Remove(filePath)
	}
	
	// Open file for writing
	file, err := os.OpenFile(filePath, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer file.Close()
	
	// Overwrite with random data (3 passes)
	for pass := 0; pass < 3; pass++ {
		if _, err := file.Seek(0, 0); err != nil {
			return err
		}
		
		// Write random data
		written := int64(0)
		buffer := make([]byte, 64*1024) // 64KB buffer
		
		for written < fileSize {
			remaining := fileSize - written
			if remaining > int64(len(buffer)) {
				remaining = int64(len(buffer))
			}
			
			// Fill buffer with random data
			if _, err := rand.Read(buffer[:remaining]); err != nil {
				return err
			}
			
			// Write to file
			n, err := file.Write(buffer[:remaining])
			if err != nil {
				return err
			}
			written += int64(n)
		}
		
		// Sync to ensure data is written
		if err := file.Sync(); err != nil {
			return err
		}
	}
	
	file.Close()
	
	// Delete the file
	return os.Remove(filePath)
}

// secureDeleteDirectory securely deletes a directory and all its contents
func secureDeleteDirectory(dirPath string) error {
	// Get the decrypted directory to ensure we're only deleting from there
	decryptedDir, err := GetDecryptedDir()
	if err != nil {
		return err
	}
	
	// Ensure the path is within the decrypted directory
	absPath, err := filepath.Abs(dirPath)
	if err != nil {
		return err
	}
	
	absDecrypted, err := filepath.Abs(decryptedDir)
	if err != nil {
		return err
	}
	
	// Check if path is within decrypted directory
	rel, err := filepath.Rel(absDecrypted, absPath)
	if err != nil {
		return fmt.Errorf("path is outside decrypted directory: %w", err)
	}
	
	if rel == ".." || len(rel) >= 3 && rel[:3] == "../" {
		return fmt.Errorf("path is outside decrypted directory")
	}
	
	// Walk directory and securely delete all files
	err = filepath.Walk(dirPath, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		
		if !info.IsDir() {
			// Securely delete file
			if err := secureDeleteFile(path); err != nil {
				return err
			}
		}
		return nil
	})
	
	if err != nil {
		return err
	}
	
	// Remove directory (now empty)
	return os.RemoveAll(dirPath)
}
