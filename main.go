package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"

	"golang.org/x/crypto/argon2"
	"golang.org/x/term"
)

// Argon2id parameters (OWASP recommended)
const (
	argonTime    = 3
	argonMemory  = 64 * 1024 // 64 MB
	argonThreads = 4
	argonKeyLen  = 32 // AES-256
	saltLen      = 32
	// File format: MAGIC(4) || salt(32) || nonce(12) || ciphertext(...)
	magic = "SAS1"
)

func deriveKey(password, salt []byte) []byte {
	return argon2.IDKey(password, salt, argonTime, argonMemory, argonThreads, argonKeyLen)
}

func encrypt(inputPath, outputPath string, password []byte) error {
	plaintext, err := os.ReadFile(inputPath)
	if err != nil {
		return fmt.Errorf("read input: %w", err)
	}

	salt := make([]byte, saltLen)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return fmt.Errorf("generate salt: %w", err)
	}

	key := deriveKey(password, salt)

	block, err := aes.NewCipher(key)
	if err != nil {
		return fmt.Errorf("create cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return fmt.Errorf("create GCM: %w", err)
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return fmt.Errorf("generate nonce: %w", err)
	}

	ciphertext := gcm.Seal(nil, nonce, plaintext, nil)

	out, err := os.OpenFile(outputPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return fmt.Errorf("create output: %w", err)
	}
	defer out.Close()

	// Write header
	if _, err := out.Write([]byte(magic)); err != nil {
		return err
	}
	// Write plaintext size for pre-allocation on decrypt
	sizeBuf := make([]byte, 8)
	binary.LittleEndian.PutUint64(sizeBuf, uint64(len(plaintext)))
	if _, err := out.Write(sizeBuf); err != nil {
		return err
	}
	if _, err := out.Write(salt); err != nil {
		return err
	}
	if _, err := out.Write(nonce); err != nil {
		return err
	}
	if _, err := out.Write(ciphertext); err != nil {
		return err
	}

	return nil
}

func decrypt(inputPath, outputPath string, password []byte) error {
	data, err := os.ReadFile(inputPath)
	if err != nil {
		return fmt.Errorf("read input: %w", err)
	}

	headerSize := len(magic) + 8 + saltLen + 12 // magic + size + salt + nonce
	if len(data) < headerSize {
		return errors.New("file too small or not encrypted by this tool")
	}

	if subtle.ConstantTimeCompare(data[:4], []byte(magic)) != 1 {
		return errors.New("not a valid encrypted file (bad magic)")
	}

	offset := len(magic) + 8 // skip magic + size
	salt := data[offset : offset+saltLen]
	offset += saltLen
	nonce := data[offset : offset+12]
	offset += 12
	ciphertext := data[offset:]

	key := deriveKey(password, salt)

	block, err := aes.NewCipher(key)
	if err != nil {
		return fmt.Errorf("create cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return fmt.Errorf("create GCM: %w", err)
	}

	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return errors.New("decryption failed: wrong password or corrupted file")
	}

	if err := os.WriteFile(outputPath, plaintext, 0600); err != nil {
		return fmt.Errorf("write output: %w", err)
	}

	return nil
}

func readPassword(prompt string) ([]byte, error) {
	fmt.Fprint(os.Stderr, prompt)
	password, err := term.ReadPassword(int(syscall.Stdin))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return nil, fmt.Errorf("read password: %w", err)
	}
	if len(password) == 0 {
		return nil, errors.New("password cannot be empty")
	}
	return password, nil
}

func main() {
	if len(os.Args) < 4 {
		fmt.Fprintf(os.Stderr, "Usage:\n")
		fmt.Fprintf(os.Stderr, "  %s encrypt <input> <output>\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "  %s decrypt <input> <output>\n", os.Args[0])
		os.Exit(1)
	}

	mode := os.Args[1]
	input := os.Args[2]
	output := os.Args[3]

	switch mode {
	case "encrypt":
		pass, err := readPassword("Password: ")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		confirm, err := readPassword("Confirm password: ")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if subtle.ConstantTimeCompare(pass, confirm) != 1 {
			fmt.Fprintln(os.Stderr, "passwords do not match")
			os.Exit(1)
		}
		if err := encrypt(input, output, pass); err != nil {
			fmt.Fprintln(os.Stderr, "encrypt:", err)
			os.Exit(1)
		}
		fmt.Println("encrypted successfully")

	case "decrypt":
		pass, err := readPassword("Password: ")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if err := decrypt(input, output, pass); err != nil {
			fmt.Fprintln(os.Stderr, "decrypt:", err)
			os.Exit(1)
		}
		fmt.Println("decrypted successfully")

	default:
		fmt.Fprintf(os.Stderr, "unknown mode %q, use encrypt or decrypt\n", mode)
		os.Exit(1)
	}
}
