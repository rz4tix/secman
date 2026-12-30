package database

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// Marks a value written by SecretBox.Seal.
const sealedPrefix = "enc:v1:"

// SecretBox encrypts credentials before they are stored.
type SecretBox struct {
	aead   cipher.AEAD
	macKey []byte
}

func derive(key, purpose string) []byte {
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write([]byte(purpose))
	return mac.Sum(nil)
}

// NewSecretBox builds a box from a high-entropy key string.
func NewSecretBox(key string) (*SecretBox, error) {
	if key == "" {
		return nil, errors.New("secrets key is empty")
	}
	block, err := aes.NewCipher(derive(key, "secman/encrypt"))
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &SecretBox{aead: aead, macKey: derive(key, "secman/fingerprint")}, nil
}

// SealSecret encrypts a credential for storage. An empty value stays empty.
func (db *DB) SealSecret(plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	if db.Secrets == nil {
		return "", errors.New("no secrets key configured")
	}
	nonce := make([]byte, db.Secrets.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := db.Secrets.aead.Seal(nonce, nonce, []byte(plain), nil)
	return sealedPrefix + base64.StdEncoding.EncodeToString(sealed), nil
}

// OpenSecret decrypts a stored credential. Values written before encryption was
// introduced are returned unchanged.
func (db *DB) OpenSecret(stored string) (string, error) {
	encoded, ok := strings.CutPrefix(stored, sealedPrefix)
	if !ok {
		return stored, nil
	}
	if db.Secrets == nil {
		return "", errors.New("no secrets key configured")
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	n := db.Secrets.aead.NonceSize()
	if err != nil || len(raw) < n {
		return "", errors.New("stored credential is damaged")
	}
	plain, err := db.Secrets.aead.Open(nil, raw[:n], raw[n:], nil)
	if err != nil {
		return "", errors.New("cannot decrypt stored credential: SECRETS_KEY differs from the one used to save it")
	}
	return string(plain), nil
}

// Fingerprint identifies a value without storing it. It is keyed, so a copy of
// the database alone cannot be used to test guesses.
func (db *DB) Fingerprint(parts ...string) string {
	if db.Secrets == nil {
		return ""
	}
	mac := hmac.New(sha256.New, db.Secrets.macKey)
	for _, p := range parts {
		mac.Write([]byte(p))
		mac.Write([]byte{0})
	}
	return hex.EncodeToString(mac.Sum(nil))
}

// EncryptStoredSecrets encrypts credentials saved in plain text by earlier
// versions, and fails if an encrypted one cannot be read with the current key.
func (db *DB) EncryptStoredSecrets() error {
	columns := []struct{ table, column string }{
		{"gitlab_connections", "token"},
		{"llm_providers", "api_key"},
	}
	for _, c := range columns {
		rows, err := db.Query(fmt.Sprintf("SELECT id, %s FROM %s", c.column, c.table))
		if err != nil {
			return err
		}
		plain := map[int64]string{}
		for rows.Next() {
			var id int64
			var value string
			if err := rows.Scan(&id, &value); err != nil {
				rows.Close()
				return err
			}
			if value == "" {
				continue
			}
			if !strings.HasPrefix(value, sealedPrefix) {
				plain[id] = value
			} else if _, err := db.OpenSecret(value); err != nil {
				rows.Close()
				return fmt.Errorf("%s id %d: %w", c.table, id, err)
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}

		for id, value := range plain {
			sealed, err := db.SealSecret(value)
			if err != nil {
				return err
			}
			query := db.Rebind(fmt.Sprintf("UPDATE %s SET %s = ? WHERE id = ?", c.table, c.column))
			if _, err := db.Exec(query, sealed, id); err != nil {
				return err
			}
		}
	}
	return nil
}
