// Copyright 2025 The Atlantis Authors
// SPDX-License-Identifier: Apache-2.0

package verifiedhuman

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	bolt "go.etcd.io/bbolt"
)

const (
	storeFileName   = "verified-human.db"
	keysBucket      = "keys"
	approvalsBucket = "approvals"
	linksBucket     = "github-links"
)

// Key is a registered passkey.
type Key struct {
	Owner      string              `json:"owner"`
	Name       string              `json:"name"`
	Credential webauthn.Credential `json:"credential"`
	CreatedAt  time.Time           `json:"created_at"`
}

// Link records the GitHub login a signed-in email last signed in to GitHub as.
type Link struct {
	Email    string    `json:"email"`
	Login    string    `json:"login"`
	LinkedAt time.Time `json:"linked_at"`
}

// ID is the credential ID in base64url, as browsers report it.
func (k Key) ID() string {
	return base64.RawURLEncoding.EncodeToString(k.Credential.ID)
}

// ApprovalRecord is the durable audit entry for one passkey-approved apply.
// It keeps the browser's raw assertion so anyone holding the passkey's public
// key can check the signature again later: the challenge it signed is
// Challenge, which approvalChallenge derives from the other fields.
type ApprovalRecord struct {
	ID         string          `json:"id"`
	Repo       string          `json:"repo"`
	PullNum    int             `json:"pull_num"`
	Approval   Approval        `json:"approval"`
	Login      string          `json:"login"`
	Expires    time.Time       `json:"expires"`
	Challenge  []byte          `json:"challenge"`
	KeyID      string          `json:"key_id"`
	KeyName    string          `json:"key_name"`
	ApprovedBy string          `json:"approved_by"`
	ApprovedAt time.Time       `json:"approved_at"`
	Assertion  json.RawMessage `json:"assertion"`
}

// store keeps keys and approval records in their own bbolt file in the data
// directory, apart from Atlantis's main database.
type store struct {
	db *bolt.DB
}

func openStore(dataDir string) (*store, error) {
	db, err := bolt.Open(filepath.Join(dataDir, storeFileName), 0600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		return nil, fmt.Errorf("opening verified human store: %w", err)
	}
	err = db.Update(func(tx *bolt.Tx) error {
		for _, name := range []string{keysBucket, approvalsBucket, linksBucket} {
			if _, err := tx.CreateBucketIfNotExists([]byte(name)); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		db.Close() // nolint: errcheck
		return nil, fmt.Errorf("creating verified human buckets: %w", err)
	}
	return &store{db: db}, nil
}

func (s *store) close() error {
	return s.db.Close()
}

func (s *store) keys() ([]Key, error) {
	var keys []Key
	err := s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket([]byte(keysBucket)).ForEach(func(_, v []byte) error {
			var k Key
			if err := json.Unmarshal(v, &k); err != nil {
				return fmt.Errorf("decoding key: %w", err)
			}
			keys = append(keys, k)
			return nil
		})
	})
	return keys, err
}

var errKeyNotFound = errors.New("key not found")

func (s *store) key(id string) (Key, error) {
	var k Key
	err := s.db.View(func(tx *bolt.Tx) error {
		v := tx.Bucket([]byte(keysBucket)).Get([]byte(id))
		if v == nil {
			return errKeyNotFound
		}
		return json.Unmarshal(v, &k)
	})
	return k, err
}

func (s *store) putKey(k Key) error {
	b, err := json.Marshal(k)
	if err != nil {
		return fmt.Errorf("encoding key: %w", err)
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket([]byte(keysBucket)).Put([]byte(k.ID()), b)
	})
}

func (s *store) deleteKey(id string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket([]byte(keysBucket)).Delete([]byte(id))
	})
}

func (s *store) putApproval(r ApprovalRecord) error {
	b, err := json.Marshal(r)
	if err != nil {
		return fmt.Errorf("encoding approval: %w", err)
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket([]byte(approvalsBucket)).Put([]byte(r.ID), b)
	})
}

func (s *store) putLink(l Link) error {
	b, err := json.Marshal(l)
	if err != nil {
		return fmt.Errorf("encoding GitHub link: %w", err)
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket([]byte(linksBucket)).Put([]byte(l.Email), b)
	})
}

func (s *store) link(email string) (Link, bool, error) {
	var l Link
	var found bool
	err := s.db.View(func(tx *bolt.Tx) error {
		v := tx.Bucket([]byte(linksBucket)).Get([]byte(email))
		if v == nil {
			return nil
		}
		found = true
		return json.Unmarshal(v, &l)
	})
	return l, found, err
}
