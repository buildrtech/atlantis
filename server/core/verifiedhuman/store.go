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
	storeFileName     = "verified-human.db"
	keysBucket        = "keys"
	approvalsBucket   = "approvals"
	deploymentsBucket = "deployments"
)

// Key is a registered WebAuthn credential. A key can approve applies only
// once it is active.
type Key struct {
	Owner       string              `json:"owner"`
	Name        string              `json:"name"`
	Credential  webauthn.Credential `json:"credential"`
	Active      bool                `json:"active"`
	CreatedAt   time.Time           `json:"created_at"`
	ActivatedBy string              `json:"activated_by,omitempty"`
	ActivatedAt time.Time           `json:"activated_at,omitzero"`
}

// ID is the credential ID in base64url, as browsers report it.
func (k Key) ID() string {
	return base64.RawURLEncoding.EncodeToString(k.Credential.ID)
}

// ApprovalRecord is the durable audit entry for one key-approved apply. It
// keeps the browser's raw assertion so anyone holding the key's public key can
// check the signature again later: the challenge it signed is Challenge, which
// approvalChallenge derives from Deployment, Login, ID, and Expires.
type ApprovalRecord struct {
	ID         string          `json:"id"`
	Deployment Deployment      `json:"deployment"`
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
		for _, name := range []string{keysBucket, approvalsBucket, deploymentsBucket} {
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

func (s *store) putDeployment(d Deployment) error {
	b, err := json.Marshal(d)
	if err != nil {
		return fmt.Errorf("encoding deployment: %w", err)
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket([]byte(deploymentsBucket)).Put([]byte(d.ID()), b)
	})
}

func (s *store) deployment(id string) (Deployment, bool, error) {
	var d Deployment
	var found bool
	err := s.db.View(func(tx *bolt.Tx) error {
		v := tx.Bucket([]byte(deploymentsBucket)).Get([]byte(id))
		if v == nil {
			return nil
		}
		found = true
		return json.Unmarshal(v, &d)
	})
	return d, found, err
}

func (s *store) deployments() ([]Deployment, error) {
	var out []Deployment
	err := s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket([]byte(deploymentsBucket)).ForEach(func(_, v []byte) error {
			var d Deployment
			if err := json.Unmarshal(v, &d); err != nil {
				return fmt.Errorf("decoding deployment: %w", err)
			}
			out = append(out, d)
			return nil
		})
	})
	return out, err
}
