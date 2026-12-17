// Copyright 2025 The Atlantis Authors
// SPDX-License-Identifier: Apache-2.0

package verifiedhuman

import (
	"errors"
	"fmt"
	"strings"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

var (
	errNotFound  = errors.New("not found")
	errForbidden = errors.New("not allowed for your account")
)

// A new key can't approve anything until it is activated: its owner
// activates it with one of their active keys, or an admin activates it with
// theirs. That way a stolen Google session can register a key but can't use
// it. The one exception bootstraps the system: while no admin has an active
// key, an admin's newly registered key is active at once.

func (s *Service) beginRegistration(email string) (*protocol.CredentialCreation, error) {
	if !s.mayEnroll(email) {
		return nil, errForbidden
	}
	keys, err := s.keysOwnedBy(email)
	if err != nil {
		return nil, err
	}
	user := waUser{email: email, keys: keys}
	creation, session, err := s.wa.BeginRegistration(user,
		webauthn.WithExclusions(webauthn.Credentials(user.WebAuthnCredentials()).CredentialDescriptors()))
	if err != nil {
		return nil, fmt.Errorf("starting key registration: %w", err)
	}
	s.putCeremony("register:"+email, *session)
	return creation, nil
}

func (s *Service) finishRegistration(email, name string, body []byte) (Key, error) {
	if !s.mayEnroll(email) {
		return Key{}, errForbidden
	}
	session, ok := s.takeCeremony("register:" + email)
	if !ok {
		return Key{}, errors.New("registration wasn't started")
	}
	keys, err := s.keysOwnedBy(email)
	if err != nil {
		return Key{}, err
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(body)
	if err != nil {
		return Key{}, fmt.Errorf("parsing key response: %w", err)
	}
	if err := checkHardwareAttestation(parsed.Response.AttestationObject, s.cfg.HardwareRoots); err != nil {
		return Key{}, err
	}
	// CreateCredential verifies that the attestation certificate checked
	// above signed this registration.
	cred, err := s.wa.CreateCredential(waUser{email: email, keys: keys}, session, parsed)
	if err != nil {
		return Key{}, fmt.Errorf("verifying key response: %w", err)
	}
	name = strings.TrimSpace(name)
	if name == "" {
		name = "Security key"
	}
	if len(name) > 60 {
		name = name[:60]
	}
	key := Key{Owner: email, Name: name, Credential: *cred, CreatedAt: s.now()}
	if s.isAdmin(email) {
		bootstrap, err := s.noAdminHasActiveKey()
		if err != nil {
			return Key{}, err
		}
		if bootstrap {
			key.Active, key.ActivatedBy, key.ActivatedAt = true, "bootstrap", s.now()
		}
	}
	return key, s.store.putKey(key)
}

func (s *Service) beginActivation(email, keyID string) (*protocol.CredentialAssertion, error) {
	if _, err := s.activatableKey(email, keyID); err != nil {
		return nil, err
	}
	keys, err := s.activeKeys(email)
	if err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, errors.New("you need an active key of your own to activate a key; ask an admin")
	}
	assertion, session, err := s.wa.BeginLogin(waUser{email: email, keys: keys},
		webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return nil, fmt.Errorf("starting key activation: %w", err)
	}
	s.putCeremony("activate:"+email+":"+keyID, *session)
	return assertion, nil
}

func (s *Service) finishActivation(email, keyID string, body []byte) (Key, error) {
	session, ok := s.takeCeremony("activate:" + email + ":" + keyID)
	if !ok {
		return Key{}, errors.New("activation wasn't started")
	}
	if _, err := s.verifyAssertion(email, session, body); err != nil {
		return Key{}, err
	}
	// Read the target again, since another request may have activated or
	// deleted it during the ceremony.
	target, err := s.activatableKey(email, keyID)
	if err != nil {
		return Key{}, err
	}
	target.Active, target.ActivatedBy, target.ActivatedAt = true, email, s.now()
	return target, s.store.putKey(target)
}

func (s *Service) deleteKey(email, keyID string) error {
	k, err := s.store.key(keyID)
	if errors.Is(err, errKeyNotFound) {
		return errNotFound
	}
	if err != nil {
		return err
	}
	if k.Owner != email && !s.isAdmin(email) {
		return errForbidden
	}
	return s.store.deleteKey(keyID)
}

func (s *Service) activatableKey(email, keyID string) (Key, error) {
	k, err := s.store.key(keyID)
	if errors.Is(err, errKeyNotFound) {
		return Key{}, errNotFound
	}
	if err != nil {
		return Key{}, err
	}
	if k.Active {
		return Key{}, errors.New("key is already active")
	}
	if k.Owner != email && !s.isAdmin(email) {
		return Key{}, errForbidden
	}
	return k, nil
}

func (s *Service) keysOwnedBy(email string) ([]Key, error) {
	all, err := s.store.keys()
	if err != nil {
		return nil, err
	}
	var keys []Key
	for _, k := range all {
		if k.Owner == email {
			keys = append(keys, k)
		}
	}
	return keys, nil
}

func (s *Service) noAdminHasActiveKey() (bool, error) {
	all, err := s.store.keys()
	if err != nil {
		return false, err
	}
	for _, k := range all {
		if k.Active && s.isAdmin(k.Owner) {
			return false, nil
		}
	}
	return true, nil
}

func (s *Service) putCeremony(key string, session webauthn.SessionData) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ceremonies[key] = session
}

// takeCeremony returns a session once, so each key response is checked
// against a fresh challenge.
func (s *Service) takeCeremony(key string) (webauthn.SessionData, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	session, ok := s.ceremonies[key]
	delete(s.ceremonies, key)
	return session, ok
}
