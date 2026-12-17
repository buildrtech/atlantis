// Copyright 2025 The Atlantis Authors
// SPDX-License-Identifier: Apache-2.0

package verifiedhuman

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

var (
	errNotFound  = errors.New("not found")
	errForbidden = errors.New("not allowed for your account")
)

// enrollWindow is how recently someone must have signed in with GitHub to add
// a passkey. Adding one takes both a Google and a fresh GitHub sign-in, so a
// stolen session of either can't enroll a passkey.
const enrollWindow = 10 * time.Minute

func (s *Service) beginRegistration(email string) (*protocol.CredentialCreation, error) {
	if err := s.mayEnroll(email); err != nil {
		return nil, err
	}
	keys, err := s.keysOwnedBy(email)
	if err != nil {
		return nil, err
	}
	user := waUser{email: email, keys: keys}
	creation, session, err := s.wa.BeginRegistration(user,
		webauthn.WithExclusions(webauthn.Credentials(user.WebAuthnCredentials()).CredentialDescriptors()))
	if err != nil {
		return nil, fmt.Errorf("starting passkey registration: %w", err)
	}
	s.putCeremony("register:"+email, *session)
	return creation, nil
}

func (s *Service) finishRegistration(email, name string, body []byte) (Key, error) {
	if err := s.mayEnroll(email); err != nil {
		return Key{}, err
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
		return Key{}, fmt.Errorf("parsing passkey response: %w", err)
	}
	cred, err := s.wa.CreateCredential(waUser{email: email, keys: keys}, session, parsed)
	if err != nil {
		return Key{}, fmt.Errorf("verifying passkey response: %w", err)
	}
	name = strings.TrimSpace(name)
	if name == "" {
		name = "Passkey"
	}
	if len(name) > 60 {
		name = name[:60]
	}
	key := Key{Owner: email, Name: name, Credential: *cred, CreatedAt: s.now()}
	return key, s.store.putKey(key)
}

// mayEnroll requires a GitHub sign-in within enrollWindow.
func (s *Service) mayEnroll(email string) error {
	link, found, err := s.store.link(email)
	if err != nil {
		return err
	}
	if !found || s.now().Sub(link.LinkedAt) > enrollWindow {
		return fmt.Errorf("%w: sign in with GitHub again to add a passkey", errForbidden)
	}
	return nil
}

func (s *Service) deleteKey(email, keyID string) error {
	k, err := s.store.key(keyID)
	if errors.Is(err, errKeyNotFound) {
		return errNotFound
	}
	if err != nil {
		return err
	}
	if k.Owner != email {
		return errForbidden
	}
	return s.store.deleteKey(keyID)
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

func (s *Service) putCeremony(key string, session webauthn.SessionData) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ceremonies[key] = session
}

// takeCeremony returns a session once, so each passkey response is checked
// against a fresh challenge.
func (s *Service) takeCeremony(key string) (webauthn.SessionData, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	session, ok := s.ceremonies[key]
	delete(s.ceremonies, key)
	return session, ok
}
