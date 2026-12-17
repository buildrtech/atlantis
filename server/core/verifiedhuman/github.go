// Copyright 2025 The Atlantis Authors
// SPDX-License-Identifier: Apache-2.0

package verifiedhuman

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// oauthStateTTL is how long a GitHub sign-in may take.
const oauthStateTTL = 10 * time.Minute

type oauthState struct {
	email   string
	expires time.Time
}

// githubSignInURL starts a GitHub sign-in that links email to a GitHub login.
func (s *Service) githubSignInURL(email string) (string, error) {
	state, err := randomID()
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	for k, st := range s.oauthStates {
		if s.now().After(st.expires) {
			delete(s.oauthStates, k)
		}
	}
	s.oauthStates[state] = oauthState{email: email, expires: s.now().Add(oauthStateTTL)}
	s.mu.Unlock()
	q := url.Values{
		"client_id":    {s.cfg.GitHubClientID},
		"redirect_uri": {s.siteURL("/verified-human/github/callback")},
		"state":        {state},
		"allow_signup": {"false"},
	}
	return strings.TrimSuffix(s.cfg.GitHubURL, "/") + "/login/oauth/authorize?" + q.Encode(), nil
}

// finishGitHubSignIn exchanges the code GitHub returned for the signed-in
// person's login and links it to email. The state must come from a sign-in
// that email started.
func (s *Service) finishGitHubSignIn(email, state, code string) (Link, error) {
	s.mu.Lock()
	st, ok := s.oauthStates[state]
	delete(s.oauthStates, state)
	s.mu.Unlock()
	if !ok || st.email != email || s.now().After(st.expires) {
		return Link{}, errors.New("this GitHub sign-in expired or was started by someone else; try again")
	}
	if code == "" {
		return Link{}, errors.New("GitHub didn't sign you in")
	}
	token, err := s.githubToken(code)
	if err != nil {
		return Link{}, err
	}
	login, err := s.githubLogin(token)
	if err != nil {
		return Link{}, err
	}
	link := Link{Email: email, Login: login, LinkedAt: s.now()}
	return link, s.store.putLink(link)
}

func (s *Service) githubToken(code string) (string, error) {
	form := url.Values{
		"client_id":     {s.cfg.GitHubClientID},
		"client_secret": {s.cfg.GitHubClientSecret},
		"code":          {code},
		"redirect_uri":  {s.siteURL("/verified-human/github/callback")},
	}
	req, _ := http.NewRequest("POST", strings.TrimSuffix(s.cfg.GitHubURL, "/")+"/login/oauth/access_token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	var out struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error_description"`
	}
	if err := s.doJSON(req, &out); err != nil {
		return "", fmt.Errorf("finishing GitHub sign-in: %w", err)
	}
	if out.AccessToken == "" {
		return "", fmt.Errorf("finishing GitHub sign-in: %s", out.Error)
	}
	return out.AccessToken, nil
}

func (s *Service) githubLogin(token string) (string, error) {
	req, _ := http.NewRequest("GET", strings.TrimSuffix(s.cfg.GitHubAPIURL, "/")+"/user", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	var out struct {
		Login string `json:"login"`
	}
	if err := s.doJSON(req, &out); err != nil {
		return "", fmt.Errorf("reading your GitHub account: %w", err)
	}
	if out.Login == "" {
		return "", errors.New("GitHub returned no login")
	}
	return out.Login, nil
}

func (s *Service) doJSON(req *http.Request, out any) error {
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close() // nolint: errcheck
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GitHub answered %s", resp.Status)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}
