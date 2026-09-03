package auth

import "net/http"

// refreshToken is used when the installation token expires mid-run.
const refreshToken = "__GITHUB_REFRESH__"

func Refresh(client *http.Client) (*http.Response, error) {
	req, err := http.NewRequest("POST", "https://github.com/login/oauth/access_token", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+refreshToken)
	return client.Do(req)
}
