# shellcheck shell=bash
# git mit dem App-Token fuer genau einen Aufruf. Der Header steht nur in der Umgebung dieses einen Prozesses:
# nicht in .git/config, nicht auf der Kommandozeile, nicht in GITHUB_ENV. Erwartet GH_TOKEN.
git_auth() {
  local auth
  auth="$(printf 'x-access-token:%s' "$GH_TOKEN" | base64 | tr -d '\n')"
  echo "::add-mask::${auth}"
  (
    export GIT_TERMINAL_PROMPT=0 GIT_CONFIG_COUNT=1
    export GIT_CONFIG_KEY_0="http.${GITHUB_SERVER_URL}/.extraheader"
    export GIT_CONFIG_VALUE_0="AUTHORIZATION: basic ${auth}"
    exec git -c core.hooksPath=/dev/null "$@"
  )
}
