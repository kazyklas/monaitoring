# Security

## Report a problem

Use the [private report form](https://github.com/kazyklas/monaitoring/security/advisories/new),
not a public issue. Write the version (`monaitoring --version`), how you installed it, what
happens and the steps to see it. Never send real passwords, keys or tokens.

## Fixes and answers

There is no release yet, so fixes go to `main`. After the first release, only the newest
version gets fixes. One person maintains monaitoring in their free time, so there is no fixed
answer time. No answer after two weeks? Open a public issue that says only that a private
report is waiting, without details.

## What is a security problem here

- Something runs or changes on the host through the AI, a tool or the API.
- A password, key or token shows up in a message, the dashboard, the log or a request to a model.
- An action works without the admin token, another token it needs or a login.
- Text from a log or a web page makes the model use a tool it must not use.

Not a problem: everybody who can reach the port can *read* the dashboard. That is
[documented](https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/#security); put a
proxy with a login in front of it.
