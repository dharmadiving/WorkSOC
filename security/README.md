# Repository security safeguards

This repository uses a conservative secret-file ignore policy and a local Git guard. Never commit real environment files, credentials, keys, private records, or personal data. Only a deliberately allowed environment example with empty/placeholder values belongs in Git.

Activate the repository hooks in each clean checkout (Python 3 and Git are required):
```sh
git config --local core.hooksPath .githooks
```
If a hooks path already exists, do not replace it blindly; have the maintainer integrate both guards. The hooks inspect staged Git objects and, before push, outgoing commit history, including credentials subsequently deleted in another commit. A missing remote object fails closed; refresh the remote tracking refs using the approved remote, then retry. Do not use force-add, force-push or `--no-verify` to bypass controls. Keep private and public checkouts separate.

Offline synthetic verification:
```sh
python security/test_git_guard.py security/git_guard.py
```
These controls are a safety net, not a complete secret scanner or proof of application security; binary archives and unsupported credential formats require separate review. If a real secret is discovered, revoke/rotate it before considering history cleanup. Never print the credential. Use the GitHub repository's configured dependency alerts and preserve human review and cost limits. No external secret validation, subscriptions, or paid scans are required.
