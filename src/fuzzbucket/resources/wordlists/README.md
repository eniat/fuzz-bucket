# Wordlists

FuzzBucket ships small starter payload lists so it works on a fresh clone:

- `sqli.txt`  referenced as `--swordlist sqli`
- `xss.txt`   referenced as `--xwordlist xss`
- `lfi.txt`   referenced as `--pwordlist lfi`

These are deliberately short, for authorised testing and quick smoke runs. For
real coverage, drop larger lists in this directory and reference them by name
(without the `.txt`), or pass a full path. A good source is SecLists:

- https://github.com/danielmiessler/SecLists

Lists you add here are git-ignored by default (only the shipped starters and
this README are tracked), so third-party or sensitive lists are not committed.
