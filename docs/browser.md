# The browser

DOM XSS (`xss-dom`) and the dynamic crawler (`-m dynamic` or `both`) use a real headless Chrome. Nothing else does.

## Setting it up

```bash
pipx install "fuzz-bucket[browser] @ git+https://github.com/eniat/fuzz-bucket"
```

- You need Google Chrome, a ChromeDriver that matches its version, and the `browser` extra.
- Put the matching `chromedriver` on your `PATH`: FuzzBucket then uses it directly and Selenium makes no online lookups (its usage stats are always turned off).
- If Chrome cannot start, the tool says why and the run exits `2` instead of skipping the check silently.

## What it may load

- Its traffic is forced through a local filtering proxy, so it gets the same scope, denylist, rate limit, audit log and `--proxy` as the rest of the tool.
- It only loads from the target and the hosts a `--scope` names, so a script on a CDN is not fetched. The run names that host and exits `2`, as the page was not tested the way a user gets it.
  - If the page needs the script, add `--browser-host cdn.example.com`: that opens it to the browser alone, without your `-H` headers.
  - If it works without (analytics, ads), `--exclude` the host.
- A script of the target itself that the denylist blocks, such as `/js/setup.js`, is named the same way: `--allow` it, or `--exclude` it.

## Limits over HTTPS

The proxy can check the hostname in an HTTPS `CONNECT` tunnel, but cannot inspect encrypted URL paths:

- A `--scope` that names a path blocks the HTTPS host in the browser altogether (the run says so and exits `2`).
- A path-based `--exclude` is not guaranteed.
- The built-in denylist is enforced inside Chrome instead, apart from its short whole words (remove, drop, cancel, pay and so on), which Chrome's patterns cannot match.
- The rate limit and `requests.jsonl` see one entry per connection, not one per request.

Use static crawling or targeted requests when strict path-level enforcement is required.
