# LeakHound

A secret scanner written in TypeScript with no runtime dependencies. It finds
API keys, tokens and passwords before they reach a public repository.

## Features

- Rules for AWS, GitHub, Slack, Stripe and Google keys, private keys, JWTs and
  passwords in URLs
- A generic rule that uses Shannon entropy to find unknown secret formats
- Text, JSON and SARIF output
- Baselines, so an existing project can start by failing only on new secrets
- Secrets are redacted in every output format

## Usage

Requires Node.js 22.18 or later, which runs TypeScript directly.

```sh
node src/cli.ts path/to/project
node src/cli.ts . --format sarif > results.sarif
node src/cli.ts . --write-baseline .leakhound.json
node src/cli.ts . --baseline .leakhound.json
```

Run `npm install && npm run build` to compile it to JavaScript in `dist`.

Add `leakhound:ignore` to a line to skip it.

Exit codes: `0` clean, `1` findings, `2` error.

## Limitations

- Scans files as they are now, not Git history
- Works line by line, so a secret split across lines is missed
- Does not check whether a secret is still valid
- Skips binary files and reports files over 2 MiB as skipped

If a real secret was ever pushed, revoke it. Deleting it from the code is not enough.

## Tests

```sh
npm test
```

## License

MIT
