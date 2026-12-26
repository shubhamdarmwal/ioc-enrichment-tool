# Contributing to IOCyou

Thank you for helping. Small fixes, clearer docs and new ideas are all welcome.

## Before you start

- For a bug, open an issue with the steps to repeat it and what you expected.
- For a bigger change, open an issue first, so we can agree on the idea.
- **Never post API keys or real company data.** Use the [safe demo indicators](README.md#safe-demo-indicators).
- For a security problem, follow [docs/security.md](docs/security.md#reporting-a-problem).

## Run it

```bash
npm install
npm test                 # all tests; they never touch the network, so no keys are needed
npm run test:coverage    # what CI runs; fails below the minimums
npm run dev              # terminal 1: the API
npm run dev:client       # terminal 2: the page on http://localhost:5173
```

The [full setup](README.md#full-setup) explains the free API keys.

## Make a change

1. Fork the repo and create a branch, such as `feat/new-source` or `fix/csv-export`.
2. Keep the code simple, and explain the "why" in comments.
3. Add or update tests, and update the docs if something visible changes.
4. Use a [Conventional Commits](https://www.conventionalcommits.org/) title, such as `fix(csv): keep empty cells`.
5. Open a pull request. CI runs the tests and the build on Node 22 and 24.

## Add a threat intelligence source

The source must have a free API and must only be **read**: never submit an IOC for a new scan.

1. Write its module in `server/src/sources/`. `urlhaus.js` is a good example.
2. Add its host to `server/src/lib/http.js`, and its key to `server/src/config.js` and `server/.env.example`.
3. Add its weight to `server/src/scoring/weights.js` and its name to `server/src/scoring/score.js`.
4. Add its name to `client/src/utils/format.js`.
5. Add one entry to `SOURCES` in `server/src/sources/index.js`.
6. Add saved sample answers in `server/tests/fixtures/` and unit tests. Use made-up `.test` names, not live malicious links.

"The source has no data" must stay *unknown*. It must never count as clean.

## License

By contributing, you agree that your work is released under the [MIT License](LICENSE).
