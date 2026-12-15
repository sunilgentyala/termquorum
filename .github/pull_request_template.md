## What changes

Before:

After:

## How it was tested

- [ ] `cargo fmt --all --check`
- [ ] `cargo clippy --all-targets -- -D warnings`
- [ ] `cargo test`
- [ ] Desktop app: `npm run lint`, `npm run typecheck`, `npm test` in `apps/desktop`
- [ ] Platforms tested by hand (say which):

## Security checklist

- [ ] No credentials, tokens, keys or private host names in code, tests or logs
- [ ] QuorumGuard still fails closed where it did before
- [ ] Host key verification and TLS validation are unchanged
- [ ] Docs and DEVELOPMENT_STATUS.md describe only what is implemented
