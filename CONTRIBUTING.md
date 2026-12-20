# Contributing to `rizkymiff/gatekeeper`

Thanks for taking the time to contribute. Keep changes focused, tested, and aligned with the library's core goals.

## Requirements

- PHP 8.2 or higher (with `ext-openssl` and `ext-sodium` for full verifier test coverage)
- Composer 2

## Local Setup

```bash
git clone https://github.com/rizkymiff/gatekeeper.git
cd gatekeeper
composer install
```

Run the full check suite before opening a pull request:

```bash
composer validate --strict
vendor/bin/phpunit
vendor/bin/phpstan analyse
```

## Guidelines

- **Zero runtime dependencies:** Do not add packages to `require` in `composer.json`. Framework bridges must remain optional and thin.
- **PHP 8.2+ compatibility:** Avoid syntax or functions that require PHP 8.3+.
- **Static analysis:** All changes in `src/` and `tests/` must pass PHPStan at Level 9 without new `@phpstan-ignore` suppressions unless unavoidable and explained.
- **Tests required:** Every bug fix must include a regression test that fails without the fix. New features must include focused unit or bridge tests.
- **Backward compatibility:** Do not introduce breaking changes to public classes, interfaces, or method signatures on `1.x`.
- **Small, focused PRs:** Keep each pull request scoped to a single bug fix or feature.

## Commit Messages

Follow [Conventional Commits](https://www.conventionalcommits.org/) with a short, imperative subject line (72 characters or fewer):

```text
<type>(<optional scope>): <short summary>
```

Allowed types: `feat`, `fix`, `refactor`, `test`, `docs`, `ci`, `chore`.

Examples:
- `fix(hmac): reject empty signature headers before decoding`
- `feat(laravel): support custom replay key resolver in config`
- `docs: clarify failover resend flow in README`

Keep commit messages self-contained: explain *what* changed and *why* when context is not obvious from the diff.

## Submitting a Pull Request

1. Fork the repository and create a branch from `main`.
2. Make your changes and run the local check suite above.
3. Open a pull request against `main` and fill out the PR template.
4. Ensure all CI checks (`PHP 8.2 lowest` and `PHP 8.2 / 8.3 / 8.4 stable`) pass.

## Security Issues

Do not report security vulnerabilities in public issues or pull requests. Follow the private reporting process in [`.github/SECURITY.md`](.github/SECURITY.md).
