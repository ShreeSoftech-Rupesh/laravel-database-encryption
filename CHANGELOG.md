# Changelog

All notable changes to this package are documented in this file.

## [3.0.0] - 2026-12-28

Synced with upstream `elgiborsolution/laravel-database-encryption` v2.0.0–v3.0.0 features and hardened for Laravel 10–13 / PHP 8.2–8.5.

### Added
- **Encryption v2** (`DB_ENCRYPTION_VERSION=2` / `protected int $encryptionVersion = 2;`):
  - Authenticated encryption using Laravel `Crypt` (`APP_KEY` + native `APP_PREVIOUS_KEYS` rotation).
  - Domain-separated HMAC-SHA256 `<column>_bidx` blind indexes with dedicated `DB_ENCRYPTION_INDEX_KEY` validation (>= 32 bytes, must differ from `APP_KEY` and `encrypt_key`).
  - `normalizeForBlindIndex()` hook for case-sensitive fields.
  - `BlindIndexGuard` scoped singleton that fails closed with `EncryptionMigrationPendingException` when blind indexes are missing/pending.
  - Automatic hiding of `*_bidx` columns in `attributesToArray()`.
- **Artisan commands**:
  - `database-encryption:install {--force}`
  - `encryptable:migrateToV2 {model} {--chunk=200} {--connection=} {--dry-run}`
  - `encryptable:rotateKey {model} {--from-key=} {--chunk=100} {--connection=} {--dry-run}`
  - `--chunk`, `--connection`, `--dry-run`, and `--without-flag` options on `encryptModel` and `decryptModel`.
- **Fluent validation rules & macros**: `UniqueEncrypted`, `ExistsEncrypted`, `Rule::uniqueEncrypted()`, `Rule::existsEncrypted()`, accepting either table names or model classes.
- **Native Eloquent Cast**: `EncryptedAttributeCast` for Laravel 11–13 `casts()` (v1 and v2 compatible, no double-encryption with trait).
- **Multi-driver v1 search**: MySQL/MariaDB, SQLite (auto-registered deterministic PDO UDF), and PostgreSQL (`pgcrypto`).
- **Expanded query builder**: `whereEncryptedIn` / `NotIn`, `orWhereEncryptedIn` / `NotIn`, `whereEncryptedLike` / `orWhereEncryptedLike`, grouped `whereEncryptedAny`, 2-arg `whereEncryptedAll` / `whereEncryptedAny`, and `pluck()` decryption for values and keys (v1 and v2).
- **Exceptions & key-leak protection**: `EncryptedQueryException` (redacts keys from `QueryException` messages and drops `$previous`), `EncryptionMigrationPendingException`, and `UnsupportedEncryptedQueryException`.
- **Scoped helper**: `Model::withoutEncryption(fn () => ...)`.
- **v1 key rotation & randomized-IV ciphers**: `DB_ENCRYPTION_PREVIOUS_KEYS` / `app.previous_keys` fallback, `Encrypter::isEncrypted()` / `reencrypt()`, and optional `aes-256-cbc` / `aes-256-gcm` support.
- **GitHub Actions CI**, `UPGRADE.md`, and comprehensive test suite (PHPUnit 13 / Orchestra Testbench 11).

### Security
- Eliminated SQL injection across `EncryptionEloquentBuilder`, `unique_encrypted`, and `exists_encrypted` via identifier/operator/direction allow-lists and bound parameters.
- Passed encryption keys as query bindings and redacted them from `QueryException` messages.
- Rejected non-scalar (array) input in validation rules.
- Refused missing encryption keys (throws `EncryptException`).
- Prevented double-encryption in `encryptable:encryptModel` via `plaintextOf()` and only updated `encrypted = 1` when Eloquent writes every loaded encryptable value.

### Changed
- Primary config key/file is now `database-encryption` (`config/database-encryption.php`) published under tag `database-encryption-config`. Legacy `laravelDatabaseEncryption.*` values continue to be read safely as fallback so custom keys are never silently replaced by `APP_KEY`.
- Requires PHP `^8.2` and Laravel `10.x–13.x`.
