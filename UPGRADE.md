# Upgrade Guide

## Upgrading to 3.0

Stored v1 ciphertext, key derivation, and behavior remain 100% backward-compatible.

### Requirements

- PHP `^8.2` (tested on PHP 8.5)
- Laravel `10.x`, `11.x`, `12.x`, or `13.x`

### Config File & Publish Tag

The primary config file and key have been renamed to match upstream v3.0:

```diff
- config/laravelDatabaseEncryption.php
+ config/database-encryption.php
```

```diff
- config('laravelDatabaseEncryption.encrypt_key')
+ config('database-encryption.encrypt_key')
```

```diff
- php artisan vendor:publish --tag=config
+ php artisan vendor:publish --tag=database-encryption-config
+ # or: php artisan database-encryption:install
```

While upgrading, `Encrypter::config()` continues to fall back to `laravelDatabaseEncryption.*` if present so a custom `encrypt_key` is never silently replaced with `APP_KEY`. Once you move your config file and update your code, remove `config/laravelDatabaseEncryption.php` and run `php artisan config:clear`.

### Notable Behavioral Fixes

- The `EncryptedAttribute` trait no longer overrides `__construct()`, so `new Model([...])` and other trait initializers work normally.
- Missing encryption keys now throw `Illuminate\Contracts\Encryption\EncryptException`.
- `whereEncrypted` / `orWhereEncrypted` / `orderByEncrypted` allow-list columns, operators, and sort directions and bind keys/values as parameters.
- `unique_encrypted` / `exists_encrypted` reject non-scalar (array) input cleanly.
- `pluck()` automatically decrypts encryptable values and keys (both v1 and v2).

### Optional: Opting into Encryption v2

1. Generate and set a dedicated blind-index key (32+ bytes, distinct from `APP_KEY` and `DB_ENCRYPTION_KEY`):
   ```env
   DB_ENCRYPTION_VERSION=2
   DB_ENCRYPTION_INDEX_KEY=base64:...
   ```
2. Run the idempotent migration command on each model:
   ```bash
   php artisan encryptable:migrateToV2 'App\Models\User' --dry-run
   php artisan encryptable:migrateToV2 'App\Models\User' --chunk=200
   ```
