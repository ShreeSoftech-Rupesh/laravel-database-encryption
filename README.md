# Laravel Database Encryption

Automatic attribute-level database encryption and decryption for Laravel Eloquent models — modernized for **Laravel 10, 11, 12, and 13** (**PHP 8.2–8.5**), incorporating upstream **v2.0–v3.0** security hardening and blind-index encryption plus multi-driver and fluent Laravel enhancements.

> Forked from [elgiborsolution/laravel-database-encryption](https://github.com/elgiborsolution/laravel-database-encryption).

## What's Inside

- **Encryption v2 (Recommended)**: Opt-in Laravel `Crypt` (authenticated AES-256-CBC/GCM with native `APP_PREVIOUS_KEYS` rotation) paired with domain-separated **HMAC-SHA256 blind index** columns (`<column>_bidx`) so exact-match queries work fast on **any** database.
- **Encryption v1 (Legacy Compatible)**: Default deterministic OpenSSL `aes-128-ecb` format kept for existing databases, plus optional randomized-IV ciphers (`aes-256-cbc`, `aes-256-gcm`) and `DB_ENCRYPTION_PREVIOUS_KEYS` / `APP_PREVIOUS_KEYS` rotation.
- **Multi-Driver v1 Search**: Works out of the box on **MySQL / MariaDB**, **SQLite** (auto-registered deterministic PDO UDF), and **PostgreSQL** (`pgcrypto`).
- **Fail-Closed & Key-Leak Safe**:
  - Strict identifier, operator, and direction allow-lists + bound parameters everywhere.
  - `EncryptedQueryException` redacts encryption keys from `QueryException` messages automatically.
  - `BlindIndexGuard` fails closed with `EncryptionMigrationPendingException` when a v2 column has unmigrated rows.
  - `UnsupportedEncryptedQueryException` prevents invalid `LIKE` / `ORDER BY` queries on v2 blind indexes or randomized-IV ciphers.
  - Non-scalar (array) input is safely rejected in validation rules.
  - Missing encryption key throws `EncryptException`.
- **Native Eloquent Cast & Trait**: Use `EncryptedAttribute` trait, `EncryptedAttributeCast` (`Model::casts()`), or both together without double-encryption.
- **Rich Eloquent Query Builder**: `whereEncrypted`, `orWhereEncrypted`, `whereEncryptedAll`, `whereEncryptedAny` (properly grouped), `whereEncryptedIn` / `NotIn`, `orWhereEncryptedIn` / `NotIn`, `whereEncryptedLike` / `orWhereEncryptedLike`, `orderByEncrypted`, plus automatic decryption on `pluck()` (values & keys) and `value()`.
- **Modern Validation Rules**: Fluent `UniqueEncrypted` / `ExistsEncrypted` classes (`Rule::uniqueEncrypted()` / `Rule::existsEncrypted()`) and legacy string rules (`unique_encrypted`, `exists_encrypted`) — accepting **either a table name or a model class**.
- **Idempotent Commands with `--connection`**: `database-encryption:install`, `encryptable:encryptModel`, `encryptable:decryptModel`, `encryptable:migrateToV2`, and `encryptable:rotateKey`.

## Requirements

| Dependency | Version |
| :--- | :--- |
| PHP | `^8.2` (tested on PHP 8.5) |
| Laravel | `10.x`, `11.x`, `12.x`, `13.x` |
| PHP Extension | `ext-openssl` |

### Database Driver Support

| Driver | Encryption v2 (Blind Index) | Encryption v1 (SQL Decrypt) | Notes |
| :--- | :---: | :---: | :--- |
| **MySQL / MariaDB** | Yes | Yes | v1 uses `AES_DECRYPT(FROM_BASE64(...), ?)` |
| **SQLite** | Yes | Yes | v1 registers deterministic `db_enc_decrypt` PDO UDF |
| **PostgreSQL** | Yes | Yes | v1 requires `CREATE EXTENSION pgcrypto;` |
| **SQL Server / Others** | Yes | No | v2 blind indexes work on every SQL database |

> **Schema Requirement:** Encrypted ciphertext is longer than plain text. Use `TEXT` or `LONGTEXT` columns for encrypted fields. For v2 blind indexes, add a nullable indexed `string('<column>_bidx', 64)` column (or let `encryptable:migrateToV2` add it).

## Installation

```bash
composer require shreesoftech-rupesh/laravel-database-encryption
```

The service provider is auto-discovered by Laravel. Run the installer to publish `config/database-encryption.php` and generate a blind-index key suggestion:

```bash
php artisan database-encryption:install
# or publish manually:
php artisan vendor:publish --tag=database-encryption-config
```

## Configuration

`config/database-encryption.php`:

```env
DB_ENCRYPTION_ENABLED=true

# 1 = legacy OpenSSL (default for backward compatibility)
# 2 = Laravel Crypt + HMAC-SHA256 blind index (recommended)
DB_ENCRYPTION_VERSION=1

# Required for v2: must be >= 32 bytes and differ from APP_KEY & encrypt_key
# Generate with: php artisan key:generate --show
DB_ENCRYPTION_INDEX_KEY=

# v1 options
DB_ENCRYPTION_METHOD=aes-128-ecb
DB_ENCRYPTION_KEY=                # defaults to APP_KEY
DB_ENCRYPTION_PREVIOUS_KEYS=      # falls back to APP_PREVIOUS_KEYS
DB_ENCRYPTION_STRICT_DECRYPTION=false
DB_ENCRYPTION_CASE_INSENSITIVE=true
```

> **Legacy Config Note:** The primary config key is `database-encryption` (`config/database-encryption.php`), matching upstream v3.0. If an older `config/laravelDatabaseEncryption.php` file is still present, this package falls back to its values so a custom `encrypt_key` is never silently replaced with `APP_KEY`. See [UPGRADE.md](UPGRADE.md).

## Usage

### Encryption v1 (Trait)

```php
use Illuminate\Database\Eloquent\Model;
use ShreeSoftech\DBEncryption\Traits\EncryptedAttribute;

class User extends Model
{
    use EncryptedAttribute;

    protected $fillable = ['first_name', 'last_name', 'email'];

    protected $encryptable = ['first_name', 'last_name', 'email'];
}
```

### Encryption v2 (Laravel Crypt + Blind Index — Recommended)

1. Set `DB_ENCRYPTION_VERSION=2` (globally) or `protected int $encryptionVersion = 2;` (per model).
2. Set a dedicated `DB_ENCRYPTION_INDEX_KEY` (at least 32 bytes, different from `APP_KEY` and `DB_ENCRYPTION_KEY`).
3. Add `<column>_bidx` columns to your table:

```php
Schema::table('users', function (Blueprint $table) {
    $table->text('email')->nullable()->change();
    $table->string('email_bidx', 64)->nullable()->index();
});
```

```php
use Illuminate\Database\Eloquent\Model;
use ShreeSoftech\DBEncryption\Encrypter;
use ShreeSoftech\DBEncryption\Traits\EncryptedAttribute;

class User extends Model
{
    use EncryptedAttribute;

    protected int $encryptionVersion = 2;

    protected $fillable = ['email', 'api_token'];

    protected $encryptable = ['email', 'api_token'];

    // Optional: override normalization for case-sensitive fields
    public function normalizeForBlindIndex(string $key, mixed $value): string
    {
        return $key === 'api_token' ? (string) $value : Encrypter::normalize($value);
    }
}
```

- Blind indexes are domain-separated per `table.column` (`HMAC-SHA256("{$table}.{$column}\0{$normalized}", $indexKey)`), so identical values across columns produce different hashes.
- `*_bidx` columns are automatically omitted from `toArray()` / JSON responses.
- `v2` models transparently fall back to reading unmigrated `v1` rows, while `v2` lookups fail closed with `EncryptionMigrationPendingException` until all non-empty rows have blind indexes.

### Native Eloquent Cast (Laravel 11–13)

```php
use Illuminate\Database\Eloquent\Model;
use ShreeSoftech\DBEncryption\Casts\EncryptedAttributeCast;
use ShreeSoftech\DBEncryption\Traits\EncryptedAttribute;

class User extends Model
{
    use EncryptedAttribute;

    protected $fillable = ['email', 'name'];

    protected function casts(): array
    {
        return [
            'email' => EncryptedAttributeCast::class,
            'name' => EncryptedAttributeCast::class,
        ];
    }
}
```

When combined with `EncryptedAttribute`, attributes cast to `EncryptedAttributeCast` are encrypted/decrypted once (no double-encryption) and still work with commands and encrypted queries.

### Temporarily Disabling Encryption

```php
User::withoutEncryption(function () {
    User::create([
        'name' => 'Legacy Plaintext',
        'email' => 'legacy@example.com',
    ]);
});
```

If the table has an `encrypted` tracking flag column, Eloquent automatically sets `encrypted = 1` on `creating` and on `updating` **only when every loaded encryptable attribute with a value is rewritten encrypted** — so partial updates won't trick `encryptable:encryptModel` into skipping unencrypted columns.

## Querying Encrypted Fields

```php
// Exact equality & inequality (v1 and v2)
User::whereEncrypted('email', 'john@example.com')->first();
User::whereEncrypted('email', '!=', 'blocked@example.com')->get();
User::whereEncrypted('first_name', 'john')->orWhereEncrypted('last_name', 'Doe')->get();

// IN / NOT IN (v1 and v2)
User::whereEncryptedIn('email', ['john@example.com', 'jane@example.com'])->get();
User::whereEncryptedNotIn('name', ['Blocked User'])->get();

// ALL / ANY (whereEncryptedAny wraps OR clauses in parentheses)
User::whereEncryptedAll(['first_name', 'last_name'], 'John')->get();
User::where('active', true)
    ->whereEncryptedAny(['first_name', 'email'], 'john@example.com')
    ->get();

// LIKE & ORDER BY (v1 deterministic ciphers only; throws UnsupportedEncryptedQueryException on v2)
User::whereEncryptedLike('email', '%@example.com')->get();
User::orderByEncrypted('first_name', 'asc')->get();

// value() and pluck() automatically decrypt encryptable columns & keys (v1 and v2)
$email = User::whereEncrypted('name', 'John')->value('email');
$emails = User::pluck('email');
$map = User::pluck('email', 'name');
```

## Validation Rules

Both **table names** and **model classes** are accepted. Use the **model class** form on v2 models to respect per-model `$encryptionVersion` and custom `normalizeForBlindIndex()`. Non-scalar (array) input fails validation cleanly.

### Fluent Rule Classes / Macros (Recommended)

```php
use App\Models\User;
use Illuminate\Validation\Rule;
use ShreeSoftech\DBEncryption\Rules\ExistsEncrypted;
use ShreeSoftech\DBEncryption\Rules\UniqueEncrypted;

$request->validate([
    'email' => [
        'required',
        'email',
        Rule::uniqueEncrypted(User::class, 'email')->ignore($user),
    ],
    'username' => [
        UniqueEncrypted::make('users', 'username')
            ->where('tenant_id', $tenantId)
            ->whereNull('deleted_at'),
    ],
    'invited_email' => [
        'required',
        Rule::existsEncrypted(User::class, 'email')->where('active', true),
    ],
    'contact_email' => [
        ExistsEncrypted::make('contacts', 'email')->whereNot('archived', true),
    ],
]);
```

### Legacy String Rules

```php
// Unique: unique_encrypted:tableOrModel,column[,ignore_id[,filter_column,filter_value]]
validator(['email' => 'foo@bar.com'], ['email' => 'unique_encrypted:users,email']);
validator(['email' => 'foo@bar.com'], ['email' => "unique_encrypted:" . User::class . ",email,{$user->id}"]);

// Exists: exists_encrypted:tableOrModel,column[,ignore_id]
//     or: exists_encrypted:tableOrModel,column,filter_column,filter_value[,ignore_id]
validator(['email' => 'foo@bar.com'], ['email' => 'exists_encrypted:users,email']);
validator(['email' => 'foo@bar.com'], ['email' => 'exists_encrypted:users,email,active,1']);
```

## Migrating Existing v1 Data to v2

1. Set `protected int $encryptionVersion = 2;` on your model (or `DB_ENCRYPTION_VERSION=2`).
2. Configure `DB_ENCRYPTION_INDEX_KEY` (32+ bytes, distinct from `APP_KEY` and `encrypt_key`).
3. Run the idempotent, resumable migration command:

```bash
php artisan encryptable:migrateToV2 'App\Models\User' --dry-run
php artisan encryptable:migrateToV2 'App\Models\User' --chunk=200
```

## Artisan Commands

| Command | Description |
| :--- | :--- |
| `database-encryption:install {--force}` | Publish `config/database-encryption.php` and print setup steps |
| `encryptable:encryptModel {model}` | Encrypt unencrypted rows (idempotent: never double-encrypts existing ciphertext) |
| `encryptable:decryptModel {model}` | Decrypt encrypted rows back to plaintext |
| `encryptable:migrateToV2 {model}` | Add `<column>_bidx` columns, re-encrypt v1 → v2 `Crypt`, and backfill blind indexes |
| `encryptable:rotateKey {model}` | Re-encrypt v1 rows from previous keys (`APP_PREVIOUS_KEYS` / `--from-key=`) to the current key |

Common options: `--chunk=100` (`200` on `migrateToV2`), `--connection=<name>`, `--dry-run`, and `--without-flag` (on `encryptModel` / `decryptModel`).

## Key Rotation

- **v2 (Laravel `Crypt`)**: Rotate `APP_KEY` and keep old keys in `APP_PREVIOUS_KEYS` — Laravel handles decryption fallback automatically.
- **v1 (OpenSSL)**: Move the old key into `DB_ENCRYPTION_PREVIOUS_KEYS` (or `APP_PREVIOUS_KEYS`), set the new key, then run:

```bash
php artisan encryptable:rotateKey 'App\Models\User' --dry-run
php artisan encryptable:rotateKey 'App\Models\User' --chunk=250
```

## Encrypter Helpers

```php
use ShreeSoftech\DBEncryption\Encrypter;

$encrypted = Encrypter::encrypt('secret');
$decrypted = Encrypter::decrypt($encrypted);
$isEncrypted = Encrypter::isEncrypted($encrypted);
$rotated = Encrypter::reencrypt($encrypted, $oldKey, $newKey);
$bidx = Encrypter::blindIndex('users', 'email', Encrypter::normalize('John@Example.com'));
```

## Security Notice

- The default v1 `aes-128-ecb` format is deterministic (equal plaintexts produce equal ciphertexts) so MySQL / PostgreSQL SQL-level searches can work. For sensitive production fields, **opt into encryption v2** (`DB_ENCRYPTION_VERSION=2` with Laravel `Crypt` + dedicated `DB_ENCRYPTION_INDEX_KEY`), or use a v1 randomized-IV cipher (`DB_ENCRYPTION_METHOD=aes-256-gcm`) if you do not need SQL searching.
- All keys are bound as SQL parameters and redacted from `QueryException` messages by `EncryptedQueryException`.
- Never pass user-supplied input to `$model->plaintextOf($value)` — it is strictly for trusted stored database values inside `encryptModel`.

## Testing

Runs on SQLite `:memory:` with zero external database setup:

```bash
composer test
```

## Changelog & Upgrade Guide

- [CHANGELOG.md](CHANGELOG.md)
- [UPGRADE.md](UPGRADE.md)

## Credits

Inspired by:
- [elgiborsolution/laravel-database-encryption](https://github.com/elgiborsolution/laravel-database-encryption)
- [austinheap/laravel-database-encryption](https://github.com/austinheap/laravel-database-encryption)
- [magros/laravel-model-encryption](https://github.com/magros/laravel-model-encryption)
- [DustApplication/laravel-database-model-encryption](https://github.com/DustApplication/laravel-database-model-encryption.git)

## License

The MIT License (MIT).
