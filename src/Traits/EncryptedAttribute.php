<?php

namespace ShreeSoftech\DBEncryption\Traits;

use Illuminate\Contracts\Encryption\DecryptException;
use Illuminate\Database\ConnectionInterface;
use Illuminate\Support\Facades\Crypt;
use ShreeSoftech\DBEncryption\Builders\EncryptionEloquentBuilder;
use ShreeSoftech\DBEncryption\Casts\EncryptedAttributeCast;
use ShreeSoftech\DBEncryption\Encrypter;
use WeakMap;

trait EncryptedAttribute
{
    /**
     * Runtime override to enable or disable encryption on this model class.
     * When null, falls back to config('database-encryption.enable_encryption').
     */
    public static ?bool $enableEncryption = null;

    /**
     * Per-connection cache of whether tables contain an `encrypted` tracking flag column.
     *
     * @var WeakMap<ConnectionInterface, array<string, bool>>|null
     */
    protected static ?WeakMap $encryptedFlagColumns = null;

    /**
     * Keep the commands' `encrypted` flag column synced when saving via Eloquent.
     * Only marks rows as encrypted on update when every loaded encryptable value is rewritten.
     */
    public static function bootEncryptedAttribute(): void
    {
        static::creating(function ($model): void {
            if ($model->isEncryptionEnabled() && $model->hasEncryptedFlagColumn()) {
                $model->attributes['encrypted'] = 1;
            }
        });

        static::updating(function ($model): void {
            if ($model->isEncryptionEnabled() && $model->writesEveryEncryptedValue() && $model->hasEncryptedFlagColumn()) {
                $model->attributes['encrypted'] = 1;
            }
        });
    }

    /**
     * Execute a callback with encryption disabled for this model class.
     *
     * @template TReturn
     *
     * @param  callable(): TReturn  $callback
     * @return TReturn
     */
    public static function withoutEncryption(callable $callback): mixed
    {
        $previous = static::$enableEncryption;
        static::$enableEncryption = false;

        try {
            return $callback();
        } finally {
            static::$enableEncryption = $previous;
        }
    }

    /**
     * Clear the cached `encrypted` flag column metadata.
     */
    public static function flushEncryptedFlagCache(): void
    {
        static::$encryptedFlagColumns = null;
    }

    /**
     * Determine whether encryption is currently active for this model.
     */
    public function isEncryptionEnabled(): bool
    {
        return static::$enableEncryption ?? (bool) Encrypter::config('enable_encryption', true);
    }

    /**
     * Determine whether every encryptable attribute holding a value is rewritten by this save.
     */
    protected function writesEveryEncryptedValue(): bool
    {
        foreach ($this->getEncryptableAttributes() as $key) {
            if (!array_key_exists($key, $this->attributes)) {
                return false;
            }

            $value = $this->attributes[$key];
            if ($value !== null && $value !== '' && !$this->isDirty($key)) {
                return false;
            }
        }

        return true;
    }

    /**
     * Determine whether this model's table has an `encrypted` tracking column.
     */
    protected function hasEncryptedFlagColumn(): bool
    {
        $connection = $this->getConnection();
        static::$encryptedFlagColumns ??= new WeakMap();
        $tables = static::$encryptedFlagColumns[$connection] ?? [];
        $table = $this->getTable();

        if (!isset($tables[$table])) {
            $tables[$table] = $connection->getSchemaBuilder()->hasColumn($table, 'encrypted');
            static::$encryptedFlagColumns[$connection] = $tables;
        }

        return $tables[$table];
    }

    /**
     * Determine whether an attribute is marked as encryptable.
     */
    public function isEncryptable(string $key): bool
    {
        if (!$this->isEncryptionEnabled()) {
            return false;
        }

        return in_array($key, $this->getEncryptableAttributes(), true);
    }

    /**
     * Get all encryptable attribute names from $encryptable and EncryptedAttributeCast casts.
     *
     * @return array<int, string>
     */
    public function getEncryptableAttributes(): array
    {
        $declared = property_exists($this, 'encryptable') && is_array($this->encryptable)
            ? $this->encryptable
            : [];

        $casted = [];
        foreach ($this->getCasts() as $attribute => $cast) {
            if ($cast === EncryptedAttributeCast::class || (is_string($cast) && str_starts_with($cast, EncryptedAttributeCast::class . ':'))) {
                $casted[] = $attribute;
            }
        }

        return array_values(array_unique([...$declared, ...$casted]));
    }

    /**
     * Check whether an attribute is already handled by EncryptedAttributeCast.
     */
    protected function isEncryptedByCast(string $key): bool
    {
        $casts = $this->getCasts();
        if (!isset($casts[$key])) {
            return false;
        }

        $cast = $casts[$key];

        return $cast === EncryptedAttributeCast::class
            || (is_string($cast) && str_starts_with($cast, EncryptedAttributeCast::class . ':'));
    }

    public function getAttribute($key)
    {
        $value = parent::getAttribute($key);

        if (
            is_string($key)
            && !$this->isEncryptedByCast($key)
            && $this->isEncryptable($key)
            && $value !== null
            && $value !== ''
        ) {
            $value = $this->decryptAttribute($value);
        }

        return $value;
    }

    public function setAttribute($key, $value)
    {
        if (
            !is_string($key)
            || $this->isEncryptedByCast($key)
            || !$this->isEncryptable($key)
            || ($value !== null && $value !== '' && !is_scalar($value))
        ) {
            return parent::setAttribute($key, $value);
        }

        foreach ($this->encryptedColumns($key, $value) as $column => $stored) {
            parent::setAttribute($column, $stored);
        }

        return $this;
    }

    public function attributesToArray()
    {
        $attributes = parent::attributesToArray();

        if ($attributes) {
            $isV2 = $this->getEncryptionVersion() >= 2;

            foreach ($this->getEncryptableAttributes() as $key) {
                if (
                    array_key_exists($key, $attributes)
                    && !$this->isEncryptedByCast($key)
                    && $this->isEncryptionEnabled()
                    && $attributes[$key] !== null
                    && $attributes[$key] !== ''
                ) {
                    $attributes[$key] = $this->decryptAttribute($attributes[$key]);
                }

                if ($isV2) {
                    unset($attributes[$key . '_bidx']);
                }
            }
        }

        return $attributes;
    }

    /**
     * Use EncryptionEloquentBuilder for this model.
     *
     * @param  \Illuminate\Database\Query\Builder  $query
     * @return EncryptionEloquentBuilder<static>
     */
    public function newEloquentBuilder($query)
    {
        return new EncryptionEloquentBuilder($query);
    }

    /**
     * Decrypt a single attribute value (v1, or v2 with v1 fallback).
     */
    public function decryptAttribute(mixed $value): mixed
    {
        if ($value === null || $value === '') {
            return $value;
        }

        if ($this->getEncryptionVersion() < 2) {
            return Encrypter::decrypt($value);
        }

        try {
            return Crypt::decryptString((string) $value);
        } catch (DecryptException) {
            // Unmigrated v1 row: read via v1 key; throws if neither decrypts cleanly.
            $decrypted = Encrypter::decryptWithKey((string) $value);
            if ($decrypted !== false) {
                return $decrypted;
            }

            foreach (Encrypter::getPreviousKeys() as $previousKey) {
                $decrypted = Encrypter::decryptWithKey((string) $value, $previousKey);
                if ($decrypted !== false) {
                    return $decrypted;
                }
            }

            throw new DecryptException('Could not decrypt the value.');
        }
    }

    /**
     * Encrypt a single attribute value (v1 or v2).
     */
    public function encryptAttribute(mixed $value): mixed
    {
        if ($value === null || $value === '') {
            return $value;
        }

        return $this->getEncryptionVersion() < 2
            ? Encrypter::encrypt($value)
            : Crypt::encryptString((string) $value);
    }

    /**
     * Get the encryption format version for this model.
     * 1 = legacy OpenSSL (default), 2 = Laravel Crypt + HMAC-SHA256 blind index.
     */
    public function getEncryptionVersion(): int
    {
        return (int) (property_exists($this, 'encryptionVersion')
            ? $this->encryptionVersion
            : Encrypter::config('version', 1));
    }

    /**
     * Columns to store for an encryptable attribute: ciphertext plus `<key>_bidx` in v2.
     *
     * @return array<string, mixed>
     */
    public function encryptedColumns(string $key, mixed $value): array
    {
        $columns = [$key => $this->encryptAttribute($value)];

        if ($this->getEncryptionVersion() >= 2) {
            $columns[$key . '_bidx'] = ($value === null || $value === '')
                ? null
                : $this->blindIndex($key, $value);
        }

        return $columns;
    }

    /**
     * Return the plaintext of $value if it is already ciphertext this model can decrypt,
     * otherwise return $value unchanged.
     *
     * For trusted stored DB values only (e.g. `encryptable:encryptModel`):
     * never call this on user input.
     */
    public function plaintextOf(mixed $value): mixed
    {
        if (!is_string($value) || $value === '') {
            return $value;
        }

        if ($this->getEncryptionVersion() >= 2) {
            try {
                return Crypt::decryptString($value);
            } catch (DecryptException) {
                // Fall through to v1 check.
            }
        }

        if (!Encrypter::isEncrypted($value)) {
            return $value;
        }

        $plain = Encrypter::decrypt($value);

        return is_string($plain) && mb_check_encoding($plain, 'UTF-8') ? $plain : $value;
    }

    /**
     * Compute the domain-separated HMAC-SHA256 blind index for an attribute value.
     */
    public function blindIndex(string $key, mixed $value): string
    {
        return Encrypter::blindIndex($this->getTable(), $key, $this->normalizeForBlindIndex($key, $value));
    }

    /**
     * Normalize a value before computing its blind index.
     * Override for case-sensitive attributes (e.g. API tokens): `return (string) $value;`.
     */
    public function normalizeForBlindIndex(string $key, mixed $value): string
    {
        return Encrypter::normalize($value);
    }
}
