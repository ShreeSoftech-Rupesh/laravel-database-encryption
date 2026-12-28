<?php

namespace ShreeSoftech\DBEncryption;

use Illuminate\Contracts\Encryption\DecryptException;
use Illuminate\Contracts\Encryption\EncryptException;
use InvalidArgumentException;

class Encrypter
{
    private const PAYLOAD_PREFIX = 'enc:v2:';

    /**
     * Read a configuration option from `database-encryption.*`, falling back to
     * the legacy `laravelDatabaseEncryption.*` key so existing apps never silently
     * swap a custom key for APP_KEY.
     */
    public static function config(string $key, mixed $default = null): mixed
    {
        $value = config("database-encryption.{$key}");
        if ($value !== null) {
            return $value;
        }

        $legacy = config("laravelDatabaseEncryption.{$key}");
        if ($legacy !== null) {
            return $legacy;
        }

        return $default;
    }

    /**
     * Encrypt a value using the configured v1 cipher and key.
     */
    public static function encrypt(mixed $value, ?string $key = null): mixed
    {
        if ($value === null || $value === '') {
            return $value;
        }

        if (!is_scalar($value)) {
            throw new InvalidArgumentException('Encrypted attribute values must be scalar.');
        }

        $plainText = (string) $value;
        $cipher = self::getCipher();
        $derivedKey = self::getKey($key);
        $ivLength = self::getIvLength($cipher);

        if ($ivLength === 0) {
            $encrypted = openssl_encrypt($plainText, $cipher, $derivedKey, 0, '');

            if ($encrypted === false) {
                throw new EncryptException('Could not encrypt the value.');
            }

            return $encrypted;
        }

        $iv = random_bytes($ivLength);
        $tag = '';
        $isAead = self::isAeadCipher($cipher);

        $encrypted = $isAead
            ? openssl_encrypt($plainText, $cipher, $derivedKey, 0, $iv, $tag)
            : openssl_encrypt($plainText, $cipher, $derivedKey, 0, $iv);

        if ($encrypted === false) {
            throw new EncryptException('Could not encrypt the value.');
        }

        $payload = [
            'iv' => base64_encode($iv),
            'value' => $encrypted,
        ];

        if ($isAead) {
            $payload['tag'] = base64_encode($tag);
        }

        return self::PAYLOAD_PREFIX . base64_encode((string) json_encode($payload, JSON_THROW_ON_ERROR));
    }

    /**
     * Decrypt a v1 value using the configured key, falling back to previous keys.
     * Throws DecryptException when `strict_decryption` is enabled and decryption fails.
     */
    public static function decrypt(mixed $value, ?string $key = null): mixed
    {
        if ($value === null || $value === '' || !is_string($value)) {
            return $value;
        }

        if ($key !== null) {
            $decrypted = self::decryptWithKey($value, $key);
            if ($decrypted !== false) {
                return $decrypted;
            }

            return self::handleDecryptionFailure($value);
        }

        $decrypted = self::decryptWithKey($value);
        if ($decrypted !== false) {
            return $decrypted;
        }

        foreach (self::getPreviousKeys() as $previousKey) {
            $decrypted = self::decryptWithKey($value, $previousKey);
            if ($decrypted !== false) {
                return $decrypted;
            }
        }

        return self::handleDecryptionFailure($value);
    }

    /**
     * Strictly decrypt a value, returning false when decryption fails.
     */
    public static function decryptWithKey(string $value, ?string $key = null): string|false
    {
        $cipher = self::getCipher();
        $derivedKey = self::getKey($key);

        if (str_starts_with($value, self::PAYLOAD_PREFIX)) {
            $decoded = base64_decode(substr($value, strlen(self::PAYLOAD_PREFIX)), true);
            if ($decoded === false) {
                return false;
            }

            $payload = json_decode($decoded, true);
            if (!is_array($payload) || !isset($payload['iv'], $payload['value'])) {
                return false;
            }

            $iv = base64_decode((string) $payload['iv'], true);
            if ($iv === false) {
                return false;
            }

            if (self::isAeadCipher($cipher)) {
                $tag = isset($payload['tag']) ? base64_decode((string) $payload['tag'], true) : false;
                if ($tag === false) {
                    return false;
                }

                return openssl_decrypt((string) $payload['value'], $cipher, $derivedKey, 0, $iv, $tag);
            }

            return openssl_decrypt((string) $payload['value'], $cipher, $derivedKey, 0, $iv);
        }

        if (self::getIvLength($cipher) > 0) {
            return false;
        }

        return openssl_decrypt($value, $cipher, $derivedKey, 0, '');
    }

    /**
     * Re-encrypt a value from an old key (or current/previous keys) to a new key (or current key).
     */
    public static function reencrypt(mixed $value, ?string $oldKey = null, ?string $newKey = null): mixed
    {
        if ($value === null || $value === '' || !is_string($value)) {
            return $value;
        }

        $decrypted = false;

        if ($oldKey !== null) {
            $decrypted = self::decryptWithKey($value, $oldKey);
        } else {
            foreach (self::getPreviousKeys() as $previousKey) {
                $decrypted = self::decryptWithKey($value, $previousKey);
                if ($decrypted !== false) {
                    break;
                }
            }

            if ($decrypted === false) {
                $decrypted = self::decryptWithKey($value);
            }
        }

        if ($decrypted === false) {
            return $value;
        }

        return self::encrypt($decrypted, $newKey);
    }

    /**
     * Determine if a value can be decrypted with the current key or any previous key.
     */
    public static function isEncrypted(mixed $value, ?string $key = null): bool
    {
        if (!is_string($value) || $value === '') {
            return false;
        }

        if ($key !== null) {
            return self::decryptWithKey($value, $key) !== false;
        }

        if (self::decryptWithKey($value) !== false) {
            return true;
        }

        foreach (self::getPreviousKeys() as $previousKey) {
            if (self::decryptWithKey($value, $previousKey) !== false) {
                return true;
            }
        }

        return false;
    }

    /**
     * Derive the encryption key matching the configured cipher length.
     *
     * @throws EncryptException when no encryption key is configured
     */
    public static function getKey(?string $key = null): string
    {
        $rawKey = $key ?? self::config('encrypt_key') ?? config('app.key');

        if ($rawKey === null || $rawKey === '') {
            throw new EncryptException('No encryption key configured (database-encryption.encrypt_key / APP_KEY).');
        }

        return substr(hash('sha256', (string) $rawKey), 0, self::getKeyLength());
    }

    /**
     * Compute a domain-separated v2 HMAC-SHA256 blind index for `table.column`.
     */
    public static function blindIndex(string $table, string $column, string $normalized): string
    {
        return hash_hmac('sha256', "{$table}.{$column}\0{$normalized}", self::getIndexKey());
    }

    /**
     * Retrieve and validate the v2 blind index key.
     *
     * @throws EncryptException
     */
    public static function getIndexKey(): string
    {
        $raw = (string) (self::config('index_key') ?? '');
        $key = self::decodeKey($raw);

        if (strlen($key) < 32) {
            throw new EncryptException(
                'Encryption v2 requires database-encryption.index_key (DB_ENCRYPTION_INDEX_KEY) of at least 32 bytes.'
            );
        }

        $otherKeys = [
            config('app.key'),
            self::config('encrypt_key'),
        ];

        foreach ($otherKeys as $other) {
            if ($other !== null && $other !== '' && ($raw === $other || $key === self::decodeKey((string) $other))) {
                throw new EncryptException('DB_ENCRYPTION_INDEX_KEY must differ from APP_KEY and encrypt_key.');
            }
        }

        return $key;
    }

    /**
     * Default blind index normalization: trimmed and lowercased.
     * Models may override `normalizeForBlindIndex()` for case-sensitive attributes.
     */
    public static function normalize(mixed $value): string
    {
        return mb_strtolower(trim((string) $value));
    }

    /**
     * Get the configured v1 encryption cipher method.
     */
    public static function getCipher(): string
    {
        return strtolower((string) self::config('encrypt_method', 'aes-128-ecb'));
    }

    /**
     * Get the derived key length for a cipher.
     */
    public static function getKeyLength(?string $cipher = null): int
    {
        $cipher = strtolower($cipher ?? self::getCipher());

        if (str_contains($cipher, '256')) {
            return 32;
        }

        if (str_contains($cipher, '192')) {
            return 24;
        }

        return 16;
    }

    /**
     * Determine whether the v1 cipher supports deterministic SQL-level searching.
     */
    public static function supportsSqlSearch(?string $cipher = null): bool
    {
        $cipher = strtolower($cipher ?? self::getCipher());

        return self::getIvLength($cipher) === 0;
    }

    /**
     * Retrieve configured previous keys for v1 key rotation.
     * Falls back to Laravel's `app.previous_keys` (Laravel 11+).
     *
     * @return array<int, string>
     */
    public static function getPreviousKeys(): array
    {
        $keys = self::config('previous_keys', []);

        if (is_string($keys)) {
            $keys = explode(',', $keys);
        }

        $keys = array_values(array_filter(array_map('trim', (array) $keys), fn ($k) => $k !== ''));

        if ($keys === []) {
            $appKeys = config('app.previous_keys', []);
            if (is_string($appKeys)) {
                $appKeys = explode(',', $appKeys);
            }
            $keys = array_values(array_filter(array_map('trim', (array) $appKeys), fn ($k) => $k !== ''));
        }

        return array_values(array_unique($keys));
    }

    private static function handleDecryptionFailure(string $value): string
    {
        if ((bool) self::config('strict_decryption', false)) {
            throw new DecryptException('Could not decrypt the value.');
        }

        return $value;
    }

    private static function decodeKey(string $key): string
    {
        if (str_starts_with($key, 'base64:')) {
            $decoded = base64_decode(substr($key, 7), true);

            return $decoded === false ? '' : $decoded;
        }

        return $key;
    }

    private static function getIvLength(string $cipher): int
    {
        $length = openssl_cipher_iv_length($cipher);

        if ($length === false) {
            throw new InvalidArgumentException("Unsupported encryption cipher [{$cipher}].");
        }

        return $length;
    }

    private static function isAeadCipher(string $cipher): bool
    {
        return str_contains($cipher, '-gcm') || str_contains($cipher, '-ccm');
    }
}
