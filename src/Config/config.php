<?php

return [
    /*
    |--------------------------------------------------------------------------
    | Enable Encryption
    |--------------------------------------------------------------------------
    |
    | Globally enable or disable automatic encryption and decryption for
    | attributes defined on models using EncryptedAttribute or the cast.
    |
    */
    'enable_encryption' => env('DB_ENCRYPTION_ENABLED', true),

    /*
    |--------------------------------------------------------------------------
    | Encryption Version
    |--------------------------------------------------------------------------
    |
    | Default format for models that do not declare `protected $encryptionVersion`:
    |   1 = Legacy AES-128-ECB (default, deterministic SQL searching via MySQL /
    |       SQLite UDF / PostgreSQL pgcrypto). Kept for backward compatibility.
    |   2 = Laravel Crypt (authenticated AES-256-CBC/GCM with APP_KEY &
    |       APP_PREVIOUS_KEYS) + HMAC-SHA256 `<column>_bidx` blind indexes.
    |       Recommended for new tables and models.
    |
    */
    'version' => (int) env('DB_ENCRYPTION_VERSION', 1),

    /*
    |--------------------------------------------------------------------------
    | Blind Index Key (v2 Only)
    |--------------------------------------------------------------------------
    |
    | Secret used to compute HMAC-SHA256 `<column>_bidx` blind indexes.
    | Must be at least 32 bytes ("base64:..." format supported) and must differ
    | from APP_KEY and encrypt_key. Changing this invalidates all blind indexes.
    |
    */
    'index_key' => env('DB_ENCRYPTION_INDEX_KEY'),

    /*
    |--------------------------------------------------------------------------
    | Encryption Method / Cipher (v1 Only)
    |--------------------------------------------------------------------------
    |
    | Default is "aes-128-ecb" for backward compatibility and deterministic
    | SQL-level searching. Randomized-IV ciphers (e.g. "aes-256-gcm") are
    | also supported when SQL-level searching is not required.
    |
    */
    'encrypt_method' => env('DB_ENCRYPTION_METHOD', 'aes-128-ecb'),

    /*
    |--------------------------------------------------------------------------
    | Encryption Key (v1 Only)
    |--------------------------------------------------------------------------
    |
    | The primary key used to derive the v1 encryption secret. Defaults to APP_KEY.
    |
    */
    'encrypt_key' => env('DB_ENCRYPTION_KEY', env('APP_KEY')),

    /*
    |--------------------------------------------------------------------------
    | Previous Encryption Keys (v1 Key Rotation)
    |--------------------------------------------------------------------------
    |
    | Comma-separated previous keys used as fallbacks when decrypting v1 values.
    | If empty, falls back to config('app.previous_keys') (Laravel 11+).
    |
    */
    'previous_keys' => array_filter(array_map(
        'trim',
        explode(',', (string) env('DB_ENCRYPTION_PREVIOUS_KEYS', ''))
    )),

    /*
    |--------------------------------------------------------------------------
    | Strict Decryption (v1 Only)
    |--------------------------------------------------------------------------
    |
    | When true, v1 decrypt() throws DecryptException if decryption fails
    | (instead of returning the raw value). v2 always fails closed and throws.
    |
    */
    'strict_decryption' => env('DB_ENCRYPTION_STRICT_DECRYPTION', false),

    /*
    |--------------------------------------------------------------------------
    | Case-Insensitive Search
    |--------------------------------------------------------------------------
    |
    | When enabled, v1 SQL-level encrypted comparisons and sorting are
    | case-insensitive across MySQL, SQLite, and PostgreSQL.
    |
    */
    'case_insensitive_search' => env('DB_ENCRYPTION_CASE_INSENSITIVE', true),
];
