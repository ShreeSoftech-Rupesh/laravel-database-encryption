<?php

namespace ShreeSoftech\DBEncryption\Exceptions;

use Illuminate\Database\QueryException;
use RuntimeException;
use ShreeSoftech\DBEncryption\Encrypter;

/**
 * A QueryException whose message has had encryption keys removed.
 * The original exception is intentionally NOT attached as "previous"
 * because its message (and underlying PDO message) can contain the key.
 */
class EncryptedQueryException extends RuntimeException
{
    /**
     * Return a redacted copy when the exception message contains a key, otherwise the original exception.
     */
    public static function redact(QueryException $e): QueryException|self
    {
        $message = $e->getMessage();
        $secrets = [];

        try {
            $secrets[] = Encrypter::getKey();
        } catch (\Throwable) {
            // No v1 key configured.
        }

        $rawKey = config('database-encryption.encrypt_key', config('laravelDatabaseEncryption.encrypt_key'));
        if (is_string($rawKey) && $rawKey !== '') {
            $secrets[] = $rawKey;
        }

        $indexKey = config('database-encryption.index_key');
        if (is_string($indexKey) && $indexKey !== '') {
            $secrets[] = $indexKey;
        }

        $redacted = $message;
        foreach (array_unique($secrets) as $secret) {
            if ($secret !== '' && str_contains($redacted, $secret)) {
                $redacted = str_replace($secret, '[redacted]', $redacted);
            }
        }

        if ($redacted === $message) {
            return $e;
        }

        return new self($redacted, (int) $e->getCode());
    }
}
