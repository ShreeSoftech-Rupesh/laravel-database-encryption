<?php

namespace ShreeSoftech\DBEncryption\Exceptions;

use RuntimeException;

/**
 * Thrown when a v2 blind-index query runs while a column is missing its `_bidx` column
 * or still contains non-empty rows without a blind index.
 */
class EncryptionMigrationPendingException extends RuntimeException
{
}
