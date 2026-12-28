<?php

namespace ShreeSoftech\DBEncryption\Exceptions;

use RuntimeException;

/**
 * Thrown when an unsupported query (e.g. LIKE or ORDER BY) is executed on an
 * encryption v2 blind-index attribute or a randomized-IV cipher.
 */
class UnsupportedEncryptedQueryException extends RuntimeException
{
}
