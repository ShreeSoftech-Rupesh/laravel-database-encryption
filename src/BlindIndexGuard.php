<?php

namespace ShreeSoftech\DBEncryption;

use Illuminate\Database\ConnectionInterface;
use ShreeSoftech\DBEncryption\Exceptions\EncryptionMigrationPendingException;

/**
 * Bound as a scoped singleton: schema/readiness results are cached per request or job.
 */
class BlindIndexGuard
{
    /**
     * @var array<string, bool>
     */
    private array $ready = [];

    /**
     * @var array<string, bool>
     */
    private array $hasIndex = [];

    /**
     * Ensure the blind index column exists and every non-empty row has a computed blind index.
     *
     * @throws EncryptionMigrationPendingException
     */
    public function assertReady(ConnectionInterface $connection, string $table, string $column): void
    {
        $id = $this->cacheKey($connection, $table, $column);

        if (isset($this->ready[$id])) {
            return;
        }

        $bidxColumn = $column . '_bidx';

        $pending = !$this->hasBlindIndex($connection, $table, $column)
            || $connection->table($table)
                ->whereNull($bidxColumn)
                ->whereNotNull($column)
                ->where($column, '!=', '')
                ->exists();

        if ($pending) {
            throw new EncryptionMigrationPendingException(
                "Encrypted column [{$table}.{$column}] has no [{$bidxColumn}] column or contains rows without a blind index; "
                . 'v2 lookups would miss them. Run `php artisan encryptable:migrateToV2 <Model>` to finish migration.'
            );
        }

        $this->ready[$id] = true;
    }

    /**
     * Determine whether the table has the `<column>_bidx` blind index column.
     */
    public function hasBlindIndex(ConnectionInterface $connection, string $table, string $column): bool
    {
        $id = $this->cacheKey($connection, $table, $column);

        return $this->hasIndex[$id] ??= $connection->getSchemaBuilder()->hasColumn($table, $column . '_bidx');
    }

    /**
     * Clear cached schema/readiness state (useful after migrations or in long-running workers).
     */
    public function forget(): void
    {
        $this->ready = [];
        $this->hasIndex = [];
    }

    private function cacheKey(ConnectionInterface $connection, string $table, string $column): string
    {
        $name = method_exists($connection, 'getName') ? (string) $connection->getName() : 'default';

        return "{$name}|{$table}|{$column}";
    }
}
