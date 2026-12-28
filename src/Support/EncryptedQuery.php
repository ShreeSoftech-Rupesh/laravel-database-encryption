<?php

namespace ShreeSoftech\DBEncryption\Support;

use Illuminate\Database\ConnectionInterface;
use Illuminate\Support\Facades\DB;
use InvalidArgumentException;
use PDO;
use ShreeSoftech\DBEncryption\Encrypter;
use ShreeSoftech\DBEncryption\Exceptions\UnsupportedEncryptedQueryException;
use WeakMap;

class EncryptedQuery
{
    public const SQLITE_FUNCTION = 'db_enc_decrypt';

    /**
     * @var array<int, string>
     */
    private const ALLOWED_OPERATORS = [
        '=',
        '!=',
        '<>',
        '<',
        '<=',
        '>',
        '>=',
        'like',
        'not like',
        'ilike',
        'not ilike',
        'regexp',
        'rlike',
    ];

    /**
     * @var WeakMap<PDO, bool>|null
     */
    private static ?WeakMap $registeredSqliteConnections = null;

    /**
     * Validate a column identifier (supports optional table prefix: "table.column").
     */
    public static function validateColumn(string $column): string
    {
        $column = trim($column);

        if (!preg_match('/^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)?$/', $column)) {
            throw new InvalidArgumentException("Invalid column identifier [{$column}].");
        }

        return $column;
    }

    /**
     * Validate a table identifier (supports optional schema prefix: "schema.table").
     */
    public static function validateTable(string $table): string
    {
        return self::validateColumn($table);
    }

    /**
     * Validate a SQL comparison operator against the allowlist.
     */
    public static function validateOperator(string $operator): string
    {
        $normalized = strtolower(trim(preg_replace('/\s+/', ' ', $operator) ?? ''));

        if (!in_array($normalized, self::ALLOWED_OPERATORS, true)) {
            throw new InvalidArgumentException("Unsupported comparison operator [{$operator}].");
        }

        return strtoupper($normalized);
    }

    /**
     * Validate a SQL sort direction.
     */
    public static function validateDirection(string $direction): string
    {
        $normalized = strtolower(trim($direction));

        if (!in_array($normalized, ['asc', 'desc'], true)) {
            throw new InvalidArgumentException("Invalid sort direction [{$direction}]. Expected 'asc' or 'desc'.");
        }

        return strtoupper($normalized);
    }

    /**
     * Wrap a validated column identifier according to the database driver.
     */
    public static function wrapColumn(string $column, string $driver): string
    {
        $column = self::validateColumn($column);
        $quote = in_array($driver, ['mysql', 'mariadb'], true) ? '`' : '"';

        return implode('.', array_map(
            static fn (string $part): string => "{$quote}{$part}{$quote}",
            explode('.', $column)
        ));
    }

    /**
     * Build a parameterized SQL expression that decrypts an encrypted column (v1).
     *
     * @return array{sql: string, bindings: array<int, mixed>}
     */
    public static function decryptExpression(string $column, ?ConnectionInterface $connection = null): array
    {
        $connection ??= DB::connection();
        $driver = $connection->getDriverName();
        $wrapped = self::wrapColumn($column, $driver);

        return match ($driver) {
            'mysql', 'mariadb' => [
                'sql' => "CONVERT(AES_DECRYPT(FROM_BASE64({$wrapped}), ?) USING utf8mb4)",
                'bindings' => [self::assertDeterministicKey()],
            ],
            'sqlite' => [
                'sql' => self::sqliteDecryptSql($connection, $wrapped),
                'bindings' => [],
            ],
            'pgsql' => [
                'sql' => "convert_from(decrypt(decode({$wrapped}, 'base64'), convert_to(?, 'UTF8'), 'aes-ecb/pad:pkcs'), 'UTF8')",
                'bindings' => [self::assertDeterministicKey()],
            ],
            default => throw new UnsupportedEncryptedQueryException(
                "Database driver [{$driver}] is not supported for SQL-level encrypted queries."
            ),
        };
    }

    /**
     * Build a parameterized comparison clause for an encrypted column (v1).
     *
     * @return array{sql: string, bindings: array<int, mixed>}
     */
    public static function comparisonClause(
        string $column,
        string $operator,
        mixed $value,
        ?ConnectionInterface $connection = null
    ): array {
        $connection ??= DB::connection();
        $driver = $connection->getDriverName();
        $op = self::validateOperator($operator);
        $expr = self::decryptExpression($column, $connection);
        $caseInsensitive = self::isCaseInsensitive();

        if ($driver === 'pgsql' && in_array($op, ['LIKE', 'NOT LIKE'], true) && $caseInsensitive) {
            $op = $op === 'LIKE' ? 'ILIKE' : 'NOT ILIKE';
        }

        $shouldLower = $caseInsensitive
            && is_string($value)
            && in_array($op, ['=', '!=', '<>', 'LIKE', 'NOT LIKE'], true);

        if ($shouldLower) {
            return [
                'sql' => "LOWER({$expr['sql']}) {$op} LOWER(?)",
                'bindings' => [...$expr['bindings'], $value],
            ];
        }

        return [
            'sql' => "{$expr['sql']} {$op} ?",
            'bindings' => [...$expr['bindings'], $value],
        ];
    }

    /**
     * Build a parameterized IN / NOT IN clause for an encrypted column (v1).
     *
     * @param  array<int, mixed>  $values
     * @return array{sql: string, bindings: array<int, mixed>}
     */
    public static function inClause(
        string $column,
        array $values,
        bool $not = false,
        ?ConnectionInterface $connection = null
    ): array {
        $values = array_values($values);

        if ($values === []) {
            return [
                'sql' => $not ? '1 = 1' : '0 = 1',
                'bindings' => [],
            ];
        }

        $connection ??= DB::connection();
        $expr = self::decryptExpression($column, $connection);
        $keyword = $not ? 'NOT IN' : 'IN';
        $caseInsensitive = self::isCaseInsensitive()
            && array_reduce($values, static fn (bool $carry, mixed $v): bool => $carry && is_string($v), true);

        if ($caseInsensitive) {
            $placeholders = implode(', ', array_fill(0, count($values), 'LOWER(?)'));

            return [
                'sql' => "LOWER({$expr['sql']}) {$keyword} ({$placeholders})",
                'bindings' => [...$expr['bindings'], ...$values],
            ];
        }

        $placeholders = implode(', ', array_fill(0, count($values), '?'));

        return [
            'sql' => "{$expr['sql']} {$keyword} ({$placeholders})",
            'bindings' => [...$expr['bindings'], ...$values],
        ];
    }

    /**
     * Build a parameterized ORDER BY expression for an encrypted column (v1).
     *
     * @return array{sql: string, bindings: array<int, mixed>}
     */
    public static function orderByClause(
        string $column,
        string $direction = 'asc',
        ?ConnectionInterface $connection = null
    ): array {
        $connection ??= DB::connection();
        $dir = self::validateDirection($direction);
        $expr = self::decryptExpression($column, $connection);

        if (self::isCaseInsensitive()) {
            return [
                'sql' => "LOWER({$expr['sql']}) {$dir}",
                'bindings' => $expr['bindings'],
            ];
        }

        return [
            'sql' => "{$expr['sql']} {$dir}",
            'bindings' => $expr['bindings'],
        ];
    }

    /**
     * Register the SQLite decryption UDF on the connection if applicable.
     */
    public static function registerSqliteFunction(ConnectionInterface $connection): void
    {
        if ($connection->getDriverName() !== 'sqlite') {
            return;
        }

        $pdo = $connection->getPdo();
        if (!$pdo instanceof PDO) {
            return;
        }

        self::$registeredSqliteConnections ??= new WeakMap();
        if (isset(self::$registeredSqliteConnections[$pdo])) {
            return;
        }

        $flags = defined('PDO::SQLITE_DETERMINISTIC') ? PDO::SQLITE_DETERMINISTIC : 0;

        $pdo->sqliteCreateFunction(
            self::SQLITE_FUNCTION,
            static function (mixed $value): mixed {
                if ($value === null || $value === '') {
                    return $value;
                }

                return Encrypter::decrypt((string) $value);
            },
            1,
            $flags
        );

        self::$registeredSqliteConnections[$pdo] = true;
    }

    /**
     * Check whether v1 SQL-level comparisons should be case-insensitive.
     */
    public static function isCaseInsensitive(): bool
    {
        return (bool) Encrypter::config('case_insensitive_search', true);
    }

    private static function sqliteDecryptSql(ConnectionInterface $connection, string $wrappedColumn): string
    {
        self::registerSqliteFunction($connection);

        return self::SQLITE_FUNCTION . "({$wrappedColumn})";
    }

    private static function assertDeterministicKey(): string
    {
        if (!Encrypter::supportsSqlSearch()) {
            $cipher = Encrypter::getCipher();
            throw new UnsupportedEncryptedQueryException(
                "Cipher [{$cipher}] uses randomized IVs and does not support SQL-level encrypted search."
            );
        }

        return Encrypter::getKey();
    }
}
