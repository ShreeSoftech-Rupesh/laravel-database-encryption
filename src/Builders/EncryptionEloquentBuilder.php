<?php

namespace ShreeSoftech\DBEncryption\Builders;

use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Query\Expression;
use Illuminate\Support\Str;
use ShreeSoftech\DBEncryption\BlindIndexGuard;
use ShreeSoftech\DBEncryption\Exceptions\UnsupportedEncryptedQueryException;
use ShreeSoftech\DBEncryption\Support\EncryptedQuery;

/**
 * @template TModel of \Illuminate\Database\Eloquent\Model
 *
 * @extends Builder<TModel>
 */
class EncryptionEloquentBuilder extends Builder
{
    /**
     * Add a basic WHERE clause on an encrypted column (v1 SQL decrypt or v2 blind index).
     */
    public function whereEncrypted(string $column, mixed $operator = null, mixed $value = null, string $boolean = 'and'): static
    {
        [$operator, $value] = func_num_args() === 2
            ? ['=', $operator]
            : [$operator, $value];

        if ($value === null && !in_array(strtolower((string) $operator), ['=', '!=', '<>'], true)) {
            $value = $operator;
            $operator = '=';
        }

        if ($this->usesBlindIndex()) {
            $op = EncryptedQuery::validateOperator((string) $operator);

            if (str_contains($op, 'LIKE') || !in_array($op, ['=', '!=', '<>'], true)) {
                throw new UnsupportedEncryptedQueryException(
                    "Operator [{$operator}] is not supported for encryption v2 attributes (blind index supports =, !=, <> only)."
                );
            }

            $column = EncryptedQuery::validateColumn($column);
            app(BlindIndexGuard::class)->assertReady($this->model->getConnection(), $this->model->getTable(), $column);

            return $this->where($column . '_bidx', strtolower($op), $this->model->blindIndex($column, $value), $boolean);
        }

        $clause = EncryptedQuery::comparisonClause($column, (string) $operator, $value, $this->getConnection());

        return $this->whereRaw($clause['sql'], $clause['bindings'], $boolean);
    }

    /**
     * Add an OR WHERE clause on an encrypted column.
     */
    public function orWhereEncrypted(string $column, mixed $operator = null, mixed $value = null): static
    {
        if (func_num_args() === 2) {
            return $this->whereEncrypted($column, '=', $operator, 'or');
        }

        return $this->whereEncrypted($column, $operator, $value, 'or');
    }

    /**
     * Add a WHERE clause requiring ALL given encrypted columns to match.
     *
     * Supports both whereEncryptedAll($columns, $value) and
     * whereEncryptedAll($columns, $operator, $value).
     *
     * @param  array<int, string>  $columns
     */
    public function whereEncryptedAll(array $columns, mixed $operator, mixed $value = null): static
    {
        if (func_num_args() === 2) {
            $value = $operator;
            $operator = '=';
        }

        foreach ($columns as $column) {
            $this->whereEncrypted($column, $operator, $value, 'and');
        }

        return $this;
    }

    /**
     * Add a grouped WHERE clause requiring ANY of the given encrypted columns to match.
     *
     * Supports both whereEncryptedAny($columns, $value) and
     * whereEncryptedAny($columns, $operator, $value).
     *
     * @param  array<int, string>  $columns
     */
    public function whereEncryptedAny(array $columns, mixed $operator, mixed $value = null): static
    {
        if ($columns === []) {
            return $this;
        }

        if (func_num_args() === 2) {
            $value = $operator;
            $operator = '=';
        }

        return $this->where(function (EncryptionEloquentBuilder $query) use ($columns, $operator, $value): void {
            foreach (array_values($columns) as $index => $column) {
                $boolean = $index === 0 ? 'and' : 'or';
                $query->whereEncrypted($column, $operator, $value, $boolean);
            }
        });
    }

    /**
     * Add a WHERE IN clause on an encrypted column (v1 SQL decrypt or v2 blind index).
     *
     * @param  array<int, mixed>  $values
     */
    public function whereEncryptedIn(string $column, array $values, string $boolean = 'and', bool $not = false): static
    {
        if ($this->usesBlindIndex()) {
            $column = EncryptedQuery::validateColumn($column);
            app(BlindIndexGuard::class)->assertReady($this->model->getConnection(), $this->model->getTable(), $column);

            $hashes = array_map(
                fn (mixed $value): string => $this->model->blindIndex($column, $value),
                array_values($values)
            );

            return $this->whereIn($column . '_bidx', $hashes, $boolean, $not);
        }

        $clause = EncryptedQuery::inClause($column, $values, $not, $this->getConnection());

        return $this->whereRaw($clause['sql'], $clause['bindings'], $boolean);
    }

    /**
     * Add an OR WHERE IN clause on an encrypted column.
     *
     * @param  array<int, mixed>  $values
     */
    public function orWhereEncryptedIn(string $column, array $values): static
    {
        return $this->whereEncryptedIn($column, $values, 'or');
    }

    /**
     * Add a WHERE NOT IN clause on an encrypted column.
     *
     * @param  array<int, mixed>  $values
     */
    public function whereEncryptedNotIn(string $column, array $values, string $boolean = 'and'): static
    {
        return $this->whereEncryptedIn($column, $values, $boolean, true);
    }

    /**
     * Add an OR WHERE NOT IN clause on an encrypted column.
     *
     * @param  array<int, mixed>  $values
     */
    public function orWhereEncryptedNotIn(string $column, array $values): static
    {
        return $this->whereEncryptedIn($column, $values, 'or', true);
    }

    /**
     * Add a LIKE / NOT LIKE clause on an encrypted column (v1 deterministic ciphers only).
     */
    public function whereEncryptedLike(string $column, string $value, string $boolean = 'and', bool $not = false): static
    {
        return $this->whereEncrypted($column, $not ? 'not like' : 'like', $value, $boolean);
    }

    /**
     * Add an OR LIKE clause on an encrypted column (v1 deterministic ciphers only).
     */
    public function orWhereEncryptedLike(string $column, string $value): static
    {
        return $this->whereEncryptedLike($column, $value, 'or');
    }

    /**
     * Order query results by an encrypted column (v1 deterministic ciphers only).
     */
    public function orderByEncrypted(string $column, string $direction = 'asc'): static
    {
        if ($this->usesBlindIndex()) {
            throw new UnsupportedEncryptedQueryException(
                'orderByEncrypted() is not supported for encryption v2 attributes.'
            );
        }

        $clause = EncryptedQuery::orderByClause($column, $direction, $this->getConnection());

        return $this->orderByRaw($clause['sql'], $clause['bindings']);
    }

    /**
     * Get a collection with the values of a given column, decrypting encryptable values and keys (v1 and v2).
     * Note: value() already resolves through Model::getAttribute().
     */
    public function pluck($column, $key = null)
    {
        $results = parent::pluck($column, $key);

        $decryptValues = $this->isEncryptableColumn($column);
        $decryptKeys = $key !== null && $this->isEncryptableColumn($key);

        if (!$decryptValues && !$decryptKeys) {
            return $results;
        }

        return $results->mapWithKeys(function ($value, $resultKey) use ($decryptValues, $decryptKeys) {
            $newKey = ($decryptKeys && $resultKey !== null && $resultKey !== '')
                ? $this->model->decryptAttribute($resultKey)
                : $resultKey;

            $newValue = ($decryptValues && $value !== null && $value !== '')
                ? $this->model->decryptAttribute($value)
                : $value;

            return [$newKey => $newValue];
        });
    }

    private function usesBlindIndex(): bool
    {
        return method_exists($this->model, 'getEncryptionVersion') && $this->model->getEncryptionVersion() >= 2;
    }

    private function isEncryptableColumn(mixed $column): bool
    {
        if (!method_exists($this->model, 'isEncryptable')) {
            return false;
        }

        $name = $column instanceof Expression
            ? (string) $column->getValue($this->getGrammar())
            : (string) $column;

        $name = Str::after($name, $this->model->getTable() . '.');

        return $this->model->isEncryptable($name);
    }
}
