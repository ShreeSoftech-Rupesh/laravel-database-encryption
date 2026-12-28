<?php

namespace ShreeSoftech\DBEncryption\Rules\Concerns;

use Closure;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Query\Builder;
use Illuminate\Database\QueryException;
use Illuminate\Support\Facades\DB;
use ShreeSoftech\DBEncryption\BlindIndexGuard;
use ShreeSoftech\DBEncryption\Encrypter;
use ShreeSoftech\DBEncryption\Exceptions\EncryptedQueryException;
use ShreeSoftech\DBEncryption\Support\EncryptedQuery;

trait InteractsWithEncryptedTable
{
    protected string $table;

    protected ?string $column = null;

    protected ?string $connection = null;

    protected mixed $ignore = null;

    protected string $idColumn = 'id';

    /**
     * @var array<int, array<string, mixed>|Closure>
     */
    protected array $wheres = [];

    /**
     * @var array<int, Closure>
     */
    protected array $using = [];

    public function __construct(string $table, ?string $column = null)
    {
        $this->table = $table;
        $this->column = $column;
    }

    /**
     * Create a new rule instance fluently.
     */
    public static function make(string $table, ?string $column = null): static
    {
        return new static($table, $column);
    }

    /**
     * Specify the database connection to query.
     */
    public function connection(string $connection): static
    {
        $this->connection = $connection;

        return $this;
    }

    /**
     * Ignore the given record ID (or Eloquent Model instance) during validation.
     */
    public function ignore(mixed $id, ?string $idColumn = null): static
    {
        if ($id instanceof Model) {
            return $this->ignoreModel($id, $idColumn);
        }

        $this->ignore = $id;
        $this->idColumn = $idColumn ?? 'id';

        return $this;
    }

    /**
     * Ignore the given Eloquent Model instance during validation.
     */
    public function ignoreModel(Model $model, ?string $idColumn = null): static
    {
        $this->idColumn = $idColumn ?? $model->getKeyName();
        $this->ignore = $model->{$this->idColumn};

        return $this;
    }

    /**
     * Add a basic WHERE constraint to the query.
     */
    public function where(Closure|string $column, mixed $value = null): static
    {
        if ($column instanceof Closure) {
            $this->wheres[] = $column;

            return $this;
        }

        $this->wheres[] = ['column' => $column, 'operator' => '=', 'value' => $value];

        return $this;
    }

    /**
     * Add a WHERE != constraint to the query.
     */
    public function whereNot(string $column, mixed $value): static
    {
        $this->wheres[] = ['column' => $column, 'operator' => '!=', 'value' => $value];

        return $this;
    }

    /**
     * Add a WHERE NULL constraint to the query.
     */
    public function whereNull(string $column): static
    {
        $this->wheres[] = ['column' => $column, 'type' => 'null'];

        return $this;
    }

    /**
     * Add a WHERE NOT NULL constraint to the query.
     */
    public function whereNotNull(string $column): static
    {
        $this->wheres[] = ['column' => $column, 'type' => 'not_null'];

        return $this;
    }

    /**
     * Customize the underlying query with a callback.
     */
    public function using(Closure $callback): static
    {
        $this->using[] = $callback;

        return $this;
    }

    protected function encryptedRecordExists(string $attribute, mixed $value): bool
    {
        try {
            return $this->buildEncryptedQuery($attribute, $value)->exists();
        } catch (QueryException $e) {
            throw EncryptedQueryException::redact($e);
        }
    }

    protected function buildEncryptedQuery(string $attribute, mixed $value): Builder
    {
        $model = $this->resolveModel($this->table);
        $connection = $this->connection !== null
            ? DB::connection($this->connection)
            : ($model ? $model->getConnection() : DB::connection());

        $table = $model ? $model->getTable() : EncryptedQuery::validateTable($this->table);
        $column = EncryptedQuery::validateColumn($this->column ?? $attribute);

        $guard = app(BlindIndexGuard::class);
        $useV2 = $model
            ? (method_exists($model, 'getEncryptionVersion') && $model->getEncryptionVersion() >= 2)
            : $guard->hasBlindIndex($connection, $table, $column);

        $query = $connection->table($table);

        if ($useV2) {
            $guard->assertReady($connection, $table, $column);

            $hash = ($model && method_exists($model, 'blindIndex'))
                ? $model->blindIndex($column, $value)
                : Encrypter::blindIndex($table, $column, Encrypter::normalize($value));

            $query->where($column . '_bidx', $hash);
        } else {
            $clause = EncryptedQuery::comparisonClause($column, '=', $value, $connection);
            $query->whereRaw($clause['sql'], $clause['bindings']);
        }

        if ($this->ignore !== null && $this->ignore !== '') {
            $query->where(EncryptedQuery::validateColumn($this->idColumn), '!=', $this->ignore);
        }

        foreach ($this->wheres as $where) {
            if ($where instanceof Closure) {
                $query->where($where);
            } elseif (($where['type'] ?? null) === 'null') {
                $query->whereNull($where['column']);
            } elseif (($where['type'] ?? null) === 'not_null') {
                $query->whereNotNull($where['column']);
            } else {
                $query->where($where['column'], $where['operator'], $where['value']);
            }
        }

        foreach ($this->using as $callback) {
            $callback($query);
        }

        return $query;
    }

    private function resolveModel(string $tableOrClass): ?Model
    {
        if (str_contains($tableOrClass, '\\') && class_exists($tableOrClass)) {
            $instance = new $tableOrClass();
            if ($instance instanceof Model) {
                return $instance;
            }
        }

        return null;
    }
}
