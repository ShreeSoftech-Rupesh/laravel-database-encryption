<?php

namespace ShreeSoftech\DBEncryption\Providers;

use Illuminate\Contracts\Debug\ExceptionHandler;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Events\ConnectionEstablished;
use Illuminate\Database\Query\Builder;
use Illuminate\Database\QueryException;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Validator;
use Illuminate\Support\ServiceProvider;
use Illuminate\Validation\Rule;
use ShreeSoftech\DBEncryption\BlindIndexGuard;
use ShreeSoftech\DBEncryption\Console\Commands\DecryptModel;
use ShreeSoftech\DBEncryption\Console\Commands\EncryptModel;
use ShreeSoftech\DBEncryption\Console\Commands\InstallCommand;
use ShreeSoftech\DBEncryption\Console\Commands\MigrateModelToV2;
use ShreeSoftech\DBEncryption\Console\Commands\RotateEncryptionKey;
use ShreeSoftech\DBEncryption\Encrypter;
use ShreeSoftech\DBEncryption\Exceptions\EncryptedQueryException;
use ShreeSoftech\DBEncryption\Rules\ExistsEncrypted;
use ShreeSoftech\DBEncryption\Rules\UniqueEncrypted;
use ShreeSoftech\DBEncryption\Support\EncryptedQuery;

class DBEncryptionServiceProvider extends ServiceProvider
{
    /**
     * Bootstrap the application services.
     */
    public function boot(): void
    {
        $this->bootSqliteSupport();
        $this->bootValidators();
        $this->bootRuleMacros();
        $this->bootExceptionRedaction();

        if ($this->app->runningInConsole()) {
            $this->publishes([
                __DIR__ . '/../Config/config.php' => config_path('database-encryption.php'),
            ], 'database-encryption-config');

            $this->commands([
                InstallCommand::class,
                EncryptModel::class,
                DecryptModel::class,
                MigrateModelToV2::class,
                RotateEncryptionKey::class,
            ]);
        }
    }

    /**
     * Register the application services.
     */
    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__ . '/../Config/config.php', 'database-encryption');
        $this->app->scoped(BlindIndexGuard::class);
    }

    private function bootSqliteSupport(): void
    {
        Event::listen(ConnectionEstablished::class, static function (ConnectionEstablished $event): void {
            EncryptedQuery::registerSqliteFunction($event->connection);
        });

        try {
            $connection = DB::connection();
            EncryptedQuery::registerSqliteFunction($connection);
        } catch (\Throwable) {
            // Connection may not be configured yet during package discovery.
        }
    }

    private function bootExceptionRedaction(): void
    {
        $this->callAfterResolving(ExceptionHandler::class, static function ($handler): void {
            if (method_exists($handler, 'map')) {
                $handler->map(static fn (QueryException $e) => EncryptedQueryException::redact($e));
            }
        });
    }

    private function bootRuleMacros(): void
    {
        if (!Rule::hasMacro('uniqueEncrypted')) {
            Rule::macro('uniqueEncrypted', static function (string $table, ?string $column = null): UniqueEncrypted {
                return UniqueEncrypted::make($table, $column);
            });
        }

        if (!Rule::hasMacro('existsEncrypted')) {
            Rule::macro('existsEncrypted', static function (string $table, ?string $column = null): ExistsEncrypted {
                return ExistsEncrypted::make($table, $column);
            });
        }
    }

    private function bootValidators(): void
    {
        // unique_encrypted:tableOrModel,column[,ignore_id[,filter_column,filter_value]]
        Validator::extend('unique_encrypted', function (string $attribute, mixed $value, array $parameters): bool {
            if ($value === null || $value === '') {
                return true;
            }

            if (!is_scalar($value) || count($parameters) < 2) {
                return false;
            }

            $query = $this->buildValidationQuery((string) $parameters[0], (string) $parameters[1], $value);

            $ignoreId = $parameters[2] ?? '';
            if ($ignoreId !== '' && strtolower((string) $ignoreId) !== 'null') {
                $query->where('id', '!=', $ignoreId);
            }

            if (count($parameters) > 3) {
                $query->where(EncryptedQuery::validateColumn((string) $parameters[3]), $parameters[4] ?? null);
            }

            return !$this->runExists($query);
        });

        // exists_encrypted:tableOrModel,column[,ignore_id] or tableOrModel,column,filter_column,filter_value[,ignore_id]
        Validator::extend('exists_encrypted', function (string $attribute, mixed $value, array $parameters): bool {
            if ($value === null || $value === '') {
                return false;
            }

            if (!is_scalar($value) || count($parameters) < 2) {
                return false;
            }

            $withFilter = count($parameters) > 3;
            $ignoreId = $withFilter ? ($parameters[4] ?? '') : ($parameters[2] ?? '');

            $query = $this->buildValidationQuery((string) $parameters[0], (string) $parameters[1], $value);

            if ($ignoreId !== '' && strtolower((string) $ignoreId) !== 'null') {
                $query->where('id', '!=', $ignoreId);
            }

            if ($withFilter) {
                $query->where(EncryptedQuery::validateColumn((string) $parameters[2]), $parameters[3]);
            }

            return $this->runExists($query);
        });
    }

    private function runExists(Builder $query): bool
    {
        try {
            return $query->exists();
        } catch (QueryException $e) {
            throw EncryptedQueryException::redact($e);
        }
    }

    private function buildValidationQuery(string $tableOrModel, string $column, mixed $value): Builder
    {
        $model = null;
        if (str_contains($tableOrModel, '\\') && class_exists($tableOrModel)) {
            $instance = new $tableOrModel();
            if ($instance instanceof Model) {
                $model = $instance;
            }
        }

        $connection = $model ? $model->getConnection() : DB::connection();
        $table = $model ? $model->getTable() : EncryptedQuery::validateTable($tableOrModel);
        $column = EncryptedQuery::validateColumn($column);
        $query = $connection->table($table);

        $guard = $this->app->make(BlindIndexGuard::class);
        $useV2 = $model
            ? (method_exists($model, 'getEncryptionVersion') && $model->getEncryptionVersion() >= 2)
            : $guard->hasBlindIndex($connection, $table, $column);

        if ($useV2) {
            $guard->assertReady($connection, $table, $column);

            $hash = ($model && method_exists($model, 'blindIndex'))
                ? $model->blindIndex($column, $value)
                : Encrypter::blindIndex($table, $column, Encrypter::normalize($value));

            return $query->where($column . '_bidx', $hash);
        }

        $clause = EncryptedQuery::comparisonClause($column, '=', $value, $connection);

        return $query->whereRaw($clause['sql'], $clause['bindings']);
    }
}
