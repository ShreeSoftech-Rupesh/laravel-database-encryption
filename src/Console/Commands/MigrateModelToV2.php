<?php

namespace ShreeSoftech\DBEncryption\Console\Commands;

use Illuminate\Console\Command;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Schema\Blueprint;
use InvalidArgumentException;
use ShreeSoftech\DBEncryption\BlindIndexGuard;

/**
 * Re-encrypts a model's encryptable columns from v1 (AES-128-ECB) to v2 (Laravel Crypt)
 * and populates `<column>_bidx` blind index columns. Idempotent and resumable.
 */
class MigrateModelToV2 extends Command
{
    protected $signature = 'encryptable:migrateToV2
        {model : The fully qualified Eloquent model class name}
        {--chunk=200 : Number of records to process per chunk}
        {--connection= : Database connection (defaults to the model\'s connection)}
        {--dry-run : Preview how many records would be migrated without modifying schema or data}';

    protected $description = 'Migrate a model\'s encrypted columns to encryption v2 (Laravel Crypt + blind index)';

    public function handle(): int
    {
        $class = (string) $this->argument('model');

        try {
            $model = $this->guardClass($class);
        } catch (InvalidArgumentException $e) {
            $this->error($e->getMessage());

            return self::FAILURE;
        }

        if ($model->getEncryptionVersion() < 2) {
            $this->error("Set `protected \$encryptionVersion = 2;` on {$class} or set DB_ENCRYPTION_VERSION=2 first.");

            return self::FAILURE;
        }

        $attributes = $model->getEncryptableAttributes();
        if ($attributes === []) {
            $this->warn('No encryptable attributes found on this model.');

            return self::SUCCESS;
        }

        $table = $model->getTable();
        $pkId = $model->getKeyName();
        $chunkSize = max(1, (int) $this->option('chunk'));
        $dryRun = (bool) $this->option('dry-run');
        $connection = $model->getConnection();
        $schema = $connection->getSchemaBuilder();

        $missing = array_values(array_filter(
            $attributes,
            static fn (string $attribute): bool => !$schema->hasColumn($table, $attribute . '_bidx')
        ));

        if ($dryRun) {
            if ($missing !== []) {
                $this->info('Dry run: would add blind index column(s): ' . implode(', ', array_map(fn ($a) => $a . '_bidx', $missing)));
                $total = $connection->table($table)->count();
                $this->info("Dry run: up to {$total} record(s) would be scanned and migrated.");

                return self::SUCCESS;
            }
        } elseif ($missing !== []) {
            $this->comment('Adding blind index column(s): ' . implode(', ', $missing));
            $schema->table($table, function (Blueprint $blueprint) use ($missing): void {
                foreach ($missing as $attribute) {
                    $blueprint->string($attribute . '_bidx', 64)->nullable()->index();
                }
            });
            app(BlindIndexGuard::class)->forget();
        }

        $pending = static fn () => $connection->table($table)->where(function ($query) use ($attributes): void {
            foreach ($attributes as $attribute) {
                $query->orWhere(static function ($sub) use ($attribute): void {
                    $sub->whereNull($attribute . '_bidx')
                        ->whereNotNull($attribute)
                        ->where($attribute, '!=', '');
                });
            }
        });

        $total = $pending()->count();

        if ($total === 0) {
            $this->info('No records require migration to v2.');

            return self::SUCCESS;
        }

        if ($dryRun) {
            $this->info("Dry run: {$total} record(s) would be migrated to v2.");

            return self::SUCCESS;
        }

        $this->comment("{$total} record(s) will be migrated to v2");
        $bar = $this->output->createProgressBar($total);
        $bar->setFormat('%current%/%max% [%bar%] %percent:3s%% %elapsed:6s%/%estimated:-6s% %memory:6s%');

        $migrated = 0;

        $pending()
            ->orderBy($pkId, 'asc')
            ->chunkById($chunkSize, function ($rows) use ($model, $attributes, $connection, $table, $pkId, $bar, &$migrated): void {
                foreach ($rows as $row) {
                    $updates = [];

                    foreach ($attributes as $attribute) {
                        $raw = $row->{$attribute} ?? null;
                        if ($raw === null || $raw === '') {
                            continue;
                        }

                        // Reads v2 or falls back to v1 and throws DecryptException if neither succeeds.
                        $plain = $model->decryptAttribute($raw);
                        $updates += $model->encryptedColumns($attribute, $plain);
                    }

                    if ($updates !== []) {
                        $connection->table($table)->where($pkId, $row->{$pkId})->update($updates);
                        $migrated++;
                    }

                    $bar->advance();
                }
            }, $pkId);

        $bar->finish();
        $this->newLine();
        app(BlindIndexGuard::class)->forget();
        $this->info("Finished migration to encryption v2 ({$migrated} record(s) updated).");

        return self::SUCCESS;
    }

    private function guardClass(string $class): Model
    {
        if (!class_exists($class)) {
            throw new InvalidArgumentException("Class {$class} does not exist.");
        }

        $model = new $class();

        if (!$model instanceof Model) {
            throw new InvalidArgumentException("Class {$class} must extend Illuminate\\Database\\Eloquent\\Model.");
        }

        if (!method_exists($model, 'getEncryptionVersion') || !method_exists($model, 'getEncryptableAttributes')) {
            throw new InvalidArgumentException("Class {$class} must use the EncryptedAttribute trait.");
        }

        if ($connection = $this->option('connection')) {
            $model->setConnection((string) $connection);
        }

        return $model;
    }
}
