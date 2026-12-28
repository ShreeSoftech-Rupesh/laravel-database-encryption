<?php

namespace ShreeSoftech\DBEncryption\Console\Commands;

use Illuminate\Console\Command;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Schema\Blueprint;
use InvalidArgumentException;

class EncryptModel extends Command
{
    /**
     * The name and signature of the console command.
     *
     * @var string
     */
    protected $signature = 'encryptable:encryptModel
        {model : The fully qualified Eloquent model class name}
        {--chunk=100 : Number of records to process per chunk}
        {--connection= : Database connection (defaults to the model\'s connection)}
        {--dry-run : Preview how many records would be encrypted without modifying data}
        {--without-flag : Do not create or rely on the "encrypted" tracking column}';

    /**
     * The console command description.
     *
     * @var string
     */
    protected $description = 'Encrypt existing unencrypted rows for an Eloquent model';

    /**
     * @var array<int, string>
     */
    private array $attributes = [];

    private Model $model;

    public function handle(): int
    {
        try {
            $this->model = $this->guardClass((string) $this->argument('model'));
        } catch (InvalidArgumentException $e) {
            $this->error($e->getMessage());

            return self::FAILURE;
        }

        $this->attributes = $this->model->getEncryptableAttributes();
        if ($this->attributes === []) {
            $this->warn('No encryptable attributes found on this model.');

            return self::SUCCESS;
        }

        $connection = $this->model->getConnection();
        $schema = $connection->getSchemaBuilder();
        $table = $this->model->getTable();
        $pkId = $this->model->getKeyName();
        $chunkSize = max(1, (int) $this->option('chunk'));
        $dryRun = (bool) $this->option('dry-run');
        $withoutFlag = (bool) $this->option('without-flag');

        if (!$withoutFlag && !$dryRun) {
            $this->validateHasEncryptedColumn($this->model);
        }

        $previousState = $this->model::$enableEncryption;
        $this->model::$enableEncryption = false;

        try {
            $query = $this->model->newQuery();
            if (!$withoutFlag && $schema->hasColumn($table, 'encrypted')) {
                $query->where('encrypted', 0);
            }

            $total = $query->count();

            if ($total === 0) {
                $this->info('No records require encryption.');

                return self::SUCCESS;
            }

            if ($dryRun) {
                $this->info("Dry run: {$total} record(s) would be encrypted.");

                return self::SUCCESS;
            }

            $this->comment("{$total} record(s) will be encrypted");
            $bar = $this->output->createProgressBar($total);
            $bar->setFormat('%current%/%max% [%bar%] %percent:3s%% %elapsed:6s%/%estimated:-6s% %memory:6s%');

            $processed = 0;

            (clone $query)->orderBy($pkId, 'asc')
                ->chunkById($chunkSize, function ($records) use ($connection, $table, $bar, $pkId, $withoutFlag, &$processed): void {
                    foreach ($records as $record) {
                        $attributes = $this->getEncryptedAttributes($record, !$withoutFlag);

                        if ($attributes !== []) {
                            $connection->table($table)->where($pkId, $record->{$pkId})->update($attributes);
                            $processed++;
                        }

                        $bar->advance();
                    }
                }, $pkId);

            $bar->finish();
            $this->newLine();
            $this->info("Finished encryption ({$processed} record(s) updated).");

            return self::SUCCESS;
        } finally {
            $this->model::$enableEncryption = $previousState;
        }
    }

    /**
     * @return array<string, mixed>
     */
    private function getEncryptedAttributes(Model $record, bool $withFlag): array
    {
        $encryptedFields = $withFlag ? ['encrypted' => 1] : [];

        foreach ($this->attributes as $attribute) {
            $raw = $record->getRawOriginal($attribute);

            if ($raw === null || $raw === '') {
                continue;
            }

            // Rows written by Eloquent before the flag was maintained are already ciphertext:
            // keep their plaintext so they are never double-encrypted (and v2 fills `_bidx`).
            $plain = $this->model->plaintextOf($raw);

            if (!$withFlag && $plain !== $raw) {
                continue;
            }

            $encryptedFields += $this->model->encryptedColumns($attribute, $plain);
        }

        return $encryptedFields;
    }

    private function validateHasEncryptedColumn(Model $model): void
    {
        $table = $model->getTable();
        $schema = $model->getConnection()->getSchemaBuilder();

        if (!$schema->hasColumn($table, 'encrypted')) {
            $this->comment('Creating encrypted column');
            $schema->table($table, function (Blueprint $table): void {
                $table->tinyInteger('encrypted')->default(0);
            });
            $model::flushEncryptedFlagCache();
        }
    }

    public function guardClass(string $class): Model
    {
        if (!class_exists($class)) {
            throw new InvalidArgumentException("Class {$class} does not exist.");
        }

        $model = new $class();

        if (!$model instanceof Model) {
            throw new InvalidArgumentException("Class {$class} must extend Illuminate\\Database\\Eloquent\\Model.");
        }

        if (!method_exists($model, 'getEncryptableAttributes')) {
            throw new InvalidArgumentException("Class {$class} must use the EncryptedAttribute trait.");
        }

        if ($connection = $this->option('connection')) {
            $model->setConnection((string) $connection);
        }

        return $model;
    }
}
