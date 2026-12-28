<?php

namespace ShreeSoftech\DBEncryption\Console\Commands;

use Illuminate\Console\Command;
use Illuminate\Database\Eloquent\Model;
use InvalidArgumentException;
use ShreeSoftech\DBEncryption\Encrypter;

class RotateEncryptionKey extends Command
{
    /**
     * The name and signature of the console command.
     *
     * @var string
     */
    protected $signature = 'encryptable:rotateKey
        {model : The fully qualified Eloquent model class name}
        {--from-key= : Specific previous key to decrypt from (defaults to configured previous_keys / app.previous_keys)}
        {--chunk=100 : Number of records to process per chunk}
        {--connection= : Database connection (defaults to the model\'s connection)}
        {--dry-run : Preview how many records would be rotated without modifying data}';

    /**
     * The console command description.
     *
     * @var string
     */
    protected $description = 'Re-encrypt model attributes from previous key(s) to the current encryption key';

    public function handle(): int
    {
        $class = (string) $this->argument('model');

        try {
            $model = $this->guardClass($class);
        } catch (InvalidArgumentException $e) {
            $this->error($e->getMessage());

            return self::FAILURE;
        }

        $attributes = $model->getEncryptableAttributes();
        if ($attributes === []) {
            $this->warn('No encryptable attributes found on this model.');

            return self::SUCCESS;
        }

        $fromKey = $this->option('from-key');
        $sourceKeys = $fromKey !== null && $fromKey !== ''
            ? [(string) $fromKey]
            : Encrypter::getPreviousKeys();

        if ($sourceKeys === []) {
            $this->error('No previous keys found. Set DB_ENCRYPTION_PREVIOUS_KEYS, APP_PREVIOUS_KEYS, or pass --from-key=.');

            return self::FAILURE;
        }

        $connection = $model->getConnection();
        $table = $model->getTable();
        $pkId = $model->getKeyName();
        $chunkSize = max(1, (int) $this->option('chunk'));
        $dryRun = (bool) $this->option('dry-run');

        $previousState = $model::$enableEncryption;
        $model::$enableEncryption = false;

        try {
            $total = $model->newQuery()->count();
            if ($total === 0) {
                $this->info('No records found.');

                return self::SUCCESS;
            }

            $this->comment("Scanning {$total} record(s) for key rotation");
            $bar = $this->output->createProgressBar($total);
            $bar->setFormat('%current%/%max% [%bar%] %percent:3s%% %elapsed:6s%/%estimated:-6s% %memory:6s%');

            $rotated = 0;

            $model->newQuery()
                ->orderBy($pkId, 'asc')
                ->chunkById($chunkSize, function ($records) use ($model, $attributes, $sourceKeys, $connection, $table, $pkId, $dryRun, $bar, &$rotated): void {
                    foreach ($records as $record) {
                        $updates = [];

                        foreach ($attributes as $attribute) {
                            $raw = $record->getRawOriginal($attribute);
                            if (!is_string($raw) || $raw === '') {
                                continue;
                            }

                            $decrypted = $this->decryptFromSourceKeys($raw, $sourceKeys);
                            if ($decrypted === false) {
                                continue;
                            }

                            $reencrypted = $model->getEncryptionVersion() >= 2
                                ? $model->encryptAttribute($decrypted)
                                : Encrypter::encrypt($decrypted);

                            if ($reencrypted !== $raw) {
                                $updates[$attribute] = $reencrypted;
                            }
                        }

                        if ($updates !== []) {
                            if (!$dryRun) {
                                $connection->table($table)->where($pkId, $record->{$pkId})->update($updates);
                            }
                            $rotated++;
                        }

                        $bar->advance();
                    }
                }, $pkId);

            $bar->finish();
            $this->newLine();

            if ($dryRun) {
                $this->info("Dry run: {$rotated} record(s) would be rotated.");
            } else {
                $this->info("Finished key rotation ({$rotated} record(s) updated).");
            }

            return self::SUCCESS;
        } finally {
            $model::$enableEncryption = $previousState;
        }
    }

    /**
     * @param  array<int, string>  $sourceKeys
     */
    private function decryptFromSourceKeys(string $value, array $sourceKeys): string|false
    {
        foreach ($sourceKeys as $key) {
            $decrypted = Encrypter::decryptWithKey($value, $key);
            if ($decrypted !== false) {
                return $decrypted;
            }
        }

        return false;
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

        if (!method_exists($model, 'getEncryptableAttributes')) {
            throw new InvalidArgumentException("Class {$class} must use the EncryptedAttribute trait.");
        }

        if ($connection = $this->option('connection')) {
            $model->setConnection((string) $connection);
        }

        return $model;
    }
}
