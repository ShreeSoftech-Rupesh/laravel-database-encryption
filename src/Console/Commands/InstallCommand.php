<?php

namespace ShreeSoftech\DBEncryption\Console\Commands;

use Illuminate\Console\Command;

class InstallCommand extends Command
{
    protected $signature = 'database-encryption:install
        {--force : Overwrite an existing config/database-encryption.php file}';

    protected $description = 'Install Laravel Database Encryption configuration and display setup guidance';

    public function handle(): int
    {
        $this->call('vendor:publish', [
            '--tag' => 'database-encryption-config',
            '--force' => (bool) $this->option('force'),
        ]);

        if (config('laravelDatabaseEncryption') !== null) {
            $this->warn('Legacy config `config/laravelDatabaseEncryption.php` detected.');
            $this->line('Copy your custom values into `config/database-encryption.php`, remove the old file, and run `php artisan config:clear`.');
        }

        $this->newLine();
        $this->info('Laravel Database Encryption installed.');
        $this->line('Next steps:');
        $this->line('  1. Add the `EncryptedAttribute` trait (or `EncryptedAttributeCast`) to your models.');
        $this->line('  2. For recommended v2 encryption (Laravel Crypt + blind indexes), set:');
        $this->line('       DB_ENCRYPTION_VERSION=2');
        $this->line('       DB_ENCRYPTION_INDEX_KEY=base64:' . base64_encode(random_bytes(32)));
        $this->line('  3. Run `php artisan encryptable:migrateToV2 "App\\Models\\User"` for existing v1 tables.');

        return self::SUCCESS;
    }
}
