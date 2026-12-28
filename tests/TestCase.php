<?php

namespace ShreeSoftech\DBEncryption\Tests;

use ShreeSoftech\DBEncryption\Providers\DBEncryptionServiceProvider;

class TestCase extends \Orchestra\Testbench\TestCase
{
    protected const TEST_APP_KEY = 'base64:2fl+Ktvkfl+Fuz4Qp/A75G2RTiWVA/ZoKZvp6fiiM10=';

    protected const TEST_INDEX_KEY = 'base64:9mN3pQrS7uVwXyZ0123456789abcdefghijklmnopqrstuvwxyz=';

    protected function setUp(): void
    {
        parent::setUp();

        $this->loadMigrationsFrom(__DIR__ . '/database/migrations');
    }

    protected function getPackageProviders($app): array
    {
        return [
            DBEncryptionServiceProvider::class,
        ];
    }

    protected function getEnvironmentSetUp($app): void
    {
        $app['config']->set('app.key', self::TEST_APP_KEY);
        $app['config']->set('database.default', 'testing');
        $app['config']->set('database.connections.testing', [
            'driver' => 'sqlite',
            'database' => ':memory:',
            'prefix' => '',
        ]);

        $app['config']->set('database-encryption.encrypt_key', self::TEST_APP_KEY);
        $app['config']->set('database-encryption.encrypt_method', 'aes-128-ecb');
        $app['config']->set('database-encryption.enable_encryption', true);
        $app['config']->set('database-encryption.version', 1);
        $app['config']->set('database-encryption.index_key', self::TEST_INDEX_KEY);
        $app['config']->set('database-encryption.previous_keys', []);
        $app['config']->set('database-encryption.strict_decryption', false);
        $app['config']->set('database-encryption.case_insensitive_search', true);
    }

    public function createUser(?string $name = 'Jhon Doe', ?string $email = 'jhon@doe.com', string $password = 'abcdef'): TestUser
    {
        return TestUser::factory()->create([
            'name' => $name,
            'email' => $email,
            'password' => $password,
        ]);
    }
}
