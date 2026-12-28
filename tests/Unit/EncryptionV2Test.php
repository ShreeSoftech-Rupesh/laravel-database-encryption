<?php

namespace ShreeSoftech\DBEncryption\Tests\Unit;

use Illuminate\Contracts\Encryption\DecryptException;
use Illuminate\Contracts\Encryption\EncryptException;
use Illuminate\Database\QueryException;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Facades\Validator;
use Illuminate\Validation\Rule;
use PHPUnit\Framework\Attributes\Test;
use ShreeSoftech\DBEncryption\BlindIndexGuard;
use ShreeSoftech\DBEncryption\Encrypter;
use ShreeSoftech\DBEncryption\Exceptions\EncryptedQueryException;
use ShreeSoftech\DBEncryption\Exceptions\EncryptionMigrationPendingException;
use ShreeSoftech\DBEncryption\Exceptions\UnsupportedEncryptedQueryException;
use ShreeSoftech\DBEncryption\Rules\ExistsEncrypted;
use ShreeSoftech\DBEncryption\Rules\UniqueEncrypted;
use ShreeSoftech\DBEncryption\Tests\TestCase;
use ShreeSoftech\DBEncryption\Tests\TestUser;
use ShreeSoftech\DBEncryption\Tests\TestUserV2;

class EncryptionV2Test extends TestCase
{
    use RefreshDatabase;

    #[Test]
    public function it_encrypts_with_laravel_crypt_and_hides_blind_index_columns(): void
    {
        $user = TestUserV2::create([
            'name' => 'same@value.com',
            'email' => 'same@value.com',
            'token' => 'AbC123',
        ]);

        $raw = DB::table('test_users_v2')->where('id', $user->id)->first();

        // Ciphertext uses Laravel Crypt (different from deterministic v1)
        $this->assertEquals('same@value.com', Crypt::decryptString($raw->email));
        $this->assertNotEquals(Encrypter::encrypt('same@value.com'), $raw->email);

        // Domain separation: equal values in different columns produce distinct blind indexes
        $this->assertNotEmpty($raw->name_bidx);
        $this->assertNotEmpty($raw->email_bidx);
        $this->assertNotEquals($raw->name_bidx, $raw->email_bidx);

        // Model reads & toArray() hide *_bidx columns
        $loaded = $user->fresh();
        $this->assertEquals('same@value.com', $loaded->email);
        $this->assertEquals('AbC123', $loaded->token);

        $array = $loaded->toArray();
        $this->assertArrayHasKey('email', $array);
        $this->assertArrayNotHasKey('email_bidx', $array);
        $this->assertArrayNotHasKey('name_bidx', $array);
        $this->assertArrayNotHasKey('token_bidx', $array);
    }

    #[Test]
    public function it_supports_blind_index_queries_custom_normalization_and_pluck(): void
    {
        TestUserV2::create(['name' => 'Alice', 'email' => 'alice@example.com', 'token' => 'TokEnA']);
        TestUserV2::create(['name' => 'Bob', 'email' => 'bob@example.com', 'token' => 'tokena']);

        // Default normalization is case-insensitive
        $this->assertNotNull(TestUserV2::whereEncrypted('email', 'ALICE@EXAMPLE.COM')->first());
        $this->assertCount(1, TestUserV2::whereEncrypted('email', '!=', 'alice@example.com')->get());
        $this->assertCount(2, TestUserV2::whereEncryptedIn('name', ['alice', 'bob'])->get());
        $this->assertCount(1, TestUserV2::whereEncryptedNotIn('name', ['alice'])->get());
        $this->assertCount(1, TestUserV2::whereEncryptedAny(['name', 'email'], 'bob@example.com')->get());

        // Custom normalizeForBlindIndex() keeps `token` case-sensitive
        $this->assertCount(1, TestUserV2::whereEncrypted('token', 'TokEnA')->get());
        $this->assertEquals('Alice', TestUserV2::whereEncrypted('token', 'TokEnA')->value('name'));
        $this->assertEquals(
            ['Alice' => 'alice@example.com'],
            TestUserV2::whereEncrypted('token', 'TokEnA')->pluck('email', 'name')->all()
        );
    }

    #[Test]
    public function it_rejects_like_and_order_by_on_v2_attributes(): void
    {
        TestUserV2::create(['name' => 'Alice', 'email' => 'alice@example.com']);

        try {
            TestUserV2::whereEncryptedLike('email', '%alice%')->get();
            $this->fail('Expected UnsupportedEncryptedQueryException for LIKE on v2.');
        } catch (UnsupportedEncryptedQueryException) {
            $this->addToAssertionCount(1);
        }

        $this->expectException(UnsupportedEncryptedQueryException::class);
        TestUserV2::orderByEncrypted('name')->get();
    }

    #[Test]
    public function it_validates_v2_rules_using_model_class_and_table_and_rejects_arrays(): void
    {
        $user = TestUserV2::create(['name' => 'Alice', 'email' => 'alice@example.com', 'token' => 'CaseSensitive']);

        // String rules (model class and table name forms)
        $this->assertTrue(Validator::make(['email' => 'ALICE@example.com'], ['email' => 'unique_encrypted:' . TestUserV2::class . ',email'])->fails());
        $this->assertFalse(Validator::make(['email' => 'alice@example.com'], ['email' => 'unique_encrypted:' . TestUserV2::class . ",email,{$user->id}"])->fails());
        $this->assertFalse(Validator::make(['email' => 'alice@example.com'], ['email' => 'exists_encrypted:test_users_v2,email'])->fails());

        // Custom case-sensitive token works with model-class rule form
        $this->assertFalse(Validator::make(['token' => 'CaseSensitive'], ['token' => 'exists_encrypted:' . TestUserV2::class . ',token'])->fails());
        $this->assertTrue(Validator::make(['token' => 'casesensitive'], ['token' => 'exists_encrypted:' . TestUserV2::class . ',token'])->fails());

        // Fluent rule objects & macros
        $this->assertFalse(Validator::make(
            ['email' => 'alice@example.com'],
            ['email' => [UniqueEncrypted::make(TestUserV2::class, 'email')->ignore($user)]]
        )->fails());
        $this->assertFalse(Validator::make(
            ['token' => 'CaseSensitive'],
            ['token' => [Rule::existsEncrypted(TestUserV2::class, 'token')]]
        )->fails());

        // Non-scalar array input fails validation cleanly instead of crashing
        $this->assertTrue(Validator::make(['email' => ['a', 'b']], ['email' => 'unique_encrypted:test_users_v2,email'])->fails());
        $this->assertTrue(Validator::make(['email' => ['a', 'b']], ['email' => 'exists_encrypted:test_users_v2,email'])->fails());
        $this->assertTrue(Validator::make(['email' => ['a', 'b']], ['email' => [ExistsEncrypted::make(TestUserV2::class, 'email')]])->fails());
    }

    #[Test]
    public function it_refuses_weak_or_reused_index_keys(): void
    {
        config()->set('database-encryption.index_key', 'short');
        try {
            Encrypter::getIndexKey();
            $this->fail('Expected EncryptException for short index key.');
        } catch (EncryptException) {
            $this->addToAssertionCount(1);
        }

        config()->set('database-encryption.index_key', self::TEST_APP_KEY);
        $this->expectException(EncryptException::class);
        Encrypter::getIndexKey();
    }

    #[Test]
    public function it_fails_closed_when_blind_indexes_are_pending_and_migrates_from_v1(): void
    {
        // Insert a legacy v1-encrypted row directly without blind indexes
        $id = DB::table('test_users_v2')->insertGetId([
            'name' => Encrypter::encrypt('Legacy Alice'),
            'name_bidx' => null,
            'email' => Encrypter::encrypt('legacy@example.com'),
            'email_bidx' => null,
            'token' => null,
            'token_bidx' => null,
        ]);

        // Reading still falls back transparently to v1 ciphertext
        $this->assertEquals('legacy@example.com', TestUserV2::find($id)->email);

        // Blind index lookup fails closed until migrated
        try {
            TestUserV2::whereEncrypted('email', 'legacy@example.com')->first();
            $this->fail('Expected EncryptionMigrationPendingException for unmigrated row.');
        } catch (EncryptionMigrationPendingException) {
            $this->addToAssertionCount(1);
        }

        // Dry run previews without changing data
        $this->artisan('encryptable:migrateToV2', ['model' => TestUserV2::class, '--dry-run' => true])
            ->assertSuccessful();
        $this->assertNull(DB::table('test_users_v2')->where('id', $id)->value('email_bidx'));

        // Migrate v1 -> v2
        $this->artisan('encryptable:migrateToV2', ['model' => TestUserV2::class, '--chunk' => 10])
            ->assertSuccessful();

        $migrated = DB::table('test_users_v2')->where('id', $id)->first();
        $this->assertEquals('legacy@example.com', Crypt::decryptString($migrated->email));
        $this->assertNotNull($migrated->email_bidx);

        // Blind index lookup now succeeds
        $found = TestUserV2::whereEncrypted('email', 'LEGACY@example.com')->first();
        $this->assertNotNull($found);
        $this->assertEquals($id, $found->id);

        // Re-running is idempotent
        $this->artisan('encryptable:migrateToV2', ['model' => TestUserV2::class])
            ->assertSuccessful();
    }

    #[Test]
    public function it_throws_decrypt_exception_on_corrupted_v2_ciphertext(): void
    {
        $id = DB::table('test_users_v2')->insertGetId([
            'name' => 'not-valid-ciphertext-at-all',
            'name_bidx' => null,
        ]);

        $this->expectException(DecryptException::class);
        TestUserV2::find($id)->name;
    }

    #[Test]
    public function it_redacts_keys_from_query_exceptions(): void
    {
        $derivedKey = Encrypter::getKey();
        $original = new QueryException(
            'testing',
            'select * from test_users where col = ?',
            [$derivedKey, 'foo@bar.com'],
            new \RuntimeException("SQL error near {$derivedKey}")
        );

        $redacted = EncryptedQueryException::redact($original);

        $this->assertInstanceOf(EncryptedQueryException::class, $redacted);
        $this->assertStringNotContainsString($derivedKey, $redacted->getMessage());
        $this->assertStringContainsString('[redacted]', $redacted->getMessage());
        $this->assertNull($redacted->getPrevious());
    }

    #[Test]
    public function it_keeps_encrypted_flag_synced_and_prevents_double_encryption(): void
    {
        Schema::table('test_users', function (Blueprint $table): void {
            $table->tinyInteger('encrypted')->default(0);
        });
        TestUser::flushEncryptedFlagCache();

        // Creating via Eloquent marks row as encrypted = 1
        $user = $this->createUser('Synced User', 'synced@example.com');
        $this->assertEquals(1, DB::table('test_users')->where('id', $user->id)->value('encrypted'));

        // A row already encrypted with flag = 0 is NOT double-encrypted by encryptModel
        $alreadyCipher = Encrypter::encrypt('pre@example.com');
        $preId = DB::table('test_users')->insertGetId([
            'name' => 'Plain Name',
            'email' => $alreadyCipher,
            'password' => 'secret',
            'encrypted' => 0,
        ]);

        // Partial update should NOT mark encrypted = 1
        $partial = TestUser::select('id', 'name')->find($preId);
        $partial->name = 'Updated Name';
        $partial->save();
        $this->assertEquals(0, DB::table('test_users')->where('id', $preId)->value('encrypted'));

        // encryptModel keeps existing ciphertext intact and sets encrypted = 1
        $this->artisan('encryptable:encryptModel', ['model' => TestUser::class])->assertSuccessful();
        $row = DB::table('test_users')->where('id', $preId)->first();
        $this->assertEquals(1, $row->encrypted);
        $this->assertEquals($alreadyCipher, $row->email);
        $this->assertEquals(Encrypter::encrypt('Updated Name'), $row->name);
    }

    #[Test]
    public function it_throws_when_no_encryption_key_is_configured_and_honors_legacy_config(): void
    {
        $legacyKey = 'base64:legacyCustomKey123456789012345678901234567=';
        config()->set('database-encryption.encrypt_key', null);
        config()->set('laravelDatabaseEncryption.encrypt_key', $legacyKey);
        $this->assertEquals(substr(hash('sha256', $legacyKey), 0, 16), Encrypter::getKey());

        config()->set('laravelDatabaseEncryption.encrypt_key', null);
        config()->set('app.key', null);
        $this->expectException(EncryptException::class);
        Encrypter::getKey();
    }
}
