<?php

namespace ShreeSoftech\DBEncryption\Tests\Unit;

use Illuminate\Database\Connection;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Validator;
use Illuminate\Validation\Rule;
use InvalidArgumentException;
use PHPUnit\Framework\Attributes\Test;
use RuntimeException;
use ShreeSoftech\DBEncryption\Encrypter;
use ShreeSoftech\DBEncryption\Rules\ExistsEncrypted;
use ShreeSoftech\DBEncryption\Rules\UniqueEncrypted;
use ShreeSoftech\DBEncryption\Support\EncryptedQuery;
use ShreeSoftech\DBEncryption\Tests\TestCase;
use ShreeSoftech\DBEncryption\Tests\TestCastUser;
use ShreeSoftech\DBEncryption\Tests\TestUser;

class EncryptedTest extends TestCase
{
    use RefreshDatabase;

    #[Test]
    public function it_encrypts_and_decrypts_model_attributes(): void
    {
        $user = $this->createUser('John', 'foo@bar.com');

        $this->assertEquals('foo@bar.com', $user->email);
        $this->assertEquals('John', $user->name);

        $raw = DB::table('test_users')->first();
        $this->assertEquals(Encrypter::encrypt('foo@bar.com'), $raw->email);
        $this->assertEquals(Encrypter::encrypt('John'), $raw->name);

        $array = $user->toArray();
        $this->assertEquals('foo@bar.com', $array['email']);
        $this->assertEquals('John', $array['name']);
    }

    #[Test]
    public function it_supports_mass_assignment_in_constructor(): void
    {
        $user = new TestUser(['name' => 'Constructor User', 'email' => 'ctor@example.com', 'password' => 'secret']);

        $this->assertEquals('Constructor User', $user->name);
        $this->assertEquals('ctor@example.com', $user->email);
        $this->assertEquals(Encrypter::encrypt('ctor@example.com'), $user->getAttributes()['email']);
    }

    #[Test]
    public function it_does_not_encrypt_empty_or_null_values_but_encrypts_zero(): void
    {
        $user = $this->createUser(null, 'zero@example.com');
        $raw = DB::table('test_users')->first();

        $this->assertNull($raw->name);
        $this->assertNull($user->name);

        $user->update(['name' => '0']);
        $rawUpdated = DB::table('test_users')->first();

        $this->assertEquals(Encrypter::encrypt('0'), $rawUpdated->name);
        $this->assertEquals('0', $user->fresh()->name);
    }

    #[Test]
    public function it_supports_without_encryption_helper(): void
    {
        $user = TestUser::withoutEncryption(fn () => $this->createUser('Plain Name', 'plain@example.com'));

        $raw = DB::table('test_users')->where('id', $user->id)->first();
        $this->assertEquals('Plain Name', $raw->name);
        $this->assertEquals('plain@example.com', $raw->email);
        $this->assertNull(TestUser::$enableEncryption);
    }

    #[Test]
    public function it_supports_eloquent_attribute_cast_without_double_encryption(): void
    {
        $user = TestCastUser::create([
            'name' => 'Cast User',
            'email' => 'cast@example.com',
            'password' => 'secret',
        ]);

        $raw = DB::table('test_users')->where('id', $user->id)->first();

        $this->assertEquals(Encrypter::encrypt('Cast User'), $raw->name);
        $this->assertEquals(Encrypter::encrypt('cast@example.com'), $raw->email);
        $this->assertEquals('Cast User', $user->fresh()->name);
        $this->assertEquals('cast@example.com', $user->fresh()->email);
        $this->assertEquals('cast@example.com', $user->fresh()->toArray()['email']);
        $this->assertEquals(['email', 'name'], $user->getEncryptableAttributes());
    }

    #[Test]
    public function it_supports_where_and_or_where_encrypted_queries(): void
    {
        $this->createUser('John Doe', 'john@doe.com');
        $this->createUser('Jane Smith', 'jane@smith.com');

        $this->assertNotNull(TestUser::whereEncrypted('email', '=', 'john@doe.com')->first());
        $this->assertNotNull(TestUser::whereEncrypted('email', 'JoHn@DoE.cOm')->first());
        $this->assertNull(TestUser::whereEncrypted('email', 'missing@doe.com')->first());

        $results = TestUser::whereEncrypted('email', 'john@doe.com')
            ->orWhereEncrypted('email', 'jane@smith.com')
            ->get();
        $this->assertCount(2, $results);

        $notJohn = TestUser::whereEncrypted('email', '!=', 'john@doe.com')->get();
        $this->assertCount(1, $notJohn);
        $this->assertEquals('jane@smith.com', $notJohn->first()->email);
    }

    #[Test]
    public function it_handles_single_quotes_in_encrypted_queries_and_validators(): void
    {
        $email = "o'reilly@example.com";
        $name = "Single's Quote";
        $this->createUser($name, $email);

        $found = TestUser::whereEncrypted('email', $email)
            ->orWhereEncrypted('name', $name)
            ->first();

        $this->assertNotNull($found);
        $this->assertFalse(Validator::make(['email' => $email], ['email' => 'exists_encrypted:test_users,email'])->fails());
        $this->assertTrue(Validator::make(['email' => $email], ['email' => 'unique_encrypted:test_users,email'])->fails());
    }

    #[Test]
    public function it_supports_where_encrypted_all_any_in_not_in_like_and_order_by(): void
    {
        $this->createUser('Alice', 'alice@example.com', 'p1');
        $this->createUser('Bob', 'bob@example.com', 'p1');
        $this->createUser('Charlie', 'charlie@other.com', 'p2');
        $this->createUser('alice@match.com', 'alice@match.com', 'p2');

        $allMatch = TestUser::whereEncryptedAll(['name', 'email'], 'alice@match.com')->get();
        $this->assertCount(1, $allMatch);

        // Verify proper grouping precedence for whereEncryptedAny combined with standard where
        $anyGrouped = TestUser::where('password', 'p1')
            ->whereEncryptedAny(['name', 'email'], 'like', '%bob%')
            ->get();
        $this->assertCount(1, $anyGrouped);
        $this->assertEquals('Bob', $anyGrouped->first()->name);

        $in = TestUser::whereEncryptedIn('name', ['alice', 'charlie'])->get();
        $this->assertCount(2, $in);

        $notIn = TestUser::whereEncryptedNotIn('name', ['alice', 'charlie', 'alice@match.com'])->get();
        $this->assertCount(1, $notIn);
        $this->assertEquals('Bob', $notIn->first()->name);

        $emptyIn = TestUser::whereEncryptedIn('name', [])->get();
        $this->assertCount(0, $emptyIn);

        $liked = TestUser::whereEncryptedLike('email', '%@example.com')->get();
        $this->assertCount(2, $liked);

        $orderedAsc = TestUser::orderByEncrypted('name', 'asc')->pluck('name')->all();
        $this->assertEquals(['Alice', 'alice@match.com', 'Bob', 'Charlie'], $orderedAsc);

        $orderedDesc = TestUser::orderByEncrypted('name', 'desc')->pluck('name')->all();
        $this->assertEquals(['Charlie', 'Bob', 'alice@match.com', 'Alice'], $orderedDesc);

        $this->assertEquals('Bob', TestUser::whereEncrypted('email', 'bob@example.com')->value('name'));
        $pluckedMap = TestUser::whereEncrypted('name', 'Bob')->pluck('email', 'name')->all();
        $this->assertEquals(['Bob' => 'bob@example.com'], $pluckedMap);
    }

    #[Test]
    public function it_generates_safe_parameterized_sql_for_mysql_and_pgsql(): void
    {
        $mysql = \Mockery::mock(Connection::class);
        $mysql->shouldReceive('getDriverName')->andReturn('mysql');

        $mysqlClause = EncryptedQuery::comparisonClause('users.email', '=', "a'b@c.com", $mysql);
        $this->assertSame(
            "LOWER(CONVERT(AES_DECRYPT(FROM_BASE64(`users`.`email`), ?) USING utf8mb4)) = LOWER(?)",
            $mysqlClause['sql']
        );
        $this->assertSame([Encrypter::getKey(), "a'b@c.com"], $mysqlClause['bindings']);

        $pgsql = \Mockery::mock(Connection::class);
        $pgsql->shouldReceive('getDriverName')->andReturn('pgsql');

        $pgsqlClause = EncryptedQuery::comparisonClause('email', 'like', '%foo%', $pgsql);
        $this->assertSame(
            "convert_from(decrypt(decode(\"email\", 'base64'), convert_to(?, 'UTF8'), 'aes-ecb/pad:pkcs'), 'UTF8') ILIKE ?",
            $pgsqlClause['sql']
        );
        $this->assertSame([Encrypter::getKey(), '%foo%'], $pgsqlClause['bindings']);
    }

    #[Test]
    public function it_rejects_invalid_column_operator_and_direction(): void
    {
        $this->expectException(InvalidArgumentException::class);
        EncryptedQuery::validateColumn('email); DROP TABLE users; --');
    }

    #[Test]
    public function it_rejects_invalid_operator(): void
    {
        $this->expectException(InvalidArgumentException::class);
        EncryptedQuery::validateOperator('= 1 OR 1=1 --');
    }

    #[Test]
    public function it_rejects_invalid_direction(): void
    {
        $this->expectException(InvalidArgumentException::class);
        EncryptedQuery::validateDirection('asc; DROP TABLE users');
    }

    #[Test]
    public function it_validates_string_and_fluent_unique_and_exists_rules(): void
    {
        $user = $this->createUser('John Doe', 'john@example.com', 'active');
        $this->createUser('Jane Doe', 'jane@example.com', 'inactive');

        // String rules
        $this->assertTrue(Validator::make(['email' => 'john@example.com'], ['email' => 'unique_encrypted:test_users,email'])->fails());
        $this->assertFalse(Validator::make(['email' => 'john@example.com'], ['email' => "unique_encrypted:test_users,email,{$user->id}"])->fails());
        $this->assertFalse(Validator::make(['email' => 'new@example.com'], ['email' => 'unique_encrypted:test_users,email'])->fails());

        $this->assertFalse(Validator::make(['email' => 'john@example.com'], ['email' => 'exists_encrypted:test_users,email'])->fails());
        $this->assertTrue(Validator::make(['email' => 'missing@example.com'], ['email' => 'exists_encrypted:test_users,email'])->fails());
        $this->assertFalse(Validator::make(['email' => 'john@example.com'], ['email' => 'exists_encrypted:test_users,email,password,active'])->fails());
        $this->assertTrue(Validator::make(['email' => 'john@example.com'], ['email' => 'exists_encrypted:test_users,email,password,inactive'])->fails());

        // Fluent Rule classes & macros
        $this->assertFalse(Validator::make(
            ['email' => 'john@example.com'],
            ['email' => [UniqueEncrypted::make('test_users', 'email')->ignore($user)]]
        )->fails());

        $this->assertTrue(Validator::make(
            ['email' => 'john@example.com'],
            ['email' => [Rule::uniqueEncrypted('test_users', 'email')->where('password', 'active')]]
        )->fails());

        $this->assertFalse(Validator::make(
            ['email' => 'john@example.com'],
            ['email' => [Rule::existsEncrypted('test_users', 'email')->where('password', 'active')]]
        )->fails());

        $this->assertTrue(Validator::make(
            ['email' => 'john@example.com'],
            ['email' => [ExistsEncrypted::make('test_users', 'email')->whereNot('password', 'active')]]
        )->fails());
    }

    #[Test]
    public function it_supports_key_rotation_with_previous_keys_and_command(): void
    {
        $oldKey = 'base64:oldKeyForTestingPurposes1234567890abcdef=';
        $newKey = 'base64:newKeyForTestingPurposes1234567890abcdef=';

        config()->set('database-encryption.encrypt_key', $oldKey);
        config()->set('database-encryption.previous_keys', []);
        $user = $this->createUser('Rotate Me', 'rotate@example.com');

        // Rotate config to new key while keeping old key in app.previous_keys (Laravel 11+ style)
        config()->set('database-encryption.encrypt_key', $newKey);
        config()->set('app.previous_keys', [$oldKey]);

        // Transparently decrypts using previous key
        $loaded = $user->fresh();
        $this->assertEquals('Rotate Me', $loaded->name);
        $this->assertEquals('rotate@example.com', $loaded->email);
        $this->assertTrue(Encrypter::isEncrypted(DB::table('test_users')->first()->email));

        // Dry run does not mutate stored ciphertext
        $ciphertextBefore = DB::table('test_users')->first()->email;
        $this->artisan('encryptable:rotateKey', ['model' => TestUser::class, '--dry-run' => true])
            ->assertSuccessful();
        $this->assertEquals($ciphertextBefore, DB::table('test_users')->first()->email);

        // Actual rotation re-encrypts with new key
        $this->artisan('encryptable:rotateKey', ['model' => TestUser::class, '--chunk' => 1])
            ->assertSuccessful();

        $ciphertextAfter = DB::table('test_users')->first()->email;
        $this->assertNotEquals($ciphertextBefore, $ciphertextAfter);

        // Readable even after removing previous_keys
        config()->set('app.previous_keys', []);
        $this->assertEquals('rotate@example.com', $user->fresh()->email);
    }

    #[Test]
    public function it_supports_encrypt_and_decrypt_model_commands_with_options(): void
    {
        $user = TestUser::withoutEncryption(fn () => $this->createUser('Plain User', 'plain@example.com'));

        // Dry run leaves data untouched
        $this->artisan('encryptable:encryptModel', [
            'model' => TestUser::class,
            '--dry-run' => true,
            '--without-flag' => true,
        ])->assertSuccessful();
        $this->assertEquals('plain@example.com', DB::table('test_users')->first()->email);

        // Encrypt using flag column (legacy compatible)
        $this->artisan('encryptable:encryptModel', ['model' => TestUser::class, '--chunk' => 1])
            ->assertSuccessful();

        $rawEncrypted = DB::table('test_users')->first();
        $this->assertEquals(Encrypter::encrypt('plain@example.com'), $rawEncrypted->email);
        $this->assertEquals(Encrypter::encrypt('Plain User'), $rawEncrypted->name);
        $this->assertEquals(1, $rawEncrypted->encrypted);

        // Decrypt back
        $this->artisan('encryptable:decryptModel', ['model' => TestUser::class])
            ->assertSuccessful();

        $rawDecrypted = DB::table('test_users')->first();
        $this->assertEquals('plain@example.com', $rawDecrypted->email);
        $this->assertEquals('Plain User', $rawDecrypted->name);
        $this->assertEquals(0, $rawDecrypted->encrypted);

        // Without-flag roundtrip
        $this->artisan('encryptable:encryptModel', ['model' => TestUser::class, '--without-flag' => true])
            ->assertSuccessful();
        $this->assertEquals(Encrypter::encrypt('plain@example.com'), DB::table('test_users')->first()->email);

        $this->artisan('encryptable:decryptModel', ['model' => TestUser::class, '--without-flag' => true])
            ->assertSuccessful();
        $this->assertEquals('plain@example.com', DB::table('test_users')->first()->email);
    }

    #[Test]
    public function it_supports_randomized_iv_ciphers_and_blocks_sql_search_on_them(): void
    {
        config()->set('database-encryption.encrypt_method', 'aes-256-gcm');

        $first = Encrypter::encrypt('secret value');
        $second = Encrypter::encrypt('secret value');

        $this->assertNotEquals($first, $second);
        $this->assertEquals('secret value', Encrypter::decrypt($first));
        $this->assertEquals('secret value', Encrypter::decrypt($second));
        $this->assertTrue(Encrypter::isEncrypted($first));
        $this->assertFalse(Encrypter::supportsSqlSearch());

        $mysql = \Mockery::mock(Connection::class);
        $mysql->shouldReceive('getDriverName')->andReturn('mysql');

        $this->expectException(RuntimeException::class);
        EncryptedQuery::comparisonClause('email', '=', 'test@example.com', $mysql);
    }
}
