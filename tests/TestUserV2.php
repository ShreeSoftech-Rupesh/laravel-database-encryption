<?php

namespace ShreeSoftech\DBEncryption\Tests;

use Illuminate\Database\Eloquent\Model;
use ShreeSoftech\DBEncryption\Encrypter;
use ShreeSoftech\DBEncryption\Traits\EncryptedAttribute;

class TestUserV2 extends Model
{
    use EncryptedAttribute;

    protected $table = 'test_users_v2';

    protected $fillable = ['name', 'email', 'token'];

    protected $encryptable = ['name', 'email', 'token'];

    protected int $encryptionVersion = 2;

    /**
     * Treat `token` as case-sensitive for blind index lookups.
     */
    public function normalizeForBlindIndex(string $key, mixed $value): string
    {
        if ($key === 'token') {
            return (string) $value;
        }

        return Encrypter::normalize($value);
    }
}
