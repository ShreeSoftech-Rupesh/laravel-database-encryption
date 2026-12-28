<?php

namespace ShreeSoftech\DBEncryption\Tests;

use Illuminate\Database\Eloquent\Model;
use ShreeSoftech\DBEncryption\Casts\EncryptedAttributeCast;
use ShreeSoftech\DBEncryption\Traits\EncryptedAttribute;

class TestCastUser extends Model
{
    use EncryptedAttribute;

    protected $table = 'test_users';

    protected $fillable = ['email', 'name', 'password'];

    protected function casts(): array
    {
        return [
            'email' => EncryptedAttributeCast::class,
            'name' => EncryptedAttributeCast::class,
        ];
    }
}
