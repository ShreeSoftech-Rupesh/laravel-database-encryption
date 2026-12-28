<?php

namespace ShreeSoftech\DBEncryption\Tests;

use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Database\Eloquent\Model;
use ShreeSoftech\DBEncryption\Tests\Database\Factories\TestUserFactory;
use ShreeSoftech\DBEncryption\Traits\EncryptedAttribute;

class TestUser extends Model
{
    use HasFactory;
    use EncryptedAttribute;

    protected $fillable = ['email', 'name', 'password'];

    protected $encryptable = ['email', 'name'];

    protected static function newFactory(): TestUserFactory
    {
        return TestUserFactory::new();
    }
}
